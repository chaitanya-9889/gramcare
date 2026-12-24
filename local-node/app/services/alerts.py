"""Autonomous offline local alert engine for gramcare clinic nodes."""

from __future__ import annotations

import uuid
from datetime import date, datetime, timedelta, timezone
from typing import Any

NOTIFIABLE_DISEASES = {"cholera", "dengue", "measles", "meningitis"}


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def date_to_iso_week(d: date) -> str:
    iso = d.isocalendar()
    return f"{iso.year}-W{iso.week:02d}"


def parse_iso_date(value: str) -> date:
    return date.fromisoformat(value[:10])


def iso_week_start(event_week: str) -> date:
    year_str, week_str = event_week.split("-W")
    return date.fromisocalendar(int(year_str), int(week_str), 1)


def is_notifiable_diagnosis(diagnosis_name: str, is_notifiable: bool = False) -> bool:
    return bool(is_notifiable) or diagnosis_name.strip().lower() in NOTIFIABLE_DISEASES


def _create_alert_if_absent(
    conn,
    alert_type: str,
    severity: str,
    reference_id: str | None,
    message: str,
    now_iso: str,
) -> dict[str, Any] | None:
    existing = conn.execute(
        """
        SELECT id FROM local_alerts
        WHERE alert_type = ?
          AND status = 'open'
          AND (reference_id = ? OR (reference_id IS NULL AND ? IS NULL))
        LIMIT 1
        """,
        (alert_type, reference_id, reference_id),
    ).fetchone()
    if existing is not None:
        return None

    alert_id = str(uuid.uuid4())
    conn.execute(
        """
        INSERT INTO local_alerts (
            id, alert_type, severity, reference_id, message, status, created_at, updated_at
        )
        VALUES (?, ?, ?, ?, ?, 'open', ?, ?)
        """,
        (alert_id, alert_type, severity, reference_id, message, now_iso, now_iso),
    )
    return {
        "id": alert_id,
        "alert_type": alert_type,
        "severity": severity,
        "reference_id": reference_id,
        "message": message,
        "status": "open",
        "created_at": now_iso,
        "updated_at": now_iso,
    }


def raise_notifiable_alert(
    conn,
    record_id: str,
    diagnosis_name: str,
    event_week: str,
) -> dict[str, Any] | None:
    """Raise an immediate critical local alert when a notifiable diagnosis is logged."""
    return _create_alert_if_absent(
        conn,
        alert_type="notifiable_case",
        severity="critical",
        reference_id=record_id,
        message=f"Notifiable disease reported: {diagnosis_name} (event_week {event_week})",
        now_iso=utc_now_iso(),
    )


def check_disease_surge(
    conn,
    diagnosis_name: str,
    event_week: str,
) -> dict[str, Any] | None:
    """Detect a weekly disease surge against the preceding 4-week baseline."""
    normalized_name = diagnosis_name.strip().lower()
    week_start = iso_week_start(event_week)
    prev_weeks = [
        date_to_iso_week(week_start - timedelta(weeks=offset)) for offset in range(1, 5)
    ]

    current_row = conn.execute(
        """
        SELECT COUNT(*) AS cnt
        FROM health_records
        WHERE LOWER(TRIM(diagnosis_name)) = ? AND event_week = ?
        """,
        (normalized_name, event_week),
    ).fetchone()
    current_count = int(current_row["cnt"])

    placeholders = ",".join("?" for _ in prev_weeks)
    prev_row = conn.execute(
        f"""
        SELECT COUNT(*) AS cnt
        FROM health_records
        WHERE LOWER(TRIM(diagnosis_name)) = ?
          AND event_week IN ({placeholders})
        """,
        (normalized_name, *prev_weeks),
    ).fetchone()
    avg_prev_4_weeks = int(prev_row["cnt"]) / 4.0

    is_surge = current_count >= 3 and (
        (avg_prev_4_weeks > 0 and current_count >= 2 * avg_prev_4_weeks)
        or (avg_prev_4_weeks == 0 and current_count >= 5)
    )
    if not is_surge:
        return None

    return _create_alert_if_absent(
        conn,
        alert_type="disease_surge",
        severity="high",
        reference_id=f"{normalized_name}:{event_week}",
        message=(
            f"Disease surge detected for {diagnosis_name.strip()} in {event_week}: "
            f"{current_count} cases (prev 4-week avg: {avg_prev_4_weeks:.2f})"
        ),
        now_iso=utc_now_iso(),
    )


def evaluate_local_alerts(conn, today: date | None = None) -> list[dict[str, Any]]:
    """Evaluate expiring_batch and stockout_risk alerts fully offline.

    Deduplicates against already-open alerts for the same (alert_type, reference_id).
    Returns all currently open local alerts without committing the active transaction.
    """
    ref_date = today if today is not None else datetime.now(timezone.utc).date()
    today_str = ref_date.isoformat()
    soon_str = (ref_date + timedelta(days=30)).isoformat()
    critical_str = (ref_date + timedelta(days=7)).isoformat()
    cutoff_str = (ref_date - timedelta(days=30)).isoformat()
    now_iso = utc_now_iso()

    # 1. expiring_batch
    expiring_rows = conn.execute(
        """
        SELECT b.id, b.batch_number, b.expiry_date, b.quantity_remaining, m.name AS medicine_name
        FROM medicine_batches b
        JOIN medicines m ON m.id = b.medicine_id
        WHERE b.quantity_remaining > 0
          AND b.expiry_date <= ?
        ORDER BY b.expiry_date ASC, b.id ASC
        """,
        (soon_str,),
    ).fetchall()

    for row in expiring_rows:
        expiry_str = row["expiry_date"][:10]
        if expiry_str < today_str:
            severity = "critical"
            message = (
                f"Batch {row['batch_number']} of {row['medicine_name']} expired on "
                f"{expiry_str} ({row['quantity_remaining']} units remaining)"
            )
        elif expiry_str <= critical_str:
            severity = "critical"
            message = (
                f"Batch {row['batch_number']} of {row['medicine_name']} expires within 7 days "
                f"on {expiry_str} ({row['quantity_remaining']} units remaining)"
            )
        else:
            severity = "high"
            message = (
                f"Batch {row['batch_number']} of {row['medicine_name']} expires within 30 days "
                f"on {expiry_str} ({row['quantity_remaining']} units remaining)"
            )

        _create_alert_if_absent(
            conn,
            alert_type="expiring_batch",
            severity=severity,
            reference_id=row["id"],
            message=message,
            now_iso=now_iso,
        )

    # 2. stockout_risk
    medicines = conn.execute(
        "SELECT id, name, reorder_threshold_days FROM medicines ORDER BY name ASC"
    ).fetchall()
    for med in medicines:
        stock_row = conn.execute(
            """
            SELECT COALESCE(SUM(quantity_remaining), 0) AS qty
            FROM medicine_batches
            WHERE medicine_id = ?
              AND quantity_remaining > 0
              AND expiry_date >= ?
            """,
            (med["id"], today_str),
        ).fetchone()
        non_expired_stock = int(stock_row["qty"])

        usage_row = conn.execute(
            """
            SELECT COALESCE(SUM(quantity_dispensed), 0) AS used
            FROM medicine_usage_logs
            WHERE medicine_id = ?
              AND substr(dispensed_at, 1, 10) >= ?
              AND substr(dispensed_at, 1, 10) <= ?
            """,
            (med["id"], cutoff_str, today_str),
        ).fetchone()
        burn_rate = int(usage_row["used"]) / 30.0
        threshold_days = int(med["reorder_threshold_days"])

        if non_expired_stock == 0:
            _create_alert_if_absent(
                conn,
                alert_type="stockout_risk",
                severity="critical",
                reference_id=med["id"],
                message=f"Stockout risk: {med['name']} has 0 non-expired units remaining",
                now_iso=now_iso,
            )
        elif burn_rate > 0 and (non_expired_stock / burn_rate) < threshold_days:
            days_left = non_expired_stock / burn_rate
            _create_alert_if_absent(
                conn,
                alert_type="stockout_risk",
                severity="high",
                reference_id=med["id"],
                message=(
                    f"Stockout risk: {med['name']} has ~{days_left:.1f} days of non-expired "
                    f"stock remaining (threshold: {threshold_days} days)"
                ),
                now_iso=now_iso,
            )

    open_rows = conn.execute(
        """
        SELECT id, alert_type, severity, reference_id, message, status, created_at, updated_at
        FROM local_alerts
        WHERE status = 'open'
        ORDER BY created_at DESC
        """
    ).fetchall()
    return [dict(row) for row in open_rows]
