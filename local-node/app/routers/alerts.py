"""Autonomous offline local alert endpoints."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel

from app.db.database import get_db
from app.security.auth import require_roles
from app.services.alerts import evaluate_local_alerts
from app.services.audit import append_audit_log

router = APIRouter(prefix="/api/v1/alerts", tags=["alerts"])


class UpdateAlertRequest(BaseModel):
    status: Literal["acknowledged", "resolved"]


@router.get("")
def list_alerts(
    alert_status: Literal["open", "acknowledged", "resolved"] | None = Query(
        default=None, alias="status"
    ),
    user: dict[str, Any] = Depends(require_roles("health_worker", "doctor")),
    conn=Depends(get_db),
) -> list[dict[str, Any]]:
    if alert_status is not None:
        rows = conn.execute(
            """
            SELECT id, alert_type, severity, reference_id, message, status, created_at, updated_at
            FROM local_alerts
            WHERE status = ?
            ORDER BY created_at DESC
            """,
            (alert_status,),
        ).fetchall()
    else:
        rows = conn.execute(
            """
            SELECT id, alert_type, severity, reference_id, message, status, created_at, updated_at
            FROM local_alerts
            ORDER BY created_at DESC
            """
        ).fetchall()
    return [dict(row) for row in rows]


@router.post("/evaluate")
def evaluate_alerts_endpoint(
    user: dict[str, Any] = Depends(require_roles("health_worker", "doctor")),
    conn=Depends(get_db),
) -> dict[str, Any]:
    open_alerts = evaluate_local_alerts(conn)
    conn.commit()
    return {
        "open_alerts": open_alerts,
        "count": len(open_alerts),
    }


@router.patch("/{alert_id}")
def update_alert(
    alert_id: str,
    body: UpdateAlertRequest,
    user: dict[str, Any] = Depends(require_roles("health_worker", "doctor")),
    conn=Depends(get_db),
) -> dict[str, Any]:
    row = conn.execute(
        """
        SELECT id, alert_type, severity, reference_id, message, status, created_at, updated_at
        FROM local_alerts
        WHERE id = ?
        """,
        (alert_id,),
    ).fetchone()
    if row is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Alert not found",
        )

    current_status = row["status"]
    target_status = body.status

    valid_transition = (
        (current_status == "open" and target_status == "acknowledged")
        or (current_status in ("open", "acknowledged") and target_status == "resolved")
    )
    if not valid_transition:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid alert status transition: {current_status} -> {target_status}",
        )

    if target_status == "resolved" and user["role"] != "doctor":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only doctors can resolve alerts",
        )

    now_iso = datetime.now(timezone.utc).isoformat()
    conn.execute(
        "UPDATE local_alerts SET status = ?, updated_at = ? WHERE id = ?",
        (target_status, now_iso, alert_id),
    )
    append_audit_log(
        conn,
        actor_id=user["id"],
        actor_role=user["role"],
        action="UPDATE_ALERT",
        resource_type="local_alert",
        resource_id=alert_id,
        metadata={"from": current_status, "to": target_status},
    )
    conn.commit()

    updated = dict(row)
    updated["status"] = target_status
    updated["updated_at"] = now_iso
    return updated
