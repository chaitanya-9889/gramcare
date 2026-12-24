"""Expiry-aware FEFO pharmacy inventory and dispensing endpoints."""

from __future__ import annotations

import uuid
from datetime import date, datetime, timezone
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field
from sqlcipher3 import dbapi2 as sqlcipher

from app.db.database import get_db
from app.security.auth import require_roles
from app.services.alerts import date_to_iso_week, evaluate_local_alerts
from app.services.audit import append_audit_log

router = APIRouter(prefix="/api/v1/medicines", tags=["pharmacy"])


class CreateMedicineRequest(BaseModel):
    sku: str = Field(min_length=1, max_length=64)
    name: str = Field(min_length=1, max_length=128)
    unit: str = Field(min_length=1, max_length=32)
    reorder_threshold_days: int = Field(default=14, ge=1)


class AddBatchRequest(BaseModel):
    batch_number: str = Field(min_length=1, max_length=64)
    expiry_date: str
    quantity_received: int = Field(gt=0)


class DispenseRequest(BaseModel):
    quantity: int = Field(gt=0)
    patient_id: str | None = None
    health_record_id: str | None = None
    dispensed_date: str | None = None


def _parse_iso_date(value: str, field_name: str) -> date:
    try:
        return date.fromisoformat(value)
    except ValueError:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid ISO date for {field_name} (expected YYYY-MM-DD)",
        ) from None


@router.post("", status_code=status.HTTP_201_CREATED)
def create_medicine(
    body: CreateMedicineRequest,
    user: dict[str, Any] = Depends(require_roles("health_worker", "doctor")),
    conn=Depends(get_db),
) -> dict[str, Any]:
    medicine_id = str(uuid.uuid4())
    now_iso = datetime.now(timezone.utc).isoformat()
    sku = body.sku.strip()
    name = body.name.strip()
    unit = body.unit.strip()

    try:
        conn.execute(
            """
            INSERT INTO medicines (id, sku, name, unit, reorder_threshold_days, created_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (medicine_id, sku, name, unit, body.reorder_threshold_days, now_iso),
        )
    except sqlcipher.IntegrityError:
        conn.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Medicine with this SKU already exists",
        ) from None

    append_audit_log(
        conn,
        actor_id=user["id"],
        actor_role=user["role"],
        action="CREATE_MEDICINE",
        resource_type="medicine",
        resource_id=medicine_id,
        metadata={"sku": sku, "reorder_threshold_days": body.reorder_threshold_days},
    )
    conn.commit()

    return {
        "id": medicine_id,
        "sku": sku,
        "name": name,
        "unit": unit,
        "reorder_threshold_days": body.reorder_threshold_days,
        "created_at": now_iso,
    }


@router.get("")
def list_medicines(
    user: dict[str, Any] = Depends(require_roles("health_worker", "doctor")),
    conn=Depends(get_db),
) -> list[dict[str, Any]]:
    today_str = datetime.now(timezone.utc).date().isoformat()
    medicines = conn.execute(
        """
        SELECT id, sku, name, unit, reorder_threshold_days, created_at
        FROM medicines
        ORDER BY name ASC
        """
    ).fetchall()

    results: list[dict[str, Any]] = []
    for med in medicines:
        batch_rows = conn.execute(
            """
            SELECT id, medicine_id, batch_number, expiry_date,
                   quantity_received, quantity_remaining, received_at
            FROM medicine_batches
            WHERE medicine_id = ? AND quantity_remaining > 0
            ORDER BY expiry_date ASC, id ASC
            """,
            (med["id"],),
        ).fetchall()

        non_expired_stock = 0
        expired_stock = 0
        nearest_expiry: str | None = None
        active_batches: list[dict[str, Any]] = []

        for batch in batch_rows:
            is_expired = batch["expiry_date"][:10] < today_str
            qty = int(batch["quantity_remaining"])
            if is_expired:
                expired_stock += qty
            else:
                non_expired_stock += qty
                if nearest_expiry is None:
                    nearest_expiry = batch["expiry_date"][:10]
            batch_dict = dict(batch)
            batch_dict["is_expired"] = is_expired
            active_batches.append(batch_dict)

        med_dict = dict(med)
        med_dict["non_expired_stock"] = non_expired_stock
        med_dict["expired_stock"] = expired_stock
        med_dict["nearest_expiry"] = nearest_expiry
        med_dict["active_batches"] = active_batches
        results.append(med_dict)

    return results


@router.post("/{medicine_id}/batches", status_code=status.HTTP_201_CREATED)
def add_batch(
    medicine_id: str,
    body: AddBatchRequest,
    user: dict[str, Any] = Depends(require_roles("health_worker", "doctor")),
    conn=Depends(get_db),
) -> dict[str, Any]:
    med = conn.execute(
        "SELECT id FROM medicines WHERE id = ?",
        (medicine_id,),
    ).fetchone()
    if med is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Medicine not found",
        )

    expiry_str = _parse_iso_date(body.expiry_date, "expiry_date").isoformat()
    batch_number = body.batch_number.strip()
    batch_id = str(uuid.uuid4())
    now_iso = datetime.now(timezone.utc).isoformat()

    try:
        conn.execute(
            """
            INSERT INTO medicine_batches (
                id, medicine_id, batch_number, expiry_date,
                quantity_received, quantity_remaining, received_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                batch_id,
                medicine_id,
                batch_number,
                expiry_str,
                body.quantity_received,
                body.quantity_received,
                now_iso,
            ),
        )
    except sqlcipher.IntegrityError:
        conn.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Batch number already exists for this medicine",
        ) from None

    append_audit_log(
        conn,
        actor_id=user["id"],
        actor_role=user["role"],
        action="ADD_BATCH",
        resource_type="medicine_batch",
        resource_id=batch_id,
        metadata={
            "medicine_id": medicine_id,
            "batch_number": batch_number,
            "expiry_date": expiry_str,
            "quantity_received": body.quantity_received,
        },
    )
    evaluate_local_alerts(conn)
    conn.commit()

    return {
        "id": batch_id,
        "medicine_id": medicine_id,
        "batch_number": batch_number,
        "expiry_date": expiry_str,
        "quantity_received": body.quantity_received,
        "quantity_remaining": body.quantity_received,
        "received_at": now_iso,
    }


@router.post("/{medicine_id}/dispense")
def dispense_medicine(
    medicine_id: str,
    body: DispenseRequest,
    user: dict[str, Any] = Depends(require_roles("health_worker", "doctor")),
    conn=Depends(get_db),
) -> dict[str, Any]:
    if body.dispensed_date is not None:
        disp_date = _parse_iso_date(body.dispensed_date, "dispensed_date")
    else:
        disp_date = datetime.now(timezone.utc).date()

    disp_date_str = disp_date.isoformat()
    event_week = date_to_iso_week(disp_date)
    dispensed_at = f"{disp_date_str}T{datetime.now(timezone.utc).strftime('%H:%M:%S+00:00')}"

    if conn.in_transaction:
        conn.commit()
    conn.execute("BEGIN IMMEDIATE")
    try:
        med = conn.execute(
            "SELECT id FROM medicines WHERE id = ?",
            (medicine_id,),
        ).fetchone()
        if med is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Medicine not found",
            )

        if body.patient_id is not None:
            patient = conn.execute(
                "SELECT id FROM patients WHERE id = ?",
                (body.patient_id,),
            ).fetchone()
            if patient is None:
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND,
                    detail="Patient not found",
                )

        if body.health_record_id is not None:
            record = conn.execute(
                "SELECT id FROM health_records WHERE id = ?",
                (body.health_record_id,),
            ).fetchone()
            if record is None:
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND,
                    detail="Health record not found",
                )

        batches = conn.execute(
            """
            SELECT id, batch_number, expiry_date, quantity_remaining
            FROM medicine_batches
            WHERE medicine_id = ?
              AND quantity_remaining > 0
              AND expiry_date >= ?
            ORDER BY expiry_date ASC, id ASC
            """,
            (medicine_id, disp_date_str),
        ).fetchall()

        total_available = sum(int(row["quantity_remaining"]) for row in batches)
        if total_available < body.quantity:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Insufficient non-expired stock",
            )

        remaining_needed = body.quantity
        allocations: list[dict[str, Any]] = []

        for batch in batches:
            if remaining_needed <= 0:
                break
            available = int(batch["quantity_remaining"])
            deduct = min(available, remaining_needed)
            new_remaining = available - deduct

            conn.execute(
                "UPDATE medicine_batches SET quantity_remaining = ? WHERE id = ?",
                (new_remaining, batch["id"]),
            )
            conn.execute(
                """
                INSERT INTO medicine_usage_logs (
                    id, medicine_id, batch_id, patient_id, health_record_id,
                    quantity_dispensed, dispensed_by, dispensed_at, event_week
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    str(uuid.uuid4()),
                    medicine_id,
                    batch["id"],
                    body.patient_id,
                    body.health_record_id,
                    deduct,
                    user["id"],
                    dispensed_at,
                    event_week,
                ),
            )
            allocations.append(
                {
                    "batch_id": batch["id"],
                    "batch_number": batch["batch_number"],
                    "expiry_date": batch["expiry_date"][:10],
                    "quantity_deducted": deduct,
                }
            )
            remaining_needed -= deduct

        append_audit_log(
            conn,
            actor_id=user["id"],
            actor_role=user["role"],
            action="DISPENSE_MED",
            resource_type="medicine",
            resource_id=medicine_id,
            metadata={
                "total_dispensed": body.quantity,
                "patient_id": body.patient_id,
                "health_record_id": body.health_record_id,
                "event_week": event_week,
                "allocations": allocations,
            },
        )
        evaluate_local_alerts(conn, today=disp_date)
        conn.commit()
    except Exception:
        if conn.in_transaction:
            conn.rollback()
        raise

    return {
        "medicine_id": medicine_id,
        "total_dispensed": body.quantity,
        "allocations": allocations,
    }
