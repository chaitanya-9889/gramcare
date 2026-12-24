"""Patient registration and clinical encounter record endpoints."""

from __future__ import annotations

import uuid
from datetime import date, datetime, timezone
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field
from sqlcipher3 import dbapi2 as sqlcipher

from app.db.database import get_db
from app.security.auth import get_current_user, require_roles
from app.services.alerts import (
    check_disease_surge,
    date_to_iso_week,
    is_notifiable_diagnosis,
    raise_notifiable_alert,
)
from app.services.audit import append_audit_log

router = APIRouter(prefix="/api/v1/patients", tags=["patients"])

PATIENT_PATCH_COLUMNS: dict[str, bool] = {
    "mrn": False,
    "full_name": False,
    "dob": False,
    "sex": False,
    "phone": True,
    "village": True,
}


class CreatePatientRequest(BaseModel):
    mrn: str = Field(min_length=1, max_length=64)
    full_name: str = Field(min_length=1, max_length=128)
    dob: str
    sex: str = Field(min_length=1, max_length=32)
    phone: str | None = None
    village: str | None = None


class UpdatePatientRequest(BaseModel):
    mrn: str | None = Field(default=None, min_length=1, max_length=64)
    full_name: str | None = Field(default=None, min_length=1, max_length=128)
    dob: str | None = None
    sex: str | None = Field(default=None, min_length=1, max_length=32)
    phone: str | None = None
    village: str | None = None


class CreateHealthRecordRequest(BaseModel):
    diagnosis_code: str = Field(min_length=1, max_length=64)
    diagnosis_name: str = Field(min_length=1, max_length=128)
    is_notifiable: bool = False
    symptoms: str | None = None
    notes: str | None = None
    event_date: str | None = None


def _parse_date(value: str, field_name: str) -> str:
    try:
        return date.fromisoformat(value).isoformat()
    except ValueError:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid ISO date for {field_name} (expected YYYY-MM-DD)",
        ) from None


def _serialize_record(row) -> dict[str, Any]:
    data = dict(row)
    data["is_notifiable"] = bool(data["is_notifiable"])
    return data


def _authorize_patient_read(user: dict[str, Any], patient_id: str) -> None:
    if user["role"] in ("health_worker", "doctor"):
        return
    if user["role"] == "patient" and user.get("patient_id") == patient_id:
        return
    raise HTTPException(
        status_code=status.HTTP_403_FORBIDDEN,
        detail="Insufficient permissions to access this patient",
    )


@router.post("", status_code=status.HTTP_201_CREATED)
def create_patient(
    body: CreatePatientRequest,
    user: dict[str, Any] = Depends(require_roles("health_worker", "doctor")),
    conn=Depends(get_db),
) -> dict[str, Any]:
    dob_iso = _parse_date(body.dob, "dob")
    patient_id = str(uuid.uuid4())
    now_iso = datetime.now(timezone.utc).isoformat()
    mrn = body.mrn.strip()
    full_name = body.full_name.strip()
    sex = body.sex.strip()

    try:
        conn.execute(
            """
            INSERT INTO patients (
                id, mrn, full_name, dob, sex, phone, village, created_by, created_at, updated_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                patient_id,
                mrn,
                full_name,
                dob_iso,
                sex,
                body.phone,
                body.village,
                user["id"],
                now_iso,
                now_iso,
            ),
        )
    except sqlcipher.IntegrityError:
        conn.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Patient with this MRN already exists",
        ) from None

    append_audit_log(
        conn,
        actor_id=user["id"],
        actor_role=user["role"],
        action="CREATE_PATIENT",
        resource_type="patient",
        resource_id=patient_id,
        metadata={"mrn": mrn},
    )
    conn.commit()

    return {
        "id": patient_id,
        "mrn": mrn,
        "full_name": full_name,
        "dob": dob_iso,
        "sex": sex,
        "phone": body.phone,
        "village": body.village,
        "created_by": user["id"],
        "created_at": now_iso,
        "updated_at": now_iso,
    }


@router.get("")
def list_patients(
    user: dict[str, Any] = Depends(require_roles("health_worker", "doctor")),
    conn=Depends(get_db),
) -> list[dict[str, Any]]:
    rows = conn.execute(
        """
        SELECT id, mrn, full_name, dob, sex, phone, village, created_by, created_at, updated_at
        FROM patients
        ORDER BY created_at DESC
        """
    ).fetchall()
    append_audit_log(
        conn,
        actor_id=user["id"],
        actor_role=user["role"],
        action="LIST_PATIENTS",
        resource_type="patient",
        resource_id=None,
        metadata={"count": len(rows)},
    )
    conn.commit()
    return [dict(row) for row in rows]


@router.get("/{patient_id}")
def get_patient(
    patient_id: str,
    user: dict[str, Any] = Depends(get_current_user),
    conn=Depends(get_db),
) -> dict[str, Any]:
    _authorize_patient_read(user, patient_id)
    row = conn.execute(
        """
        SELECT id, mrn, full_name, dob, sex, phone, village, created_by, created_at, updated_at
        FROM patients
        WHERE id = ?
        """,
        (patient_id,),
    ).fetchone()
    if row is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Patient not found",
        )

    append_audit_log(
        conn,
        actor_id=user["id"],
        actor_role=user["role"],
        action="VIEW_PATIENT",
        resource_type="patient",
        resource_id=patient_id,
        metadata={},
    )
    conn.commit()
    return dict(row)


@router.patch("/{patient_id}")
def update_patient(
    patient_id: str,
    body: UpdatePatientRequest,
    user: dict[str, Any] = Depends(require_roles("health_worker", "doctor")),
    conn=Depends(get_db),
) -> dict[str, Any]:
    existing = conn.execute(
        "SELECT id FROM patients WHERE id = ?",
        (patient_id,),
    ).fetchone()
    if existing is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Patient not found",
        )

    updates: dict[str, Any] = {}
    for field_name in body.model_fields_set:
        if field_name not in PATIENT_PATCH_COLUMNS:
            continue
        value = getattr(body, field_name)
        nullable = PATIENT_PATCH_COLUMNS[field_name]
        if value is None and not nullable:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Field '{field_name}' cannot be null",
            )
        if field_name == "dob" and value is not None:
            value = _parse_date(value, "dob")
        elif isinstance(value, str) and field_name in ("mrn", "full_name", "sex"):
            value = value.strip()
        updates[field_name] = value

    if not updates:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="No updatable fields provided",
        )

    now_iso = datetime.now(timezone.utc).isoformat()
    updates["updated_at"] = now_iso

    set_clause = ", ".join(f"{col} = ?" for col in updates)
    params = [*updates.values(), patient_id]

    try:
        conn.execute(f"UPDATE patients SET {set_clause} WHERE id = ?", params)
    except sqlcipher.IntegrityError:
        conn.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Patient with this MRN already exists",
        ) from None

    append_audit_log(
        conn,
        actor_id=user["id"],
        actor_role=user["role"],
        action="UPDATE_PATIENT",
        resource_type="patient",
        resource_id=patient_id,
        metadata={"updated_fields": sorted(k for k in updates if k != "updated_at")},
    )
    conn.commit()

    updated = conn.execute(
        """
        SELECT id, mrn, full_name, dob, sex, phone, village, created_by, created_at, updated_at
        FROM patients
        WHERE id = ?
        """,
        (patient_id,),
    ).fetchone()
    return dict(updated)


@router.post("/{patient_id}/records", status_code=status.HTTP_201_CREATED)
def create_health_record(
    patient_id: str,
    body: CreateHealthRecordRequest,
    user: dict[str, Any] = Depends(require_roles("health_worker", "doctor")),
    conn=Depends(get_db),
) -> dict[str, Any]:
    patient = conn.execute(
        "SELECT id FROM patients WHERE id = ?",
        (patient_id,),
    ).fetchone()
    if patient is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Patient not found",
        )

    if body.event_date is not None:
        event_date_str = _parse_date(body.event_date, "event_date")
        event_d = date.fromisoformat(event_date_str)
    else:
        event_d = datetime.now(timezone.utc).date()
        event_date_str = event_d.isoformat()

    event_week = date_to_iso_week(event_d)
    diagnosis_code = body.diagnosis_code.strip()
    diagnosis_name = body.diagnosis_name.strip()
    notifiable = is_notifiable_diagnosis(diagnosis_name, body.is_notifiable)
    notifiable_int = 1 if notifiable else 0
    record_id = str(uuid.uuid4())
    now_iso = datetime.now(timezone.utc).isoformat()

    conn.execute(
        """
        INSERT INTO health_records (
            id, patient_id, diagnosis_code, diagnosis_name, is_notifiable,
            symptoms, notes, recorded_by, event_date, event_week, created_at
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            record_id,
            patient_id,
            diagnosis_code,
            diagnosis_name,
            notifiable_int,
            body.symptoms,
            body.notes,
            user["id"],
            event_date_str,
            event_week,
            now_iso,
        ),
    )

    append_audit_log(
        conn,
        actor_id=user["id"],
        actor_role=user["role"],
        action="CREATE_RECORD",
        resource_type="health_record",
        resource_id=record_id,
        metadata={
            "patient_id": patient_id,
            "diagnosis_code": diagnosis_code,
            "is_notifiable": notifiable,
            "event_week": event_week,
        },
    )

    if notifiable:
        raise_notifiable_alert(conn, record_id, diagnosis_name, event_week)
    check_disease_surge(conn, diagnosis_name, event_week)
    conn.commit()

    return {
        "id": record_id,
        "patient_id": patient_id,
        "diagnosis_code": diagnosis_code,
        "diagnosis_name": diagnosis_name,
        "is_notifiable": notifiable,
        "symptoms": body.symptoms,
        "notes": body.notes,
        "recorded_by": user["id"],
        "event_date": event_date_str,
        "event_week": event_week,
        "created_at": now_iso,
    }


@router.get("/{patient_id}/records")
def list_health_records(
    patient_id: str,
    user: dict[str, Any] = Depends(get_current_user),
    conn=Depends(get_db),
) -> list[dict[str, Any]]:
    _authorize_patient_read(user, patient_id)
    patient = conn.execute(
        "SELECT id FROM patients WHERE id = ?",
        (patient_id,),
    ).fetchone()
    if patient is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Patient not found",
        )

    rows = conn.execute(
        """
        SELECT id, patient_id, diagnosis_code, diagnosis_name, is_notifiable,
               symptoms, notes, recorded_by, event_date, event_week, created_at
        FROM health_records
        WHERE patient_id = ?
        ORDER BY event_date DESC, created_at DESC
        """,
        (patient_id,),
    ).fetchall()

    append_audit_log(
        conn,
        actor_id=user["id"],
        actor_role=user["role"],
        action="VIEW_RECORD",
        resource_type="health_record",
        resource_id=patient_id,
        metadata={"count": len(rows)},
    )
    conn.commit()
    return [_serialize_record(row) for row in rows]
