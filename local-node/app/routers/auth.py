"""Offline login and user provisioning endpoints."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field
from sqlcipher3 import dbapi2 as sqlcipher

from app.db.database import get_db
from app.security.auth import (
    create_access_token,
    hash_password,
    require_roles,
    verify_password,
)
from app.services.audit import append_audit_log

router = APIRouter(prefix="/api/v1/auth", tags=["auth"])


class LoginRequest(BaseModel):
    username: str = Field(min_length=1)
    password: str = Field(min_length=1)


class CreateUserRequest(BaseModel):
    username: str = Field(min_length=3, max_length=64)
    password: str = Field(min_length=8)
    role: Literal["patient", "health_worker", "doctor"]
    full_name: str = Field(min_length=1, max_length=128)
    patient_id: str | None = None


@router.post("/login")
def login(body: LoginRequest, conn=Depends(get_db)) -> dict[str, Any]:
    row = conn.execute(
        """
        SELECT id, username, password_hash, role, full_name, patient_id, is_active
        FROM users
        WHERE username = ?
        """,
        (body.username.strip(),),
    ).fetchone()

    if row is None or not row["is_active"] or not verify_password(body.password, row["password_hash"]):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password",
        )

    user_info = {
        "id": row["id"],
        "username": row["username"],
        "role": row["role"],
        "full_name": row["full_name"],
        "patient_id": row["patient_id"],
    }
    token = create_access_token(user_info)

    append_audit_log(
        conn,
        actor_id=row["id"],
        actor_role=row["role"],
        action="LOGIN",
        resource_type="user",
        resource_id=row["id"],
        metadata={"username": row["username"]},
    )
    conn.commit()

    return {
        "access_token": token,
        "token_type": "bearer",
        "user": user_info,
    }


@router.post("/users", status_code=status.HTTP_201_CREATED)
def create_user(
    body: CreateUserRequest,
    current_user: dict[str, Any] = Depends(require_roles("doctor")),
    conn=Depends(get_db),
) -> dict[str, Any]:
    if body.patient_id is not None:
        patient_row = conn.execute(
            "SELECT id FROM patients WHERE id = ?",
            (body.patient_id,),
        ).fetchone()
        if patient_row is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Linked patient not found",
            )

    user_id = str(uuid.uuid4())
    now_iso = datetime.now(timezone.utc).isoformat()
    username = body.username.strip()
    full_name = body.full_name.strip()

    try:
        conn.execute(
            """
            INSERT INTO users (
                id, username, password_hash, role, full_name, patient_id, is_active, created_at
            )
            VALUES (?, ?, ?, ?, ?, ?, 1, ?)
            """,
            (
                user_id,
                username,
                hash_password(body.password),
                body.role,
                full_name,
                body.patient_id,
                now_iso,
            ),
        )
    except sqlcipher.IntegrityError:
        conn.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Username already exists",
        ) from None

    append_audit_log(
        conn,
        actor_id=current_user["id"],
        actor_role=current_user["role"],
        action="CREATE_USER",
        resource_type="user",
        resource_id=user_id,
        metadata={
            "username": username,
            "role": body.role,
            "patient_id": body.patient_id,
        },
    )
    conn.commit()

    return {
        "id": user_id,
        "username": username,
        "role": body.role,
        "full_name": full_name,
        "patient_id": body.patient_id,
        "is_active": True,
        "created_at": now_iso,
    }
