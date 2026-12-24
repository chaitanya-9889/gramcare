"""Node health and LOCKED <-> UNLOCKED lifecycle endpoints."""

from __future__ import annotations

import os
import uuid
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field

from app.db.database import get_db, open_db_connection
from app.db.schema import init_schema
from app.security.auth import hash_password, require_roles
from app.security.key_provider import node_state
from app.services.audit import append_audit_log

router = APIRouter(tags=["node"])


class NodeSetupRequest(BaseModel):
    passphrase: str = Field(min_length=8)
    admin_username: str = Field(min_length=3, max_length=64)
    admin_password: str = Field(min_length=8)
    admin_full_name: str = Field(min_length=1, max_length=128)


class NodeUnlockRequest(BaseModel):
    passphrase: str = Field(min_length=1)


def _clinic_id() -> str:
    return os.getenv("CLINIC_ID", "unconfigured")


@router.get("/health")
def health() -> dict[str, Any]:
    return {
        "status": "ok",
        "service": "local-node",
        "project": "gramcare",
        "clinic_id": _clinic_id(),
        "node_state": node_state.state,
        "initialized": node_state.is_initialized(),
    }


@router.post("/api/v1/node/setup", status_code=status.HTTP_201_CREATED)
def setup_node(body: NodeSetupRequest) -> dict[str, Any]:
    if node_state.is_initialized():
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Node is already initialized",
        )

    clinic_id = _clinic_id()
    admin_id = str(uuid.uuid4())
    keyfile_created = False
    conn = None

    try:
        node_state.initialize(body.passphrase)
        keyfile_created = True
        conn = open_db_connection()
        init_schema(conn)

        from datetime import datetime, timezone

        now_iso = datetime.now(timezone.utc).isoformat()
        conn.execute(
            """
            INSERT INTO users (
                id, username, password_hash, role, full_name, patient_id, is_active, created_at
            )
            VALUES (?, ?, ?, 'doctor', ?, NULL, 1, ?)
            """,
            (
                admin_id,
                body.admin_username.strip(),
                hash_password(body.admin_password),
                body.admin_full_name.strip(),
                now_iso,
            ),
        )
        append_audit_log(
            conn,
            actor_id=admin_id,
            actor_role="doctor",
            action="SETUP_NODE",
            resource_type="node",
            resource_id=clinic_id,
            metadata={"admin_username": body.admin_username.strip()},
        )
        append_audit_log(
            conn,
            actor_id=admin_id,
            actor_role="doctor",
            action="UNLOCK_NODE",
            resource_type="node",
            resource_id=clinic_id,
            metadata={},
        )
        conn.commit()
    except FileExistsError:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Node is already initialized",
        ) from None
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from None
    except Exception:
        node_state.lock()
        if keyfile_created:
            keyfile_path = getattr(node_state.provider, "keyfile_path", None)
            if keyfile_path is not None and keyfile_path.exists():
                try:
                    keyfile_path.unlink()
                except OSError:
                    pass
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to initialize encrypted clinic database",
        ) from None
    finally:
        if conn is not None:
            conn.close()

    return {
        "status": "ok",
        "node_state": node_state.state,
        "initialized": True,
        "clinic_id": clinic_id,
        "admin_user_id": admin_id,
    }


@router.post("/api/v1/node/unlock")
def unlock_node(body: NodeUnlockRequest) -> dict[str, Any]:
    if not node_state.is_initialized():
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Node is not initialized",
        )

    clinic_id = _clinic_id()
    try:
        node_state.unlock(body.passphrase)
    except ValueError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid passphrase",
        ) from None
    except FileNotFoundError:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Node is not initialized",
        ) from None

    conn = None
    try:
        conn = open_db_connection()
        init_schema(conn)
        append_audit_log(
            conn,
            actor_id="system",
            actor_role="system",
            action="UNLOCK_NODE",
            resource_type="node",
            resource_id=clinic_id,
            metadata={},
        )
        conn.commit()
    except Exception:
        node_state.lock()
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to open encrypted clinic database",
        ) from None
    finally:
        if conn is not None:
            conn.close()

    return {
        "status": "ok",
        "node_state": node_state.state,
        "clinic_id": clinic_id,
    }


@router.post("/api/v1/node/lock")
def lock_node(
    user: dict[str, Any] = Depends(require_roles("doctor")),
    conn=Depends(get_db),
) -> dict[str, Any]:
    clinic_id = _clinic_id()
    append_audit_log(
        conn,
        actor_id=user["id"],
        actor_role=user["role"],
        action="LOCK_NODE",
        resource_type="node",
        resource_id=clinic_id,
        metadata={},
    )
    conn.commit()
    node_state.lock()
    return {
        "status": "ok",
        "node_state": node_state.state,
        "clinic_id": clinic_id,
    }
