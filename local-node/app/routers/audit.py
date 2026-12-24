"""Doctor-only tamper-evident audit log inspection and verification endpoints."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, Query

from app.db.database import get_db
from app.security.auth import require_roles
from app.services.audit import verify_audit_chain

router = APIRouter(prefix="/api/v1/audit", tags=["audit"])


@router.get("")
def list_audit_logs(
    limit: int = Query(default=200, ge=1, le=1000),
    user: dict[str, Any] = Depends(require_roles("doctor")),
    conn=Depends(get_db),
) -> list[dict[str, Any]]:
    rows = conn.execute(
        """
        SELECT id, timestamp, actor_id, actor_role, action,
               resource_type, resource_id, metadata_json,
               prev_hash, entry_hash
        FROM audit_logs
        ORDER BY id DESC
        LIMIT ?
        """,
        (limit,),
    ).fetchall()
    return [dict(row) for row in rows]


@router.get("/verify")
def verify_audit(
    user: dict[str, Any] = Depends(require_roles("doctor")),
    conn=Depends(get_db),
) -> dict[str, Any]:
    return verify_audit_chain(conn)
