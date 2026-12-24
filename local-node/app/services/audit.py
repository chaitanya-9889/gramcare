"""SHA-256 hash-chained, tamper-evident audit logging for gramcare local-node."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from typing import Any

GENESIS_HASH = "0" * 64


def _compute_entry_hash(
    prev_hash: str,
    timestamp: str,
    actor_id: str,
    actor_role: str,
    action: str,
    resource_type: str,
    resource_id: str | None,
    metadata_json: str,
) -> str:
    canonical = json.dumps(
        {
            "timestamp": timestamp,
            "actor_id": actor_id,
            "actor_role": actor_role,
            "action": action,
            "resource_type": resource_type,
            "resource_id": resource_id,
            "metadata_json": metadata_json,
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(f"{prev_hash}|{canonical}".encode("utf-8")).hexdigest()


def append_audit_log(
    conn,
    actor_id: str,
    actor_role: str,
    action: str,
    resource_type: str,
    resource_id: str | None = None,
    metadata: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Append an entry chained to the latest audit_logs hash on the active connection.

    Caller controls transaction commit so business writes and audit logs stay atomic.
    """
    latest = conn.execute(
        "SELECT entry_hash FROM audit_logs ORDER BY id DESC LIMIT 1"
    ).fetchone()
    prev_hash = latest["entry_hash"] if latest is not None else GENESIS_HASH

    timestamp = datetime.now(timezone.utc).isoformat()
    metadata_json = json.dumps(
        {} if metadata is None else metadata,
        sort_keys=True,
        separators=(",", ":"),
    )
    entry_hash = _compute_entry_hash(
        prev_hash=prev_hash,
        timestamp=timestamp,
        actor_id=actor_id,
        actor_role=actor_role,
        action=action,
        resource_type=resource_type,
        resource_id=resource_id,
        metadata_json=metadata_json,
    )

    cursor = conn.execute(
        """
        INSERT INTO audit_logs (
            timestamp, actor_id, actor_role, action,
            resource_type, resource_id, metadata_json,
            prev_hash, entry_hash
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            timestamp,
            actor_id,
            actor_role,
            action,
            resource_type,
            resource_id,
            metadata_json,
            prev_hash,
            entry_hash,
        ),
    )

    return {
        "id": cursor.lastrowid,
        "timestamp": timestamp,
        "actor_id": actor_id,
        "actor_role": actor_role,
        "action": action,
        "resource_type": resource_type,
        "resource_id": resource_id,
        "metadata_json": metadata_json,
        "prev_hash": prev_hash,
        "entry_hash": entry_hash,
    }


def verify_audit_chain(conn) -> dict[str, Any]:
    """Walk all audit_logs entries in ascending order and verify hash-chain integrity."""
    rows = conn.execute(
        """
        SELECT id, timestamp, actor_id, actor_role, action,
               resource_type, resource_id, metadata_json,
               prev_hash, entry_hash
        FROM audit_logs
        ORDER BY id ASC
        """
    ).fetchall()

    expected_prev_hash = GENESIS_HASH
    checked = 0

    for row in rows:
        checked += 1
        if row["prev_hash"] != expected_prev_hash:
            return {
                "valid": False,
                "checked_entries": checked,
                "tampered_entry_id": row["id"],
                "reason": "prev_hash linkage mismatch",
            }

        recomputed = _compute_entry_hash(
            prev_hash=row["prev_hash"],
            timestamp=row["timestamp"],
            actor_id=row["actor_id"],
            actor_role=row["actor_role"],
            action=row["action"],
            resource_type=row["resource_type"],
            resource_id=row["resource_id"],
            metadata_json=row["metadata_json"],
        )
        if row["entry_hash"] != recomputed:
            return {
                "valid": False,
                "checked_entries": checked,
                "tampered_entry_id": row["id"],
                "reason": "entry_hash content mismatch",
            }

        expected_prev_hash = row["entry_hash"]

    return {
        "valid": True,
        "checked_entries": checked,
    }
