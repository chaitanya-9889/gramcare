"""SQLCipher encrypted database connection helpers for gramcare local-node."""

from __future__ import annotations

import re
from collections.abc import Generator
from pathlib import Path

from fastapi import HTTPException, status
from sqlcipher3 import dbapi2 as sqlcipher

from app.security.key_provider import node_state

HEX_KEY_PATTERN = re.compile(r"^[0-9a-fA-F]{64}$")


def get_db_path() -> Path:
    data_dir = node_state.data_dir
    data_dir.mkdir(parents=True, exist_ok=True)
    return data_dir / "clinic.db"


def open_db_connection() -> sqlcipher.Connection:
    """Open and verify the SQLCipher database using the RAM key from node_state."""
    if not node_state.is_unlocked():
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Node is LOCKED",
        )

    try:
        db_key = node_state.get_db_key()
    except RuntimeError:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Node is LOCKED",
        ) from None

    if not HEX_KEY_PATTERN.fullmatch(db_key):
        raise RuntimeError("Database key in RAM is not a valid 64-character hex string")

    conn = sqlcipher.connect(
        str(get_db_path()),
        timeout=10.0,
        check_same_thread=False,
    )
    try:
        conn.row_factory = sqlcipher.Row
        conn.execute(f"PRAGMA key = \"x'{db_key}'\"")
        conn.execute("PRAGMA cipher_compatibility = 4")
        conn.execute("PRAGMA foreign_keys = ON")
        conn.execute("PRAGMA busy_timeout = 5000")
        conn.execute("SELECT count(*) FROM sqlite_master;").fetchone()
    except Exception:
        conn.close()
        raise

    return conn


def get_db() -> Generator[sqlcipher.Connection, None, None]:
    """FastAPI dependency yielding an authenticated SQLCipher connection."""
    conn = open_db_connection()
    try:
        yield conn
    finally:
        conn.close()
