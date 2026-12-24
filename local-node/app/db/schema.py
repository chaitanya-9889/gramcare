"""Idempotent 10-table SQLCipher schema for gramcare local clinic nodes."""

from __future__ import annotations

SCHEMA_STATEMENTS: tuple[str, ...] = (
    """
    CREATE TABLE IF NOT EXISTS patients (
        id TEXT PRIMARY KEY,
        mrn TEXT UNIQUE NOT NULL,
        full_name TEXT NOT NULL,
        dob TEXT NOT NULL,
        sex TEXT NOT NULL,
        phone TEXT,
        village TEXT,
        created_by TEXT NOT NULL,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS users (
        id TEXT PRIMARY KEY,
        username TEXT UNIQUE NOT NULL,
        password_hash TEXT NOT NULL,
        role TEXT CHECK(role IN ('patient','health_worker','doctor')) NOT NULL,
        full_name TEXT NOT NULL,
        patient_id TEXT NULL REFERENCES patients(id),
        is_active INTEGER DEFAULT 1,
        created_at TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS health_records (
        id TEXT PRIMARY KEY,
        patient_id TEXT NOT NULL REFERENCES patients(id),
        diagnosis_code TEXT NOT NULL,
        diagnosis_name TEXT NOT NULL,
        is_notifiable INTEGER NOT NULL DEFAULT 0,
        symptoms TEXT,
        notes TEXT,
        recorded_by TEXT NOT NULL,
        event_date TEXT NOT NULL,
        event_week TEXT NOT NULL,
        created_at TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS medicines (
        id TEXT PRIMARY KEY,
        sku TEXT UNIQUE NOT NULL,
        name TEXT NOT NULL,
        unit TEXT NOT NULL,
        reorder_threshold_days INTEGER NOT NULL DEFAULT 14,
        created_at TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS medicine_batches (
        id TEXT PRIMARY KEY,
        medicine_id TEXT NOT NULL REFERENCES medicines(id),
        batch_number TEXT NOT NULL,
        expiry_date TEXT NOT NULL,
        quantity_received INTEGER NOT NULL,
        quantity_remaining INTEGER NOT NULL,
        received_at TEXT NOT NULL,
        UNIQUE(medicine_id, batch_number)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS medicine_usage_logs (
        id TEXT PRIMARY KEY,
        medicine_id TEXT NOT NULL REFERENCES medicines(id),
        batch_id TEXT NOT NULL REFERENCES medicine_batches(id),
        patient_id TEXT NULL REFERENCES patients(id),
        health_record_id TEXT NULL REFERENCES health_records(id),
        quantity_dispensed INTEGER NOT NULL,
        dispensed_by TEXT NOT NULL,
        dispensed_at TEXT NOT NULL,
        event_week TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS sync_outbox (
        batch_id TEXT PRIMARY KEY,
        clinic_id TEXT NOT NULL,
        event_week TEXT NOT NULL,
        payload_json TEXT NOT NULL,
        status TEXT CHECK(status IN ('pending','sent','acknowledged','failed')) NOT NULL DEFAULT 'pending',
        retry_count INTEGER NOT NULL DEFAULT 0,
        last_error TEXT,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS consultations (
        id TEXT PRIMARY KEY,
        patient_id TEXT NOT NULL REFERENCES patients(id),
        health_record_id TEXT NULL REFERENCES health_records(id),
        chief_complaint TEXT NOT NULL,
        clinical_summary TEXT NOT NULL,
        consent_recorded INTEGER NOT NULL CHECK(consent_recorded IN (0,1)),
        consent_timestamp TEXT,
        consent_captured_by TEXT,
        status TEXT CHECK(status IN ('queued','synced','replied','reviewed')) NOT NULL DEFAULT 'queued',
        doctor_reply TEXT,
        replied_at TEXT,
        reviewed_by TEXT,
        reviewed_at TEXT,
        created_by TEXT NOT NULL,
        created_at TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS local_alerts (
        id TEXT PRIMARY KEY,
        alert_type TEXT CHECK(alert_type IN ('stockout_risk','expiring_batch','notifiable_case','disease_surge')) NOT NULL,
        severity TEXT CHECK(severity IN ('low','medium','high','critical')) NOT NULL,
        reference_id TEXT,
        message TEXT NOT NULL,
        status TEXT CHECK(status IN ('open','acknowledged','resolved')) NOT NULL DEFAULT 'open',
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS audit_logs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        timestamp TEXT NOT NULL,
        actor_id TEXT NOT NULL,
        actor_role TEXT NOT NULL,
        action TEXT NOT NULL,
        resource_type TEXT NOT NULL,
        resource_id TEXT,
        metadata_json TEXT NOT NULL,
        prev_hash TEXT NOT NULL,
        entry_hash TEXT NOT NULL
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_health_records_patient_id ON health_records(patient_id)",
    "CREATE INDEX IF NOT EXISTS idx_health_records_event_week ON health_records(event_week)",
    "CREATE INDEX IF NOT EXISTS idx_medicine_batches_fefo ON medicine_batches(medicine_id, expiry_date)",
    "CREATE INDEX IF NOT EXISTS idx_medicine_usage_logs_med_date ON medicine_usage_logs(medicine_id, dispensed_at)",
    "CREATE INDEX IF NOT EXISTS idx_local_alerts_dedup ON local_alerts(status, alert_type, reference_id)",
)


def init_schema(conn) -> None:
    """Create all 10 encrypted local tables and supporting indexes idempotently."""
    for statement in SCHEMA_STATEMENTS:
        conn.execute(statement)
    conn.commit()
