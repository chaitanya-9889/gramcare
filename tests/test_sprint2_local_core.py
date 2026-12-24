"""Comprehensive offline pytest suite for the Sprint 2 gramcare local clinic node."""

from __future__ import annotations

import json
import sqlite3
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

REPO_ROOT = Path(__file__).resolve().parent.parent
LOCAL_NODE_DIR = REPO_ROOT / "local-node"
if str(LOCAL_NODE_DIR) not in sys.path:
    sys.path.insert(0, str(LOCAL_NODE_DIR))

from app.db.database import open_db_connection  # noqa: E402
from app.main import app  # noqa: E402
from app.security.key_provider import (  # noqa: E402
    PassphraseKeyProvider,
    TPMKeyProvider,
    node_state,
)

TEST_PASSPHRASE = "Correct-Clinic-Passphrase-2026!"
DOC_USERNAME = "dr_rao"
DOC_PASSWORD = "Doctor-Password-123!"
HW_USERNAME = "nurse_meena"
HW_PASSWORD = "Worker-Password-123!"
PAT_A_USERNAME = "patient_asha"
PAT_A_PASSWORD = "PatientA-Password-123!"
PAT_B_USERNAME = "patient_ravi"
PAT_B_PASSWORD = "PatientB-Password-123!"


@pytest.fixture()
def client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    monkeypatch.setenv("CLINIC_ID", "clinic-test")
    monkeypatch.setenv("JWT_SECRET", "test-jwt-secret-not-for-production-32bytes")

    node_state.set_provider(PassphraseKeyProvider(data_dir=tmp_path))
    node_state.lock()

    try:
        with TestClient(app) as test_client:
            yield test_client
    finally:
        node_state.lock()
        node_state.set_provider(PassphraseKeyProvider())


def _setup_node(client: TestClient) -> dict:
    resp = client.post(
        "/api/v1/node/setup",
        json={
            "passphrase": TEST_PASSPHRASE,
            "admin_username": DOC_USERNAME,
            "admin_password": DOC_PASSWORD,
            "admin_full_name": "Dr. Rao",
        },
    )
    assert resp.status_code == 201, resp.text
    return resp.json()


def _login(client: TestClient, username: str, password: str) -> dict[str, str]:
    resp = client.post(
        "/api/v1/auth/login",
        json={"username": username, "password": password},
    )
    assert resp.status_code == 200, resp.text
    token = resp.json()["access_token"]
    return {"Authorization": f"Bearer {token}"}


def _create_user(
    client: TestClient,
    headers: dict[str, str],
    *,
    username: str,
    password: str,
    role: str,
    full_name: str,
    patient_id: str | None = None,
) -> dict:
    resp = client.post(
        "/api/v1/auth/users",
        headers=headers,
        json={
            "username": username,
            "password": password,
            "role": role,
            "full_name": full_name,
            "patient_id": patient_id,
        },
    )
    assert resp.status_code == 201, resp.text
    return resp.json()


def _create_patient(
    client: TestClient,
    headers: dict[str, str],
    *,
    mrn: str,
    full_name: str,
    dob: str = "1990-05-12",
    sex: str = "F",
    village: str = "Rampur",
) -> dict:
    resp = client.post(
        "/api/v1/patients",
        headers=headers,
        json={
            "mrn": mrn,
            "full_name": full_name,
            "dob": dob,
            "sex": sex,
            "village": village,
        },
    )
    assert resp.status_code == 201, resp.text
    return resp.json()


def test_boot_lock_and_key_provider_lifecycle(client: TestClient, tmp_path: Path) -> None:
    health = client.get("/health")
    assert health.status_code == 200
    health_data = health.json()
    assert health_data["node_state"] == "LOCKED"
    assert health_data["initialized"] is False
    assert health_data["clinic_id"] == "clinic-test"

    # Clinical and auth routes must return HTTP 503 while LOCKED.
    assert (
        client.post(
            "/api/v1/auth/login",
            json={"username": DOC_USERNAME, "password": DOC_PASSWORD},
        ).status_code
        == 503
    )
    assert client.get("/api/v1/patients").status_code == 503
    assert client.get("/api/v1/medicines").status_code == 503

    setup_data = _setup_node(client)
    assert setup_data["node_state"] == "UNLOCKED"
    assert setup_data["initialized"] is True

    keyfile = tmp_path / "keyfile.enc"
    db_file = tmp_path / "clinic.db"
    assert keyfile.exists()
    assert db_file.exists()

    keyfile_text = keyfile.read_text(encoding="utf-8")
    keyfile_json = json.loads(keyfile_text)
    assert {"salt", "nonce", "ciphertext", "kdf", "iterations"} <= set(keyfile_json.keys())
    assert TEST_PASSPHRASE not in keyfile_text
    assert node_state.get_db_key() not in keyfile_text

    # Confirm clinic.db is genuinely encrypted at rest (not plaintext SQLite).
    raw_bytes = db_file.read_bytes()
    assert b"SQLite format 3\x00" not in raw_bytes

    plain_conn = sqlite3.connect(str(db_file))
    try:
        with pytest.raises(sqlite3.DatabaseError):
            plain_conn.execute("SELECT count(*) FROM sqlite_master;").fetchall()
    finally:
        plain_conn.close()

    # Repeating setup must return 409 Conflict.
    repeat_setup = client.post(
        "/api/v1/node/setup",
        json={
            "passphrase": TEST_PASSPHRASE,
            "admin_username": "second_doc",
            "admin_password": DOC_PASSWORD,
            "admin_full_name": "Second Doc",
        },
    )
    assert repeat_setup.status_code == 409

    # Lock as doctor and verify LOCKED behavior returns.
    doc_headers = _login(client, DOC_USERNAME, DOC_PASSWORD)
    lock_resp = client.post("/api/v1/node/lock", headers=doc_headers)
    assert lock_resp.status_code == 200
    assert lock_resp.json()["node_state"] == "LOCKED"

    locked_health = client.get("/health").json()
    assert locked_health["node_state"] == "LOCKED"
    assert locked_health["initialized"] is True
    assert client.get("/api/v1/patients", headers=doc_headers).status_code == 503
    assert client.get("/api/v1/medicines", headers=doc_headers).status_code == 503
    assert (
        client.post(
            "/api/v1/auth/login",
            json={"username": DOC_USERNAME, "password": DOC_PASSWORD},
        ).status_code
        == 503
    )

    # Wrong passphrase fails with 401 and keeps node LOCKED.
    bad_unlock = client.post(
        "/api/v1/node/unlock",
        json={"passphrase": "Wrong-Passphrase-999!"},
    )
    assert bad_unlock.status_code == 401
    assert client.get("/api/v1/patients", headers=doc_headers).status_code == 503

    # Correct passphrase restores UNLOCKED state.
    good_unlock = client.post(
        "/api/v1/node/unlock",
        json={"passphrase": TEST_PASSPHRASE},
    )
    assert good_unlock.status_code == 200
    assert good_unlock.json()["node_state"] == "UNLOCKED"
    assert client.get("/api/v1/patients", headers=doc_headers).status_code == 200


def test_tpm_key_provider_raises_not_implemented() -> None:
    tpm = TPMKeyProvider()
    with pytest.raises(NotImplementedError):
        tpm.is_initialized()
    with pytest.raises(NotImplementedError):
        tpm.is_unlocked()
    with pytest.raises(NotImplementedError):
        tpm.initialize("edge-passphrase")
    with pytest.raises(NotImplementedError):
        tpm.unlock("edge-passphrase")
    with pytest.raises(NotImplementedError):
        tpm.lock()
    with pytest.raises(NotImplementedError):
        tpm.get_db_key()


def test_offline_jwt_auth_and_rbac(client: TestClient) -> None:
    _setup_node(client)
    doc_headers = _login(client, DOC_USERNAME, DOC_PASSWORD)

    patient_a = _create_patient(client, doc_headers, mrn="MRN-1001", full_name="Asha Devi")
    patient_b = _create_patient(
        client, doc_headers, mrn="MRN-1002", full_name="Ravi Kumar", sex="M"
    )

    _create_user(
        client,
        doc_headers,
        username=HW_USERNAME,
        password=HW_PASSWORD,
        role="health_worker",
        full_name="Nurse Meena",
    )
    _create_user(
        client,
        doc_headers,
        username=PAT_A_USERNAME,
        password=PAT_A_PASSWORD,
        role="patient",
        full_name="Asha Devi",
        patient_id=patient_a["id"],
    )
    _create_user(
        client,
        doc_headers,
        username=PAT_B_USERNAME,
        password=PAT_B_PASSWORD,
        role="patient",
        full_name="Ravi Kumar",
        patient_id=patient_b["id"],
    )

    hw_headers = _login(client, HW_USERNAME, HW_PASSWORD)
    pat_a_headers = _login(client, PAT_A_USERNAME, PAT_A_PASSWORD)

    # health_worker can create/view/update patients and clinical records.
    hw_pat = _create_patient(client, hw_headers, mrn="MRN-1003", full_name="Sita Bai")
    assert client.get("/api/v1/patients", headers=hw_headers).status_code == 200
    assert client.get(f"/api/v1/patients/{hw_pat['id']}", headers=hw_headers).status_code == 200
    assert (
        client.patch(
            f"/api/v1/patients/{hw_pat['id']}",
            headers=hw_headers,
            json={"village": "Kishanpur"},
        ).status_code
        == 200
    )
    assert (
        client.post(
            f"/api/v1/patients/{hw_pat['id']}/records",
            headers=hw_headers,
            json={
                "diagnosis_code": "J00",
                "diagnosis_name": "Common Cold",
                "event_date": "2026-12-24",
            },
        ).status_code
        == 201
    )

    # health_worker is forbidden from doctor-only routes.
    assert (
        client.post(
            "/api/v1/auth/users",
            headers=hw_headers,
            json={
                "username": "extra_user",
                "password": "Password-123!",
                "role": "health_worker",
                "full_name": "Extra Worker",
            },
        ).status_code
        == 403
    )
    assert client.get("/api/v1/audit", headers=hw_headers).status_code == 403
    assert client.get("/api/v1/audit/verify", headers=hw_headers).status_code == 403
    assert client.post("/api/v1/node/lock", headers=hw_headers).status_code == 403

    # patient A can read only their own profile and records.
    assert client.get(f"/api/v1/patients/{patient_a['id']}", headers=pat_a_headers).status_code == 200
    assert (
        client.get(
            f"/api/v1/patients/{patient_a['id']}/records", headers=pat_a_headers
        ).status_code
        == 200
    )

    # patient A is forbidden from patient B, writes, pharmacy, alerts, and audit.
    assert client.get(f"/api/v1/patients/{patient_b['id']}", headers=pat_a_headers).status_code == 403
    assert (
        client.get(
            f"/api/v1/patients/{patient_b['id']}/records", headers=pat_a_headers
        ).status_code
        == 403
    )
    assert client.get("/api/v1/patients", headers=pat_a_headers).status_code == 403
    assert (
        client.post(
            "/api/v1/patients",
            headers=pat_a_headers,
            json={"mrn": "MRN-9999", "full_name": "Nope", "dob": "2000-01-01", "sex": "M"},
        ).status_code
        == 403
    )
    assert (
        client.patch(
            f"/api/v1/patients/{patient_a['id']}",
            headers=pat_a_headers,
            json={"village": "Unauthorized"},
        ).status_code
        == 403
    )
    assert (
        client.post(
            f"/api/v1/patients/{patient_a['id']}/records",
            headers=pat_a_headers,
            json={"diagnosis_code": "A09", "diagnosis_name": "Gastroenteritis"},
        ).status_code
        == 403
    )
    assert client.get("/api/v1/medicines", headers=pat_a_headers).status_code == 403
    assert (
        client.post(
            "/api/v1/medicines",
            headers=pat_a_headers,
            json={"sku": "ORS-01", "name": "ORS", "unit": "sachet"},
        ).status_code
        == 403
    )
    assert client.get("/api/v1/alerts", headers=pat_a_headers).status_code == 403
    assert client.post("/api/v1/alerts/evaluate", headers=pat_a_headers).status_code == 403


def test_clinical_records_notifiable_and_disease_surge_alerts(client: TestClient) -> None:
    _setup_node(client)
    doc_headers = _login(client, DOC_USERNAME, DOC_PASSWORD)
    patient = _create_patient(client, doc_headers, mrn="MRN-2001", full_name="Lata Sharma")

    # Auto-detect Cholera as notifiable and compute ISO event_week.
    cholera_resp = client.post(
        f"/api/v1/patients/{patient['id']}/records",
        headers=doc_headers,
        json={
            "diagnosis_code": "A00",
            "diagnosis_name": "Cholera",
            "event_date": "2026-12-24",
            "symptoms": "Acute watery diarrhea",
        },
    )
    assert cholera_resp.status_code == 201, cholera_resp.text
    cholera_rec = cholera_resp.json()
    assert cholera_rec["event_week"] == "2026-W52"
    assert cholera_rec["is_notifiable"] is True

    # Confirm DB stores is_notifiable = 1.
    conn = open_db_connection()
    try:
        db_row = conn.execute(
            "SELECT is_notifiable, event_week FROM health_records WHERE id = ?",
            (cholera_rec["id"],),
        ).fetchone()
        assert db_row["is_notifiable"] == 1
        assert db_row["event_week"] == "2026-W52"
    finally:
        conn.close()

    alerts_after_cholera = client.get("/api/v1/alerts?status=open", headers=doc_headers).json()
    notifiable_alerts = [
        a
        for a in alerts_after_cholera
        if a["alert_type"] == "notifiable_case" and a["reference_id"] == cholera_rec["id"]
    ]
    assert len(notifiable_alerts) == 1
    assert notifiable_alerts[0]["severity"] == "critical"

    # Create 5 Influenza cases in the same event_week with 0 baseline -> disease_surge.
    for _ in range(5):
        resp = client.post(
            f"/api/v1/patients/{patient['id']}/records",
            headers=doc_headers,
            json={
                "diagnosis_code": "J10",
                "diagnosis_name": "Influenza",
                "event_date": "2026-12-24",
            },
        )
        assert resp.status_code == 201, resp.text

    # Add a 6th case and re-evaluate alerts to confirm no duplicate surge alert is created.
    sixth = client.post(
        f"/api/v1/patients/{patient['id']}/records",
        headers=doc_headers,
        json={
            "diagnosis_code": "J10",
            "diagnosis_name": "Influenza",
            "event_date": "2026-12-24",
        },
    )
    assert sixth.status_code == 201, sixth.text
    eval_resp = client.post("/api/v1/alerts/evaluate", headers=doc_headers)
    assert eval_resp.status_code == 200, eval_resp.text

    open_alerts = client.get("/api/v1/alerts?status=open", headers=doc_headers).json()
    surge_alerts = [
        a
        for a in open_alerts
        if a["alert_type"] == "disease_surge" and a["reference_id"] == "influenza:2026-W52"
    ]
    assert len(surge_alerts) == 1
    assert surge_alerts[0]["severity"] == "high"


def test_fefo_expiry_aware_dispensing_and_alert_transitions(client: TestClient) -> None:
    _setup_node(client)
    doc_headers = _login(client, DOC_USERNAME, DOC_PASSWORD)
    _create_user(
        client,
        doc_headers,
        username=HW_USERNAME,
        password=HW_PASSWORD,
        role="health_worker",
        full_name="Nurse Meena",
    )
    hw_headers = _login(client, HW_USERNAME, HW_PASSWORD)

    med_resp = client.post(
        "/api/v1/medicines",
        headers=doc_headers,
        json={
            "sku": "AMX-500",
            "name": "Amoxicillin 500mg",
            "unit": "tablet",
            "reorder_threshold_days": 14,
        },
    )
    assert med_resp.status_code == 201, med_resp.text
    med_id = med_resp.json()["id"]

    today = datetime.now(timezone.utc).date()
    exp_yesterday = (today - timedelta(days=1)).isoformat()
    exp_10d = (today + timedelta(days=10)).isoformat()
    exp_90d = (today + timedelta(days=90)).isoformat()

    # Insert Batch B before Batch A to prove FEFO sorts by expiry_date, not insertion order.
    batch_b = client.post(
        f"/api/v1/medicines/{med_id}/batches",
        headers=doc_headers,
        json={"batch_number": "BATCH-B", "expiry_date": exp_90d, "quantity_received": 25},
    )
    batch_a = client.post(
        f"/api/v1/medicines/{med_id}/batches",
        headers=doc_headers,
        json={"batch_number": "BATCH-A", "expiry_date": exp_10d, "quantity_received": 10},
    )
    batch_e = client.post(
        f"/api/v1/medicines/{med_id}/batches",
        headers=doc_headers,
        json={"batch_number": "BATCH-E", "expiry_date": exp_yesterday, "quantity_received": 50},
    )
    assert batch_b.status_code == 201
    assert batch_a.status_code == 201
    assert batch_e.status_code == 201

    med_list = client.get("/api/v1/medicines", headers=doc_headers)
    assert med_list.status_code == 200
    med_item = med_list.json()[0]
    assert med_item["non_expired_stock"] == 35
    assert med_item["expired_stock"] == 50
    assert med_item["nearest_expiry"] == exp_10d

    # Dispense 15: must skip Batch E, exhaust Batch A (10), then deduct 5 from Batch B.
    dispense_15 = client.post(
        f"/api/v1/medicines/{med_id}/dispense",
        headers=hw_headers,
        json={"quantity": 15, "dispensed_date": today.isoformat()},
    )
    assert dispense_15.status_code == 200, dispense_15.text
    allocs = dispense_15.json()["allocations"]
    assert dispense_15.json()["total_dispensed"] == 15
    assert len(allocs) == 2
    assert allocs[0]["batch_number"] == "BATCH-A"
    assert allocs[0]["quantity_deducted"] == 10
    assert allocs[1]["batch_number"] == "BATCH-B"
    assert allocs[1]["quantity_deducted"] == 5

    # Verify DB quantities directly.
    conn = open_db_connection()
    try:
        qty_map = {
            row["batch_number"]: row["quantity_remaining"]
            for row in conn.execute(
                "SELECT batch_number, quantity_remaining FROM medicine_batches WHERE medicine_id = ?",
                (med_id,),
            ).fetchall()
        }
        assert qty_map == {"BATCH-E": 50, "BATCH-A": 0, "BATCH-B": 20}
        usage_count_before = conn.execute(
            "SELECT COUNT(*) AS cnt FROM medicine_usage_logs WHERE medicine_id = ?",
            (med_id,),
        ).fetchone()["cnt"]
        assert usage_count_before == 2
    finally:
        conn.close()

    # Dispensing 25 when only 20 non-expired remain must fail with 409 and roll back atomically.
    over_dispense = client.post(
        f"/api/v1/medicines/{med_id}/dispense",
        headers=hw_headers,
        json={"quantity": 25, "dispensed_date": today.isoformat()},
    )
    assert over_dispense.status_code == 409
    assert "Insufficient non-expired stock" in over_dispense.json()["detail"]

    conn = open_db_connection()
    try:
        qty_map_after = {
            row["batch_number"]: row["quantity_remaining"]
            for row in conn.execute(
                "SELECT batch_number, quantity_remaining FROM medicine_batches WHERE medicine_id = ?",
                (med_id,),
            ).fetchall()
        }
        assert qty_map_after == {"BATCH-E": 50, "BATCH-A": 0, "BATCH-B": 20}
        usage_count_after = conn.execute(
            "SELECT COUNT(*) AS cnt FROM medicine_usage_logs WHERE medicine_id = ?",
            (med_id,),
        ).fetchone()["cnt"]
        assert usage_count_after == 2
    finally:
        conn.close()

    # Dispense 18 more to drop non-expired stock to 2 units (~1.8 days left < 14) -> stockout_risk.
    dispense_18 = client.post(
        f"/api/v1/medicines/{med_id}/dispense",
        headers=hw_headers,
        json={"quantity": 18, "dispensed_date": today.isoformat()},
    )
    assert dispense_18.status_code == 200, dispense_18.text

    # Re-evaluate twice to verify deduplication.
    assert client.post("/api/v1/alerts/evaluate", headers=hw_headers).status_code == 200
    assert client.post("/api/v1/alerts/evaluate", headers=hw_headers).status_code == 200

    open_alerts = client.get("/api/v1/alerts?status=open", headers=hw_headers).json()
    keys = [(a["alert_type"], a["reference_id"]) for a in open_alerts]
    assert len(keys) == len(set(keys))

    assert ("expiring_batch", batch_e.json()["id"]) in keys
    assert ("expiring_batch", batch_a.json()["id"]) in keys
    assert ("stockout_risk", med_id) in keys

    exp_e_alert = next(
        a
        for a in open_alerts
        if a["alert_type"] == "expiring_batch" and a["reference_id"] == batch_e.json()["id"]
    )
    assert exp_e_alert["severity"] == "critical"

    target_alert_id = exp_e_alert["id"]

    # health_worker cannot resolve; can open -> acknowledged.
    assert (
        client.patch(
            f"/api/v1/alerts/{target_alert_id}",
            headers=hw_headers,
            json={"status": "resolved"},
        ).status_code
        == 403
    )
    ack_resp = client.patch(
        f"/api/v1/alerts/{target_alert_id}",
        headers=hw_headers,
        json={"status": "acknowledged"},
    )
    assert ack_resp.status_code == 200
    assert ack_resp.json()["status"] == "acknowledged"

    # health_worker still cannot resolve acknowledged alert.
    assert (
        client.patch(
            f"/api/v1/alerts/{target_alert_id}",
            headers=hw_headers,
            json={"status": "resolved"},
        ).status_code
        == 403
    )

    # doctor can move acknowledged -> resolved, but resolved -> acknowledged is invalid (400).
    resolve_resp = client.patch(
        f"/api/v1/alerts/{target_alert_id}",
        headers=doc_headers,
        json={"status": "resolved"},
    )
    assert resolve_resp.status_code == 200
    assert resolve_resp.json()["status"] == "resolved"

    invalid_resp = client.patch(
        f"/api/v1/alerts/{target_alert_id}",
        headers=doc_headers,
        json={"status": "acknowledged"},
    )
    assert invalid_resp.status_code == 400


def test_tamper_evident_audit_chain(client: TestClient) -> None:
    _setup_node(client)
    doc_headers = _login(client, DOC_USERNAME, DOC_PASSWORD)

    patient = _create_patient(client, doc_headers, mrn="MRN-3001", full_name="Meera Nair")
    rec_resp = client.post(
        f"/api/v1/patients/{patient['id']}/records",
        headers=doc_headers,
        json={
            "diagnosis_code": "J06",
            "diagnosis_name": "Upper Respiratory Infection",
            "event_date": "2026-12-24",
        },
    )
    assert rec_resp.status_code == 201

    med_resp = client.post(
        "/api/v1/medicines",
        headers=doc_headers,
        json={"sku": "PCM-500", "name": "Paracetamol 500mg", "unit": "tablet"},
    )
    assert med_resp.status_code == 201
    med_id = med_resp.json()["id"]

    future_expiry = (datetime.now(timezone.utc).date() + timedelta(days=120)).isoformat()
    batch_resp = client.post(
        f"/api/v1/medicines/{med_id}/batches",
        headers=doc_headers,
        json={"batch_number": "PCM-B1", "expiry_date": future_expiry, "quantity_received": 30},
    )
    assert batch_resp.status_code == 201

    dispense_resp = client.post(
        f"/api/v1/medicines/{med_id}/dispense",
        headers=doc_headers,
        json={"quantity": 5, "patient_id": patient["id"], "health_record_id": rec_resp.json()["id"]},
    )
    assert dispense_resp.status_code == 200

    verify_ok = client.get("/api/v1/audit/verify", headers=doc_headers)
    assert verify_ok.status_code == 200
    ok_data = verify_ok.json()
    assert ok_data["valid"] is True
    assert ok_data["checked_entries"] >= 5

    # Tamper directly with one audit_logs row in SQLCipher.
    conn = open_db_connection()
    try:
        rows = conn.execute("SELECT id FROM audit_logs ORDER BY id ASC").fetchall()
        tampered_id = rows[len(rows) // 2]["id"]
        conn.execute(
            "UPDATE audit_logs SET metadata_json = ? WHERE id = ?",
            ('{"tampered":true}', tampered_id),
        )
        conn.commit()
    finally:
        conn.close()

    verify_tampered = client.get("/api/v1/audit/verify", headers=doc_headers)
    assert verify_tampered.status_code == 200
    tampered_data = verify_tampered.json()
    assert tampered_data["valid"] is False
    assert tampered_data["tampered_entry_id"] == tampered_id
