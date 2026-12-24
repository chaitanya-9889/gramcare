# gramcare — System Design, Data Modeling & Dual-Lane Flow Specification

Offline-First Rural Telemedicine & Supply Intelligence Platform.

- **Document Status:** Sprint 2 Baseline (Local Clinic Core Implemented; Central Hub Tables Planned for Sprints 3–4)
- **Naming Convention:** lowercase `gramcare`
- **Diagram Standard:** Standard GitHub-renderable Mermaid (`erDiagram`, `flowchart LR`, `flowchart TD`) only

---

## 1. Architectural Overview & Dual-Lane Privacy Boundary

`gramcare` splits runtime responsibility across two isolated tiers connected by mutual TLS (or air-gapped USB bundle relay when rural links are down):

- **Local Clinic Edge Nodes (`local-node/`):** FastAPI services running over LAN HTTPS (Uvicorn TLS on port `8443` using per-clinic `lan.crt` / `lan.key`). All 10 local tables reside in a SQLCipher-encrypted SQLite database (`<DATA_DIR>/clinic.db`). Raw `SQLCIPHER_KEY` is never written to `.env`; nodes boot in `LOCKED` state (returning HTTP `503` on all `/api/v1/*` routes except `/api/v1/node/setup` and `/api/v1/node/unlock`) and unlock into volatile RAM via a passphrase-wrapped keyfile (`<DATA_DIR>/keyfile.enc`) managed by a pluggable `KeyProvider` (with `TPMKeyProvider` defined for Linux edge appliances).
- **Central Urban Hub (`central-server/` + `infra/nginx/mtls.conf`):** FastAPI service exposed strictly on the internal `gramcare-net` Docker bridge network (`:8000`) behind an Nginx reverse proxy enforcing TLS 1.2/1.3 mutual TLS (`ssl_verify_client on`) and Certificate Revocation List verification (`ssl_crl /certs/crl/ca.crl`). Clinic certificates are separated by purpose: `mtls` (`CLIENT_AUTH`), `bundle_sign` (`CODE_SIGNING`, strictly not `CLIENT_AUTH`), and `lan` (`SERVER_AUTH`).

### Dual-Lane Privacy Boundary

To protect patient identity while retaining timely epidemiological awareness and consented specialist care, all clinic-to-central data movement is strictly segregated into two lanes:

| Dimension | Lane A — Anonymous Surveillance & Supply | Lane B — Consented Telemedicine Relay |
| :--- | :--- | :--- |
| **Purpose** | District disease trends, stockout forecasting, outbreak alerts, and inter-clinic transfer suggestions. | Store-and-forward doctor consultations for complex cases. |
| **PII Allowed** | **Zero PII.** No patient IDs, names, MRNs, DOBs, phone numbers, villages, or free-text clinical notes. | **Consented clinical summary only**, tied to explicit `consent_recorded = 1`, `consent_timestamp`, and `consent_captured_by`. |
| **Small-Cell Privacy** | Standard diseases roll counts `< 3` forward until cumulative count reaches `>= 3`. Notifiable diseases (`cholera`, `dengue`, `measles`, `meningitis`) with `1–2` cases emit `case_count = NULL` and `low_count_present = true` immediately for the true `event_week`. | Not aggregated; strictly isolated per consultation record. |
| **Missing Data** | Keyed strictly by ISO `event_week` (never receipt time). Unreported weeks stay explicitly `NULL` (never imputed as `0`). | Independent asynchronous queue. |
| **Transport & Crypto** | Queued in `sync_outbox`; sign-then-encrypted offline bundle (ECDSA signing key binding `batch_id`, `clinic_id`, `event_week` + ephemeral AES-256-GCM + central RSA-3072 RSA-OAEP key wrapping). Retries reuse immutable `batch_id`. | Outside `sync_outbox`; end-to-end encrypted over `/api/v1/consultations/sync` (`queued -> synced -> replied -> reviewed`). |
| **Central Tables** | `central_users`, `clinics`, `revoked_certs`, `sync_batches`, `disease_aggregates`, `medicine_aggregates`, `forecasts`, `alerts`, `transfer_suggestions`. | `remote_consultations`, `central_audit_logs` (tamper-evident audit chain). |

---

## 2. Local Clinic Entity-Relationship Diagram (10 SQLCipher Tables)

Matches the implemented SQLCipher schema in `local-node/app/db/schema.py`. Every table below is encrypted at rest inside `<DATA_DIR>/clinic.db`.

```mermaid
erDiagram
    patients {
        TEXT id PK
        TEXT mrn UK
        TEXT full_name
        TEXT dob
        TEXT sex
        TEXT phone
        TEXT village
        TEXT created_by
        TEXT created_at
        TEXT updated_at
    }

    users {
        TEXT id PK
        TEXT username UK
        TEXT password_hash
        TEXT role
        TEXT full_name
        TEXT patient_id FK
        INTEGER is_active
        TEXT created_at
    }

    health_records {
        TEXT id PK
        TEXT patient_id FK
        TEXT diagnosis_code
        TEXT diagnosis_name
        INTEGER is_notifiable
        TEXT symptoms
        TEXT notes
        TEXT recorded_by
        TEXT event_date
        TEXT event_week
        TEXT created_at
    }

    medicines {
        TEXT id PK
        TEXT sku UK
        TEXT name
        TEXT unit
        INTEGER reorder_threshold_days
        TEXT created_at
    }

    medicine_batches {
        TEXT id PK
        TEXT medicine_id FK
        TEXT batch_number
        TEXT expiry_date
        INTEGER quantity_received
        INTEGER quantity_remaining
        TEXT received_at
    }

    medicine_usage_logs {
        TEXT id PK
        TEXT medicine_id FK
        TEXT batch_id FK
        TEXT patient_id FK
        TEXT health_record_id FK
        INTEGER quantity_dispensed
        TEXT dispensed_by
        TEXT dispensed_at
        TEXT event_week
    }

    sync_outbox {
        TEXT batch_id PK
        TEXT clinic_id
        TEXT event_week
        TEXT payload_json
        TEXT status
        INTEGER retry_count
        TEXT last_error
        TEXT created_at
        TEXT updated_at
    }

    consultations {
        TEXT id PK
        TEXT patient_id FK
        TEXT health_record_id FK
        TEXT chief_complaint
        TEXT clinical_summary
        INTEGER consent_recorded
        TEXT consent_timestamp
        TEXT consent_captured_by
        TEXT status
        TEXT doctor_reply
        TEXT replied_at
        TEXT reviewed_by
        TEXT reviewed_at
        TEXT created_by
        TEXT created_at
    }

    local_alerts {
        TEXT id PK
        TEXT alert_type
        TEXT severity
        TEXT reference_id
        TEXT message
        TEXT status
        TEXT created_at
        TEXT updated_at
    }

    audit_logs {
        INTEGER id PK
        TEXT timestamp
        TEXT actor_id
        TEXT actor_role
        TEXT action
        TEXT resource_type
        TEXT resource_id
        TEXT metadata_json
        TEXT prev_hash
        TEXT entry_hash
    }

    patients ||--o{ users : "optional portal login"
    patients ||--o{ health_records : "has clinical records"
    patients ||--o{ medicine_usage_logs : "optional dispensing link"
    patients ||--o{ consultations : "consents to consult"
    health_records ||--o{ medicine_usage_logs : "optional record link"
    health_records ||--o{ consultations : "optional context"
    medicines ||--o{ medicine_batches : "tracked by batch"
    medicines ||--o{ medicine_usage_logs : "usage recorded"
    medicine_batches ||--o{ medicine_usage_logs : "deducted FEFO"
```

### Schema Notes (Local SQLCipher DB)

- **Composite Uniqueness:** `medicine_batches` enforces `UNIQUE(medicine_id, batch_number)` so duplicate batch intake fails cleanly with HTTP `409`.
- **State & Role Constraints:** `users.role` (`patient`, `health_worker`, `doctor`), `sync_outbox.status` (`pending`, `sent`, `acknowledged`, `failed`), `consultations.status` (`queued`, `synced`, `replied`, `reviewed`), `consultations.consent_recorded` (`0`, `1`), and `local_alerts.alert_type` (`stockout_risk`, `expiring_batch`, `notifiable_case`, `disease_surge`) / `severity` (`low`, `medium`, `high`, `critical`) / `status` (`open`, `acknowledged`, `resolved`) are enforced via SQLite `CHECK` constraints.
- **Standalone Logical Tables:** `sync_outbox`, `local_alerts`, and `audit_logs` carry no hard SQL foreign keys because `local_alerts.reference_id` and `audit_logs.resource_id` are polymorphic references (batches, medicines, records, patients, users, or `diagnosis:event_week` surge keys), and `sync_outbox` intentionally contains zero patient foreign keys.

---

## 3. Central Server Entity-Relationship Diagram (11 PostgreSQL Tables)

Target central PostgreSQL schema implemented across Sprints 3–4. Time-series tables key strictly on ISO `event_week` and preserve missing weeks as explicit `NULL`.

```mermaid
erDiagram
    central_users {
        UUID id PK
        TEXT username UK
        TEXT password_hash
        TEXT role
        TEXT full_name
        BOOLEAN is_active
        TIMESTAMPTZ created_at
    }

    clinics {
        TEXT clinic_id PK
        TEXT display_name
        TEXT district
        TEXT mtls_cert_serial
        TEXT bundle_sign_cert_serial
        TEXT status
        TIMESTAMPTZ last_sync_at
        TIMESTAMPTZ created_at
    }

    revoked_certs {
        TEXT cert_serial PK
        TEXT clinic_id FK
        TEXT cert_purpose
        TEXT reason
        TEXT revoked_by
        TIMESTAMPTZ revoked_at
    }

    sync_batches {
        UUID batch_id PK
        TEXT clinic_id FK
        TEXT event_week
        TEXT payload_sha256
        TEXT signer_cert_serial
        TEXT status
        TIMESTAMPTZ received_at
        TIMESTAMPTZ acknowledged_at
    }

    disease_aggregates {
        UUID id PK
        TEXT clinic_id FK
        UUID batch_id FK
        TEXT event_week
        TEXT diagnosis_code
        TEXT diagnosis_name
        BOOLEAN is_notifiable
        INTEGER case_count
        BOOLEAN low_count_present
        INTEGER rolled_forward_weeks
        TIMESTAMPTZ ingested_at
    }

    medicine_aggregates {
        UUID id PK
        TEXT clinic_id FK
        UUID batch_id FK
        TEXT event_week
        TEXT medicine_sku
        INTEGER quantity_dispensed
        INTEGER non_expired_stock
        INTEGER expiring_30d_stock
        TIMESTAMPTZ ingested_at
    }

    forecasts {
        UUID id PK
        TEXT clinic_id FK
        TEXT target_type
        TEXT target_key
        TEXT event_week
        TEXT model_used
        INTEGER non_missing_weeks
        NUMERIC forecast_value
        NUMERIC lower_bound
        NUMERIC upper_bound
        NUMERIC mae_benchmark
        TIMESTAMPTZ generated_at
    }

    alerts {
        UUID id PK
        TEXT clinic_id FK
        TEXT alert_type
        TEXT severity
        TEXT event_week
        TEXT reference_key
        TEXT message
        TEXT status
        TEXT acknowledged_by
        TEXT resolved_by
        TIMESTAMPTZ created_at
        TIMESTAMPTZ updated_at
    }

    transfer_suggestions {
        UUID id PK
        TEXT from_clinic_id FK
        TEXT to_clinic_id FK
        TEXT medicine_sku
        INTEGER suggested_quantity
        TEXT earliest_expiry_date
        TEXT rationale
        TEXT status
        TIMESTAMPTZ created_at
        TIMESTAMPTZ updated_at
    }

    remote_consultations {
        UUID id PK
        TEXT clinic_id FK
        TEXT local_consultation_id
        TEXT e2ee_ciphertext_blob
        TEXT wrapped_dek
        BOOLEAN consent_recorded
        TIMESTAMPTZ consent_timestamp
        TEXT status
        TEXT replied_by
        TIMESTAMPTZ synced_at
        TIMESTAMPTZ replied_at
    }

    central_audit_logs {
        BIGINT id PK
        TIMESTAMPTZ timestamp
        TEXT actor_id
        TEXT actor_role
        TEXT action
        TEXT resource_type
        TEXT resource_id
        JSONB metadata_json
        TEXT prev_hash
        TEXT entry_hash
    }

    clinics ||--o{ revoked_certs : "revoked serials"
    clinics ||--o{ sync_batches : "uploads Lane A"
    sync_batches ||--o{ disease_aggregates : "contains counts"
    sync_batches ||--o{ medicine_aggregates : "contains usage"
    clinics ||--o{ disease_aggregates : "event_week series"
    clinics ||--o{ medicine_aggregates : "event_week stock"
    clinics ||--o{ forecasts : "HW or SMA output"
    clinics ||--o{ alerts : "surveillance alerts"
    clinics ||--o{ transfer_suggestions : "surplus donor"
    clinics ||--o{ transfer_suggestions : "shortage recipient"
    clinics ||--o{ remote_consultations : "Lane B relay"
```

### Lane Segregation Table (Central PostgreSQL DB)

| Lane | Tables (Count) | Privacy & Integrity Rules |
| :--- | :--- | :--- |
| **Lane A — Zero-PII Surveillance & Supply** | `central_users`, `clinics`, `revoked_certs`, `sync_batches`, `disease_aggregates`, `medicine_aggregates`, `forecasts`, `alerts`, `transfer_suggestions` (**9 tables**) | Strictly zero PII. Keyed by `event_week`. `disease_aggregates.case_count` is nullable so unreported weeks remain `NULL` and notifiable `1–2` case signals emit `case_count = NULL` with `low_count_present = true`. `forecasts.model_used` switches automatically to `SMA` when `non_missing_weeks < 104`. `sync_batches.batch_id` guarantees idempotent retries. |
| **Lane B — Segregated Consultation Relay & Audit** | `remote_consultations`, `central_audit_logs` (**2 tables**) | Strictly outside `sync_outbox` and Lane A ingestion. `remote_consultations` stores E2EE ciphertext blobs with verified `consent_recorded = true` over `/api/v1/consultations/sync`. `central_audit_logs` maintains a SHA-256 hash chain independent of clinical payloads. |

---

## 4. Level-0 Context Diagram

Shows all external actors and trust boundaries interacting with the `gramcare` platform.

```mermaid
flowchart LR
    Patient["Patient (Portal Self-View & Consent)"]
    HW["Health Worker (Registration, Records, FEFO Dispense)"]
    Doctor["Clinic Doctor (Unlock/Lock, Users, Alerts, Audit, Consults)"]
    Supervisor["Visiting Supervisor (USB Relay Courier)"]
    Admin["Central Admin (District Surveillance, Forecasts, Transfers, CRL)"]

    subgraph Platform["gramcare Platform"]
        NodeBoundary["Local Clinic Node (Offline-First Edge, SQLCipher)"]
        HubBoundary["Central Urban Hub (Nginx mTLS+CRL, FastAPI, PostgreSQL)"]
    end

    Patient -- "LAN HTTPS (:8443) - own records & consent" --> NodeBoundary
    HW -- "LAN HTTPS (:8443) - care, FEFO, local alerts" --> NodeBoundary
    Doctor -- "LAN HTTPS (:8443) - unlock/lock, RBAC, audit, consults" --> NodeBoundary

    NodeBoundary -- "USB Offline Bundle (Sign-Then-Encrypt Lane A & E2EE Lane B)" --> Supervisor
    Supervisor -- "Central HTTPS/mTLS (:8443) - upload bundles & fetch replies" --> HubBoundary
    HubBoundary -- "Signed Consultation Replies (via USB)" --> Supervisor
    Supervisor -- "USB Return Sync" --> NodeBoundary

    NodeBoundary -. "Central HTTPS/mTLS (:8443) - when link available" .-> HubBoundary
    Admin -- "HTTPS - Lane A dashboards, alerts, transfers, CRL revoke" --> HubBoundary
```

---

## 5. Dual-Lane Level-1 Data Flow Diagram (DFD)

Illustrates internal processes (`P1`–`P9`), data stores (`D1`–`D4`), and the hard architectural boundary preventing PII from entering Lane A.

```mermaid
flowchart TD
    subgraph Actors["External Actors"]
        A_Staff["Patient / Health Worker / Clinic Doctor"]
        A_USB["Visiting Supervisor (USB Relay)"]
        A_Admin["Central Admin / Remote Specialist"]
    end

    subgraph Edge["Local Clinic Node (Offline-First Edge)"]
        P1["P1 Node Unlock & Local Auth (KeyProvider, JWT, RBAC)"]
        P2["P2 Clinical & Patient Care (Patients, Records, Notifiable Check)"]
        P3["P3 Expiry-Aware FEFO Pharmacy (Batches & Atomic Dispense)"]
        P4["P4 Offline Local Alert Engine (Expiry, Stockout, Surge, Notifiable)"]
        P5["P5 Tamper-Evident Audit Logger (SHA-256 Hash Chain)"]
        P6["P6 Lane A Privacy Aggregator & Outbox / Offline Bundle Exporter"]
        P7["P7 Lane B Consented E2EE Consultation Relay"]

        D1[("D1 Local SQLCipher DB (10 Encrypted Tables)")]
        D2[("D2 Encrypted USB Backups (/mnt/usb-backup)")]
    end

    subgraph LaneA["Lane A Boundary (ZERO PII - event_week Keyed, Sign-Then-Encrypt)"]
        B_A["ECDSA + AES-256-GCM + RSA-OAEP Bundle (batch_id, clinic_id, event_week)"]
    end

    subgraph LaneB["Lane B Boundary (Consented E2EE - Outside sync_outbox)"]
        B_B["/api/v1/consultations/sync (E2EE Ciphertext + Consent Metadata)"]
    end

    subgraph Hub["Central Urban Hub (Nginx mTLS + ca.crl + Internal FastAPI)"]
        P8["P8 Central mTLS/CRL Ingestion & Revocation Check"]
        P9["P9 Forecasting, Outbreak Detection & Transfer Engine (HW vs SMA)"]

        D3[("D3 Central PostgreSQL Lane A (9 Zero-PII Tables)")]
        D4[("D4 Central PostgreSQL Lane B (remote_consultations, central_audit_logs)")]
    end

    A_Staff -- "Passphrase / Login / Requests (LAN HTTPS)" --> P1
    P1 -- "UNLOCKED session & RBAC context" --> P2
    P1 -- "UNLOCKED session & RBAC context" --> P3
    P1 -- "UNLOCKED session & RBAC context" --> P7
    P1 -- "User/auth state" --> D1
    P1 -- "SETUP/UNLOCK/LOCK/LOGIN events" --> P5

    P2 -- "Patients & health_records (with event_week)" --> D1
    P2 -- "Notifiable & surge triggers" --> P4
    P2 -- "CREATE/VIEW/UPDATE events" --> P5

    P3 -- "FEFO batch deduction & usage_logs" --> D1
    P3 -- "Expiry & stockout evaluation" --> P4
    P3 -- "CREATE_MED/ADD_BATCH/DISPENSE events" --> P5

    P4 -- "Read stock/usage/records; write local_alerts" --> D1
    P5 -- "Append chained entry_hash" --> D1
    D1 -- "Scheduled encrypted snapshot" --> D2

    D1 -- "De-identified counts & usage (NO PII)" --> P6
    P6 -- "Standard <3 roll-forward; Notifiable NULL + low_count_present" --> B_A
    P6 -- "Queue/retry batch_id" --> D1

    D1 -- "Consented consultation summary" --> P7
    P7 -- "Encrypt outside sync_outbox" --> B_B

    B_A -- "mTLS or USB Relay" --> P8
    B_B -- "mTLS or USB Relay" --> P8
    A_USB -- "Offline bundle & backup courier" --> B_A
    A_USB -- "Offline E2EE consult courier" --> B_B

    P8 -- "Verify mTLS, ca.crl, revoked_certs, ECDSA, RSA-OAEP" --> D3
    P8 -- "Store E2EE consult blob & chain central audit" --> D4
    P8 -- "Consultation reply (E2EE)" --> P7

    D3 -- "event_week series (NULL preserved)" --> P9
    P9 -- "Forecasts (<104w SMA fallback), alerts, transfer_suggestions" --> D3
    D3 -- "Zero-PII dashboards, alerts, transfers" --> A_Admin
    D4 -- "E2EE consult queue & replies" --> A_Admin
```

### Key Privacy & Integrity Guarantees Reflected in the DFD

1. **No Direct Path from PII Tables to Central Lane A:** `patients`, `health_records`, and `consultations` never flow directly into `D3`. `P6` strips all identifiers and emits only `event_week` aggregates with small-cell suppression (`< 3` roll-forward for standard diseases; `count = NULL` + `low_count_present = true` for notifiable diseases).
2. **Physical & Logical Separation of Lane B:** `P7` bypasses `sync_outbox` completely, verifies explicit consent before encryption, and routes through `/api/v1/consultations/sync` into `D4` (`remote_consultations`), keeping clinical summaries segregated from surveillance analytics in `D3`.
3. **Revocation & Tamper Detection End-to-End:** `P8` blocks revoked client certificates at both Nginx (`ca.crl`) and PostgreSQL (`revoked_certs`), verifies immutable `batch_id` signatures for idempotent replay safety, and logs ingestion/audit activity into hash-chained `central_audit_logs` mirroring `P5`'s local SHA-256 chain.
