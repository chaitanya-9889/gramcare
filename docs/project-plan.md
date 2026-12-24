# gramcare — Project Plan (v2 Architecture Baseline for v1 Release)

Offline-First Rural Telemedicine & Supply Intelligence Platform.

- **Document Status:** Baseline (Sprint 1 — Inception & PKI Foundation)
- **Target Delivery:** Early April 2027 (7 × 2-week sprints = 14 weeks + Week 15 hardening buffer)
- **Diagram Standard:** GitHub-renderable Mermaid `flowchart TD` only

---

## 1. Process Model Selection & Justification

`gramcare` adopts an **Iterative & Incremental Agile (Scrum)** process model structured across **7 two-week sprints (14 weeks)** plus a **Week 15 integration and submission buffer** targeting early April 2027 (starting late December 2026 / Week 1).

### Why Iterative & Incremental Agile (Scrum)?

1. **Early Risk Elimination (Security & Offline-First Core First):** Rather than deferring cryptography, mTLS, CRL revocation, SQLCipher unlocking, and offline bundle sync until late integration, Sprint 1–3 prove the highest-risk boundaries immediately on Docker Compose with working tests.
2. **Evolving Rural-Health & Privacy Constraints:** Privacy rules (small-cell suppression `< 3`, immediate notifiable disease signaling, Lane A vs. Lane B segregation) and forecasting fallback thresholds (`< 104` non-missing weeks) benefit from sprint-by-sprint verification and stakeholder review rather than frozen up-front assumptions.
3. **Working Software at Every Increment:** Every sprint concludes with a runnable, testable vertical slice (PKI + mTLS ping in Sprint 1, encrypted local clinic API in Sprint 2, signed-encrypted sync + USB backup in Sprint 3, forecasting + E2EE consultations in Sprint 4, React portal in Sprint 5, multi-clinic drills in Sprint 6, and QA/hardening in Sprint 7).
4. **Controlled Hybrid Discipline:** It borrows risk-driven sequencing from Spiral (tackling PKI/encryption early) and explicit traceability from V-Model (via the RTM in Section 5 mapping every FR/NFR to a verification test ID) without inheriting Waterfall's late-integration failure mode.

### Process Model Comparison Matrix

| Evaluation Criterion | Waterfall | Spiral | V-Model | Iterative & Incremental Agile (Scrum — Selected) |
| :--- | :--- | :--- | :--- | :--- |
| **Requirements Volatility** | Poor — assumes requirements are frozen before design; late privacy or UX changes trigger costly rework. | Good — handles evolving requirements across loops, but formal risk-review overhead slows small teams. | Poor to Moderate — rigid phase gates resist changes once specifications are signed off. | **Excellent** — backlog refinement at each 2-week sprint absorbs privacy, clinical workflow, and UI refinements cleanly. |
| **Offline / Security Architectural Risk** | High — PKI, SQLCipher, mTLS, and sync defects surface only during late integration/system testing. | **Very Good** — explicitly prioritizes technical risk prototypes in early cycles. | Moderate — emphasizes upfront security specs, yet delays executable verification until coding finishes. | **Excellent** — high-risk PKI, mTLS/CRL, key separation, and offline encryption are built and proven in Sprints 1–3. |
| **Incremental Verification** | Low — working end-to-end flows appear only near the end of the schedule. | Good — produces prototypes per cycle, though production readiness often trails risk demos. | Moderate — strong test-design pairing per phase, but execution happens in one late batch. | **Excellent** — every sprint delivers verified code, updated docs, automated test IDs, and an inspectable increment. |
| **Overhead for Small Team (14+1 Weeks)** | Low documentation churn initially, high late crunch risk. | High — repeated formal risk analyses and sign-offs strain a 15-week timeline. | Moderate — strict sequential handoffs stall parallel frontend/backend/infra work. | **Optimal** — lightweight Scrum ceremonies keep momentum high while preserving RTM rigor and Week 15 buffer. |
| **Fit for `gramcare` Early-April Target** | Unsuitable (high chance of late mTLS/SQLCipher schedule slip). | Partial (better suited to multi-year defense/enterprise programs). | Partial (good verification mapping, weak parallel delivery). | **Best Fit** — delivers testable milestones every 2 weeks with dedicated Week 15 buffer before early April. |

### Sprint Cadence Overview (14 Weeks + Week 15 Buffer)

| Sprint / Phase | Timeline | Focus Theme | Primary Increment / Milestone Gate |
| :--- | :--- | :--- | :--- |
| **Sprint 1** | Weeks 1–2 (late Dec – early Jan) | Inception, PKI & Infrastructure | Root CA, CRL + `--revoke`, separated keys, RSA-3072 keypair, Nginx mTLS proxy, Postgres/Docker skeleton, `/api/v1/mtls-ping` verified. |
| **Sprint 2** | Weeks 3–4 (mid Jan) | Local Node Core & SQLCipher | `LOCKED -> UNLOCKED` `KeyProvider` (`TPMKeyProvider` interface), 10 encrypted local tables, offline RBAC, patients/records, FEFO batches, `local_alerts`, hash-chained `audit_logs`. |
| **Sprint 3** | Weeks 5–6 (late Jan – early Feb) | Dual-Lane Sync & Field Resilience | Lane A privacy aggregation (`< 3` roll-forward + notifiable `low_count_present`), sign-then-encrypt `sync_outbox`, central ingestion + `revoked_certs` check, encrypted USB backup & restore. |
| **Sprint 4** | Weeks 7–8 (mid Feb) | Forecasting, Alerts & Lane B Consults | 156-week synthetic seeder, Holt-Winters vs. SMA benchmark (`< 104`-week fallback), central `alerts`, FEFO `transfer_suggestions`, E2EE `/api/v1/consultations/sync` relay. |
| **Sprint 5** | Weeks 9–10 (late Feb – early Mar) | React Operations Portal (`frontend/`) | React + Vite + Tailwind CSS v4 + Recharts portal for clinic staff (`patient`, `health_worker`, `doctor`) and `central_admin` dashboards, consultation queue, alert workflow. |
| **Sprint 6** | Weeks 11–12 (mid Mar) | Multi-Clinic & Failure Drills | Provision multiple clinics (`clinic-a`, `clinic-b`, `clinic-c`), simulated outage/late-sync skew, USB relay drill, duplicate retry drill, live CRL revocation drill. |
| **Sprint 7** | Weeks 13–14 (late Mar) | QA, Security Audit & Hardening | Full FR/NFR automated suite, PII boundary verification, hash-chain tamper tests, LAN TLS checks, documentation finalization, release candidate freeze. |
| **Buffer** | Week 15 (early Apr 2027) | Stabilization & Final Sign-Off | Defect triage reserve, clean-environment Docker rebuild rehearsal, final demo walkthrough, and early-April delivery. |

---

## 2. Work Breakdown Structure (4 Views)

Each view decomposes the full `gramcare` delivery scope from a complementary perspective.

### 2.1 Process-Based WBS

Organizes work chronologically by lifecycle stage and sprint sequence.

```mermaid
flowchart TD
    Root["gramcare Process WBS (14 Weeks + Week 15 Buffer)"]

    P1["1.0 Inception & PKI (Sprint 1)"]
    P1A["1.1 Architecture Rules & Project Plan"]
    P1B["1.2 Local Root CA, CRL & Separated Keys"]
    P1C["1.3 Nginx mTLS Proxy & Compose Stack"]

    P2["2.0 Local Core (Sprint 2)"]
    P2A["2.1 KeyProvider & LOCKED/UNLOCKED Gate"]
    P2B["2.2 10-Table SQLCipher Schema & RBAC"]
    P2C["2.3 FEFO Batches, Local Alerts & Audit Chain"]

    P3["3.0 Sync & Resilience (Sprint 3)"]
    P3A["3.1 Lane A Aggregation & Small-Cell Rules"]
    P3B["3.2 Sign-Then-Encrypt Outbox & Central Ingest"]
    P3C["3.3 Encrypted USB Backup & Restore Scripts"]

    P4["4.0 Forecasting & Consults (Sprint 4)"]
    P4A["4.1 156-Week Seeder & Null-Safe Series"]
    P4B["4.2 Holt-Winters vs SMA & Transfer Suggestions"]
    P4C["4.3 Lane B Consented E2EE Consultations"]

    P5["5.0 React Portal (Sprint 5)"]
    P5A["5.1 Auth Shell, Role Routing & Node Unlock UI"]
    P5B["5.2 Clinic Views: Patients, FEFO, Consults"]
    P5C["5.3 Central Views: Maps, Forecasts, Alerts, CRL"]

    P6["6.0 Multi-Clinic Drills (Sprint 6)"]
    P6A["6.1 Multi-Clinic Provisioning & Late-Sync Drill"]
    P6B["6.2 USB Air-Gap Relay & Duplicate Retry Drill"]
    P6C["6.3 Cert Compromise & Live CRL Revocation Drill"]

    P7["7.0 QA, Hardening & Buffer (Sprint 7 + W15)"]
    P7A["7.1 Automated RTM Suite & PII Boundary Audit"]
    P7B["7.2 Audit Hash-Chain & TLS Security Checks"]
    P7C["7.3 W15 Buffer, Clean Rebuild & Early-Apr Release"]

    Root --> P1
    Root --> P2
    Root --> P3
    Root --> P4
    Root --> P5
    Root --> P6
    Root --> P7

    P1 --> P1A
    P1 --> P1B
    P1 --> P1C
    P1 --> P2

    P2 --> P2A
    P2 --> P2B
    P2 --> P2C
    P2 --> P3

    P3 --> P3A
    P3 --> P3B
    P3 --> P3C
    P3 --> P4

    P4 --> P4A
    P4 --> P4B
    P4 --> P4C
    P4 --> P5

    P5 --> P5A
    P5 --> P5B
    P5 --> P5C
    P5 --> P6

    P6 --> P6A
    P6 --> P6B
    P6 --> P6C
    P6 --> P7

    P7 --> P7A
    P7 --> P7B
    P7 --> P7C
```

### 2.2 Product-Based WBS

Organizes deliverables by repository subsystem and concrete artifacts.

```mermaid
flowchart TD
    Root["gramcare Product WBS"]

    LN["local-node/ (Edge Clinic Service)"]
    LN1["FastAPI LAN HTTPS (:8443) & Health API"]
    LN2["KeyProvider + TPMKeyProvider Interface"]
    LN3["10 SQLCipher Tables & Offline RBAC"]
    LN4["FEFO Batch Engine & local_alerts"]
    LN5["Lane A Outbox, Lane B Consults & Audit Chain"]
    LN6["USB Backup & Restore Utilities"]

    CS["central-server/ (Hub API & Analytics)"]
    CS1["FastAPI Internal Service (:8000) & mTLS Headers"]
    CS2["9 Lane A PostgreSQL Tables (Zero-PII)"]
    CS3["2 Lane B Tables (remote_consultations, central_audit_logs)"]
    CS4["Bundle Signature, RSA-OAEP & CRL Verifier"]
    CS5["156-Week Seeder & Holt-Winters vs SMA Engine"]
    CS6["Central Alerts & Transfer Suggestion Service"]

    INF["infra/ & Root Config"]
    INF1["provision_clinic.py (CA, CRL, Keys, Env)"]
    INF2["nginx/mtls.conf (TLS, ssl_crl, Header Forward)"]
    INF3["docker-compose.yml (gramcare-net Isolation)"]
    INF4[".gitignore & .env.example (Secret Hygiene)"]

    FE["frontend/ (Sprint 5 React Portal)"]
    FE1["React + Vite + Tailwind CSS v4 + Router"]
    FE2["Axios Client, Unlock Screen & Role Guards"]
    FE3["Clinic Clinical, FEFO & Consultation Views"]
    FE4["Central Recharts Forecasts, Alerts & Revocation UI"]

    DT["docs/ & tests/"]
    DT1["GEMINI.md & docs/project-plan.md"]
    DT2["Architecture, DB, API & Security Mermaid Docs"]
    DT3["Unit, Integration, Privacy & Drill Test Suites"]

    Root --> LN
    Root --> CS
    Root --> INF
    Root --> FE
    Root --> DT

    LN --> LN1
    LN --> LN2
    LN --> LN3
    LN --> LN4
    LN --> LN5
    LN --> LN6

    CS --> CS1
    CS --> CS2
    CS --> CS3
    CS --> CS4
    CS --> CS5
    CS --> CS6

    INF --> INF1
    INF --> INF2
    INF --> INF3
    INF --> INF4

    FE --> FE1
    FE --> FE2
    FE --> FE3
    FE --> FE4

    DT --> DT1
    DT --> DT2
    DT --> DT3
```

### 2.3 Geographical-Based WBS

Organizes operational topology, data boundaries, and responsibilities by deployment site.

```mermaid
flowchart TD
    Root["gramcare Geographical WBS"]

    G1["Disconnected Remote Clinics"]
    G1A["Boot LOCKED; Passphrase Unlock to RAM"]
    G1B["Offline Patient Care, FEFO Dispensing & Local Alerts"]
    G1C["Queue Signed-Encrypted Lane A & B Bundles"]
    G1D["Automated Encrypted USB Backups (/mnt/usb-backup)"]

    G2["Intermittent Edge Clinics"]
    G2A["LAN HTTPS (:8443) for Local Staff Devices"]
    G2B["Burst Sync via mTLS When Link Returns"]
    G2C["Idempotent Retry Using Same batch_id"]
    G2D["event_week Tagging for Late-Arriving Data"]

    G3["Visiting Supervisor USB Relay"]
    G3A["Collect Signed-Encrypted Bundle Files (No Plaintext PII)"]
    G3B["Transport Encrypted Backup Snapshots Off-Site"]
    G3C["Upload Bundles to Central Hub Over mTLS"]
    G3D["Carry Signed Consultation Replies Back to Clinic"]

    G4["Central Urban Hub"]
    G4A["Nginx mTLS + ca.crl Reverse Proxy (:8443 / :8000 health)"]
    G4B["PostgreSQL Lane A (Zero-PII) & Lane B (Segregated)"]
    G4C["RSA-OAEP Key Unwrapping & Cert Revocation Checks"]
    G4D["Holt-Winters vs SMA Forecasting & Transfer Suggestions"]
    G4E["District central_admin Portal & Alert Triage"]

    Root --> G1
    Root --> G2
    Root --> G3
    Root --> G4

    G1 --> G1A
    G1 --> G1B
    G1 --> G1C
    G1 --> G1D

    G2 --> G2A
    G2 --> G2B
    G2 --> G2C
    G2 --> G2D

    G3 --> G3A
    G3 --> G3B
    G3 --> G3C
    G3 --> G3D

    G4 --> G4A
    G4 --> G4B
    G4 --> G4C
    G4 --> G4D
    G4 --> G4E

    G1C --> G3A
    G1D --> G3B
    G3C --> G4A
    G2B --> G4A
    G4D --> G3D
```

### 2.4 Role-Based WBS

Organizes ownership and deliverables across engineering and quality roles.

```mermaid
flowchart TD
    Root["gramcare Role-Based WBS"]

    R1["Backend / Edge Architect"]
    R1A["Local FastAPI API & KeyProvider Lifecycle"]
    R1B["10-Table SQLCipher & 11-Table PostgreSQL Models"]
    R1C["Dual-Lane Privacy, FEFO & State Machines"]
    R1D["Idempotent Sync Outbox & Consultation Relay"]

    R2["Security / DevOps"]
    R2A["provision_clinic.py (CA, CRL, Key Separation)"]
    R2B["Nginx mTLS + ssl_crl & Docker Network Isolation"]
    R2C["Sign-Then-Encrypt (ECDSA + AES-256-GCM + RSA-OAEP)"]
    R2D["Hash-Chained Audit Logs, Backups & Secret Hygiene"]

    R3["Data / Analytics"]
    R3A["event_week Null-Preserving Time-Series Pipeline"]
    R3B["3-Year (156-Week) Synthetic Clinic Seeder"]
    R3C["Holt-Winters vs SMA Benchmark & <104w Fallback"]
    R3D["Outbreak Alert Rules & Transfer Optimization"]

    R4["Frontend / UX"]
    R4A["React + Vite + Tailwind CSS v4 Architecture"]
    R4B["Offline Clinic UI (Unlock, Patients, FEFO, Alerts)"]
    R4C["Telemedicine Store-and-Forward Review Queue"]
    R4D["Central Recharts Dashboards & Admin Triage UI"]

    R5["QA / SE Lead"]
    R5A["Scrum Backlog, Sprint Reviews & W15 Buffer Control"]
    R5B["RTM Maintenance (FR-01..16, NFR-01..08)"]
    R5C["Multi-Clinic Outage, Retry & CRL Revocation Drills"]
    R5D["Zero-PII Leak, Tamper & Release-Candidate Verification"]

    Root --> R1
    Root --> R2
    Root --> R3
    Root --> R4
    Root --> R5

    R1 --> R1A
    R1 --> R1B
    R1 --> R1C
    R1 --> R1D

    R2 --> R2A
    R2 --> R2B
    R2 --> R2C
    R2 --> R2D

    R3 --> R3A
    R3 --> R3B
    R3 --> R3C
    R3 --> R3D

    R4 --> R4A
    R4 --> R4B
    R4 --> R4C
    R4 --> R4D

    R5 --> R5A
    R5 --> R5B
    R5 --> R5C
    R5 --> R5D
```

---

## 3. v2 Scope & Out-of-Scope Boundaries

The locked-in **v2 architectural baseline** defines everything required for the `gramcare` **v1 release**. No scope additions enter Sprints 1–7 without removing or deferring equivalent work to keep the Week 15 buffer intact.

### 3.1 In-Scope Capabilities (Locked-In v2 Baseline)

- **Dual-Lane Privacy Boundary:**
  - **Lane A (Anonymous Surveillance & Supply — Zero PII):** 9 central tables (`central_users`, `clinics`, `revoked_certs`, `sync_batches`, `disease_aggregates`, `medicine_aggregates`, `forecasts`, `alerts`, `transfer_suggestions`). Standard diseases roll counts `< 3` forward until the cumulative count reaches `>= 3`; notifiable diseases with `1–2` cases emit `count = NULL` and `low_count_present = true` immediately for the true `event_week`.
  - **Lane B (Consented Telemedicine Relay):** Segregated store-and-forward consultations (`consultations` locally; `remote_consultations` centrally) requiring explicit patient consent, end-to-end encrypted outside `sync_outbox` and transported over `/api/v1/consultations/sync`.
- **Passphrase-Unlocked SQLCipher (`KeyProvider`):**
  - All 10 local clinic tables (`users`, `patients`, `health_records`, `medicines`, `medicine_batches`, `medicine_usage_logs`, `sync_outbox`, `consultations`, `local_alerts`, `audit_logs`) are encrypted at rest with SQLCipher (`sqlcipher3-wheels`).
  - Raw `SQLCIPHER_KEY` is never written to `.env`.
  - Local nodes boot `LOCKED` (HTTP `503` on clinical routes) and unlock into volatile RAM via a startup passphrase using a pluggable `KeyProvider` (with a `TPMKeyProvider` interface defined for production hardware).
- **LAN HTTPS & Network Isolation:**
  - Clinic nodes serve LAN traffic over HTTPS (Uvicorn TLS on port `8443` with clinic-specific `lan.crt` / `lan.key`).
  - Central PostgreSQL and FastAPI (`central-server:8000`) stay strictly internal on `gramcare-net`, reachable only through Nginx (`central-proxy`).
- **Separated Keys, Sign-Then-Encrypt Bundles & CRL Revocation:**
  - Distinct per-clinic ECDSA P-256 certs signed by the Local Root CA: `mtls` (`CLIENT_AUTH`), `bundle_sign` (`CODE_SIGNING`, signing-only, rejected for mTLS), and `lan` (`SERVER_AUTH`).
  - Offline bundles are sign-then-encrypted: ECDSA signature binding `batch_id`, `clinic_id`, and `event_week` + ephemeral AES-256-GCM payload encryption + central RSA-3072 RSA-OAEP key wrapping.
  - Compromised certs are revoked via `ca.crl` (enforced by Nginx `ssl_crl`) and PostgreSQL `revoked_certs`.
- **Encrypted USB Backups & Recovery:** Automated encrypted backup snapshots to `/mnt/usb-backup` plus a tested restore script.
- **FEFO Expiry-Aware Inventory & Inter-Clinic Transfers:** Batch-level medicine tracking (`medicine_batches`) dispensing First-Expired, First-Out (FEFO), paired with central `transfer_suggestions` balancing near-expiry surplus against impending stockouts.
- **Autonomous Offline `local_alerts`:** Clinic-side rule engine generating stockout, near-expiry, and disease-spike alerts even with zero connectivity.
- **Tamper-Evident Audit Logs:** SHA-256 hash-chained `audit_logs` (local) and `central_audit_logs` (central) supporting chain-integrity verification.
- **Missing-Data & 3-Year Forecasting Engine:** Aggregates keyed strictly by `event_week` (never receipt time), unreported weeks kept explicitly `NULL` (never imputed as `0`), 3-year (156-week) synthetic seeder, and Holt-Winters benchmarked against Simple Moving Average (SMA) with automatic SMA fallback when `< 104` non-missing weeks exist.
- **RBAC & Core State Machines:** Local offline roles (`patient`, `health_worker`, `doctor`), central role (`central_admin`), and enforced transitions for Node Security (`LOCKED -> UNLOCKED`), Sync Outbox (`pending -> sent -> acknowledged`, `failed` retry with same `batch_id`), Central Alerts (`open -> acknowledged -> resolved`), and Consultations (`queued -> synced -> replied -> reviewed`).

### 3.2 Out of Scope for v1 (Future Scope Only)

The following capabilities are **explicitly excluded from v1** and must not be pulled into Sprints 1–7:

- **WebRTC video consultations** (real-time live video/audio telemedicine; v1 uses asynchronous store-and-forward Lane B consultations only).
- **Federated Learning (Flower/FedAvg)** (distributed on-node model training; v1 uses zero-PII Lane A weekly aggregates and central forecasting only).

---

## 4. Risk Register

| ID | Risk Description | Likelihood | Impact | Mitigation Strategy | Contingency Plan |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **R-01** | **Device theft / DB key exposure:** A clinic node or disk is stolen, risking exposure of patient PII stored in SQLite. | Medium | Critical | Encrypt all 10 local tables via SQLCipher; never store raw `SQLCIPHER_KEY` in `.env`; boot `LOCKED` (HTTP `503`); keep derived key only in volatile RAM via `KeyProvider` (with `TPMKeyProvider` interface for production hardware). | Immediately revoke the clinic's `mtls` and `bundle_sign` certs via `provision_clinic.py --revoke`, force power-down/key zeroing, and restore clinical service onto replacement hardware from the latest encrypted USB backup. |
| **R-02** | **Silent clinic late-sync skew:** Disconnected clinics upload weeks-old bundles later, distorting trend lines or falsely zeroing prior weeks. | High | High | Key all aggregates strictly by `event_week` (never receipt timestamp); keep unreported weeks explicitly `NULL` (never impute `0`); re-run forecasts idempotently when late `event_week` data lands. | Flag affected clinic weeks as `partial/late` in the central dashboard, rerun affected `forecasts`, and notify `central_admin` if historical alert thresholds shift. |
| **R-03** | **Small-cell privacy hiding early outbreaks:** Suppressing counts `< 3` delays visibility of 1–2 early cases of serious notifiable diseases (e.g., cholera, measles). | Medium | Critical | Apply split Lane A logic: standard diseases roll `< 3` forward until cumulative `>= 3`, whereas notifiable diseases emit `count = NULL` and `low_count_present = true` immediately for the true `event_week` without revealing exact counts or PII. | Escalate `low_count_present = true` signals into high-priority `alerts` for human epidemiological review while clinic staff follow offline `local_alerts` protocols. |
| **R-04** | **SQLCipher / Windows build issues:** Native C compilation or wheel mismatches break `sqlcipher3-wheels` installation on Windows developer machines. | High | Medium | Standardize local runtime and tests inside Linux-based `python:3.12-slim` Docker containers; isolate SQLCipher access behind a clean DB adapter; pin verified wheel versions in `requirements.txt` during Sprint 2. | Run backend pytest suites inside Docker Compose (or WSL2 Linux venv) if host Windows wheel resolution fails, keeping CI and production behavior identical. |
| **R-05** | **Stolen clinic certificates:** An attacker copies `mtls.key` or `bundle_sign.key` to impersonate a clinic or inject poisoned surveillance bundles. | Low | Critical | Separate `mtls` (`CLIENT_AUTH`), `bundle_sign` (`CODE_SIGNING`, strictly not `CLIENT_AUTH`), and `lan` (`SERVER_AUTH`) keys; enforce `ssl_crl /certs/crl/ca.crl` on Nginx and mirror revocations in PostgreSQL `revoked_certs`; validate ECDSA signature binding `batch_id`, `clinic_id`, and `event_week`. | Run `python infra/provision_clinic.py --revoke <clinic-id>`, reload Nginx (`nginx -s reload`), insert serials into `revoked_certs`, quarantine suspicious `sync_batches`, and re-provision fresh keys under a new serial. |
| **R-06** | **Node hardware failure / data loss:** Power surges, SD/disk corruption, or water damage destroy an offline clinic's local database. | Medium | Critical | Schedule automated encrypted backups to `/mnt/usb-backup` (separate removable media); verify checksums and restore procedure in Sprint 3 and Sprint 6 drills; keep hash-chained audit logs inside backups. | Swap in spare node hardware, unlock with clinic passphrase, execute the tested restore script from the latest verified USB snapshot, and reconcile pending outbox batches against central `sync_batches`. |
| **R-07** | **Insufficient history for yearly Holt-Winters:** Newly onboarded or frequently offline clinics have fewer than 2 full years of non-missing weekly observations, causing unstable or failing seasonal fits. | High | Medium | Enforce a hard threshold: require `>= 104` non-missing `event_week` observations before enabling seasonal Holt-Winters; automatically fall back to Simple Moving Average (SMA); validate both models on the 156-week synthetic seeder. | Annotate forecast records in `forecasts` with `model_used = "SMA"` and wider uncertainty/warning badge in the React UI until sufficient clean history accumulates. |
| **R-08** | **Duplicate sync retries:** Flaky rural links drop HTTP responses after central ingestion commits, prompting clinics to resend the same bundle. | High | Medium | Retain the same immutable `batch_id` across `failed` retries (`pending -> sent -> acknowledged`); enforce `UNIQUE(batch_id)` on `sync_batches` and idempotent upsert/ACK semantics on central ingestion; bind `batch_id` inside the ECDSA signature. | Treat duplicate already-acknowledged `batch_id` uploads as idempotent HTTP `200` ACK replay without double-counting `disease_aggregates` or `medicine_aggregates`, logging the replay in `central_audit_logs`. |
| **R-09** | **LAN eavesdropping:** Unauthorized devices on a clinic Wi-Fi/router sniff staff logins, patient lookups, or consultation replies. | Medium | High | Terminate Uvicorn TLS directly on port `8443` with per-clinic CA-signed `lan.crt` / `lan.key` including host/IP SANs; trust Local Root CA on clinic devices; forbid plaintext HTTP on clinical routes; never expose Postgres or `central-server:8000` to the host network. | Rotate compromised `lan.key`/`lan.crt`, tighten clinic router WPA/VLAN isolation, and verify TLS enforcement via automated negative HTTP/cert checks in Sprint 7. |
| **R-10** | **Schedule overrun (missing early April target):** Scope creep, Docker/TLS debugging, or Sprint 5 frontend integration slips past Week 14. | Medium | High | Freeze v2 baseline scope (explicitly exclude WebRTC and Federated Learning); front-load high-risk infra/crypto in Sprints 1–3; enforce Definition of Done per sprint; protect Week 15 exclusively as stabilization buffer. | Cut non-essential visual polish in Sprint 5/6 (keeping core FR-01..FR-16 and NFR-01..NFR-08 intact) and convert Week 15 tasks strictly to defect triage and release rehearsal. |

---

## 5. Starter Requirements Traceability Matrix (RTM)

Maps every baseline Functional Requirement (`FR-01`–`FR-16`) and Non-Functional Requirement (`NFR-01`–`NFR-08`) to its target sprint, planned module/table, design artifact, and verification test ID.

### 5.1 Functional Requirements (`FR-01`–`FR-16`)

| ID | Requirement Summary | Target Sprint | Planned Module / Table | Design Artifact | Verification Test ID |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **FR-01** | Provision Local Root CA, CRL, central TLS/RSA-3072 keys, and separated clinic `mtls`, `bundle_sign`, and `lan` certificates with `--revoke` support. | Sprint 1 | `infra/provision_clinic.py`, `infra/certs/registry.json`, `clinics`, `revoked_certs` | `docs/security-privacy.md` (planned); `infra/provision_clinic.py` | `TEST-PKI-01` |
| **FR-02** | Boot local clinic nodes in `LOCKED` state (HTTP `503` on clinical routes) and unlock into volatile RAM via passphrase using `KeyProvider` (defining `TPMKeyProvider` interface). | Sprint 2 | `local-node/app/security/key_provider.py`, `local-node/app/main.py` | `docs/state-machines.md` (planned); `GEMINI.md` | `TEST-SEC-01` |
| **FR-03** | Authenticate offline local users (`patient`, `health_worker`, `doctor`) and enforce RBAC without internet connectivity. | Sprint 2 | `local-node/app/auth/`, table `users` | `docs/api-spec.md` (planned); `docs/database-design.md` (planned) | `TEST-AUTH-01` |
| **FR-04** | Register patients and record clinical encounters locally inside the SQLCipher-encrypted database. | Sprint 2 | `local-node/app/clinical/`, tables `patients`, `health_records` | `docs/database-design.md` (planned) | `TEST-CLIN-01` |
| **FR-05** | Manage medicine catalog, expiry-dated batches, and FEFO (First-Expired, First-Out) dispensing logs. | Sprint 2 | `local-node/app/inventory/`, tables `medicines`, `medicine_batches`, `medicine_usage_logs` | `docs/database-design.md` (planned) | `TEST-INV-01` |
| **FR-06** | Generate autonomous offline clinic alerts (low stock, near expiry, local disease spike) with zero connectivity. | Sprint 2 | `local-node/app/alerts/`, table `local_alerts` | `docs/architecture.md` (planned) | `TEST-ALRT-01` |
| **FR-07** | Aggregate Lane A zero-PII disease and medicine summaries with `< 3` standard-disease count roll-forward until cumulative `>= 3`. | Sprint 3 | `local-node/app/sync/aggregator.py`, `sync_outbox`, `disease_aggregates`, `medicine_aggregates` | `docs/security-privacy.md` (planned) | `TEST-PRIV-01` |
| **FR-08** | Emit notifiable-disease early signals immediately for `1–2` cases as `count = NULL` and `low_count_present = true` on the true `event_week`. | Sprint 3 | `local-node/app/sync/aggregator.py`, table `disease_aggregates` | `docs/security-privacy.md` (planned) | `TEST-PRIV-02` |
| **FR-09** | Package Lane A offline bundles using sign-then-encrypt (ECDSA binding `batch_id`, `clinic_id`, `event_week` + AES-256-GCM + RSA-OAEP) and retry `failed` batches with the same `batch_id`. | Sprint 3 | `local-node/app/sync/bundler.py`, `central-server/app/sync/ingest.py`, `sync_outbox`, `sync_batches` | `docs/api-spec.md` (planned); `docs/state-machines.md` (planned) | `TEST-SYNC-01` |
| **FR-10** | Key all surveillance/supply time series strictly by `event_week` and preserve unreported weeks as explicit `NULL` (never impute `0`). | Sprint 3 | `disease_aggregates`, `medicine_aggregates`, `central-server/app/sync/ingest.py` | `docs/database-design.md` (planned) | `TEST-TS-01` |
| **FR-11** | Enforce Nginx mTLS + `ca.crl`, reject `bundle_sign` certs for mTLS, authenticate `central_admin`, and check PostgreSQL `revoked_certs`. | Sprint 1 / Sprint 3 | `infra/nginx/mtls.conf`, `central-server/app/main.py` (`/api/v1/mtls-ping`), `central_users`, `revoked_certs`, `clinics` | `docs/security-privacy.md` (planned); `infra/nginx/mtls.conf` | `TEST-MTLS-01` |
| **FR-12** | Seed 3-year (156-week) synthetic history and run Holt-Winters vs. SMA benchmarking with automatic SMA fallback when `< 104` non-missing weeks exist. | Sprint 4 | `central-server/app/forecasting/`, table `forecasts` | `docs/architecture.md` (planned) | `TEST-FCST-01` |
| **FR-13** | Manage central outbreak and stockout alerts through `open -> acknowledged -> resolved` lifecycle. | Sprint 4 | `central-server/app/alerts/`, table `alerts` | `docs/state-machines.md` (planned) | `TEST-ALRT-02` |
| **FR-14** | Compute inter-clinic stock transfer suggestions balancing near-expiry surplus against predicted shortages. | Sprint 4 | `central-server/app/transfers/`, table `transfer_suggestions` | `docs/database-design.md` (planned) | `TEST-XFER-01` |
| **FR-15** | Relay consented Lane B store-and-forward consultations end-to-end encrypted outside `sync_outbox` over `/api/v1/consultations/sync` (`queued -> synced -> replied -> reviewed`). | Sprint 4 | `local-node/app/consults/`, `central-server/app/consults/`, `consultations`, `remote_consultations` | `docs/api-spec.md` (planned); `docs/state-machines.md` (planned) | `TEST-CONS-01` |
| **FR-16** | Provide automated encrypted USB backup (`/mnt/usb-backup`) + restore script, plus React role-based dashboards for clinics and `central_admin`. | Sprint 3 / Sprint 5 | `local-node/app/backup/`, `frontend/` (React + Vite + Tailwind CSS v4 + Recharts) | `docs/architecture.md` (planned); `docs/project-plan.md` | `TEST-BKUP-01`, `TEST-UI-01` |

### 5.2 Non-Functional Requirements (`NFR-01`–`NFR-08`)

| ID | Quality Attribute & Target | Target Sprint | Planned Module / Table | Design Artifact | Verification Test ID |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **NFR-01** | **Encryption at Rest & Key Hygiene:** All 10 local tables encrypted with SQLCipher; zero raw `SQLCIPHER_KEY` values in `.env`, repo, or logs. | Sprint 2 / Sprint 7 | `local-node/app/security/key_provider.py`, `.env.example`, `.gitignore` | `docs/security-privacy.md` (planned); `GEMINI.md` | `TEST-NFR-KEY-01` |
| **NFR-02** | **Transport & LAN Confidentiality:** LAN traffic strictly HTTPS (`:8443`); central proxy enforces TLS 1.2/1.3 mTLS + CRL; Postgres and `central-server:8000` unexposed to host. | Sprint 1 / Sprint 7 | `infra/nginx/mtls.conf`, `local-node/Dockerfile`, `docker-compose.yml` | `docs/security-privacy.md` (planned) | `TEST-NFR-TLS-01` |
| **NFR-03** | **Zero-PII Lane A Boundary:** Automated inspection confirms zero patient identifiers appear in `sync_outbox` payloads or any of the 9 central Lane A tables. | Sprint 3 / Sprint 7 | `local-node/app/sync/`, Lane A central tables (`disease_aggregates`, `medicine_aggregates`, etc.) | `docs/security-privacy.md` (planned) | `TEST-NFR-PII-01` |
| **NFR-04** | **Tamper-Evident Hash-Chained Auditing:** Modifying or deleting any row breaks SHA-256 chain verification on local `audit_logs` and central `central_audit_logs`. | Sprint 2 / Sprint 7 | `local-node/app/audit/`, `central-server/app/audit/`, `audit_logs`, `central_audit_logs` | `docs/security-privacy.md` (planned) | `TEST-NFR-AUD-01` |
| **NFR-05** | **Offline-First Availability & Recovery:** Core clinic workflows operate with central unreachable; `LOCKED` returns HTTP `503` on clinical routes; USB restore recovers intact DB and audit chain. | Sprint 2 / Sprint 6 | `local-node/`, `/mnt/usb-backup`, `backups/<clinic-id>/` | `docs/testing-strategy.md` (planned) | `TEST-NFR-OFF-01` |
| **NFR-06** | **Sync Idempotency:** Replaying an already-acknowledged `batch_id` causes zero duplicate rows or inflated counts across `sync_batches`, `disease_aggregates`, and `medicine_aggregates`. | Sprint 3 / Sprint 6 | `sync_outbox`, `sync_batches`, `central-server/app/sync/ingest.py` | `docs/api-spec.md` (planned) | `TEST-NFR-IDEMP-01` |
| **NFR-07** | **Forecast Integrity & Graceful Fallback:** Benchmark metrics compare Holt-Winters vs. SMA across the 156-week seeder; `< 104` non-missing weeks automatically fall back to SMA without crashing or imputing `0`. | Sprint 4 / Sprint 7 | `central-server/app/forecasting/`, table `forecasts` | `docs/testing-strategy.md` (planned) | `TEST-NFR-FCST-01` |
| **NFR-08** | **Reproducibility, Secret Hygiene & Docs Compliance:** Clean Docker Compose bring-up, zero committed keys/certs/CRLs/`.env`/`*.db`, and GitHub-renderable Mermaid across `docs/`. | Sprint 1 / Sprint 7 | `docker-compose.yml`, `.gitignore`, `docs/*.md`, `GEMINI.md` | `docs/project-plan.md`; `GEMINI.md` | `TEST-NFR-OPS-01` |

---

## 6. Change Control & Milestone Gate Checklist

- Every sprint PR merges via short-lived `feat/*` -> `dev` (tested integration) -> `main` (stable milestone).
- No `.env`, `infra/certs/`, `backups/`, private keys, certificates, CRLs, or `*.db` files may be logged, printed, or committed.
- Future scope items (WebRTC video consultations, Federated Learning with Flower/FedAvg) remain tracked outside the v1 RTM until post-April planning.
