# GEMINI.md — gramcare Architectural & Workflow Rules

Permanent engineering, security, privacy, and workflow rules for `gramcare` (Offline-First Rural Telemedicine & Supply Intelligence Platform).

## 1. Stack & Repository Layout

- `local-node/`: Python 3.11+ FastAPI serving over LAN HTTPS (Uvicorn TLS on port `8443`) + SQLite encrypted at rest with SQLCipher (`sqlcipher3-wheels`).
- `central-server/`: Python 3.11+ FastAPI + PostgreSQL behind an Nginx mTLS + CRL reverse proxy.
- `infra/`: `provision_clinic.py` (Local Root CA, CRL + `--revoke`, separated mTLS/bundle-signing/LAN-HTTPS keys, central RSA-OAEP encryption keypair), `nginx/mtls.conf`, and `docker-compose.yml` (kept at repository root `./docker-compose.yml`).
- `frontend/`: React + Vite + Tailwind CSS v4 (`@tailwindcss/vite`) + React Router + Axios + Lucide React + Recharts (built in Sprint 5).
- `docs/`: Software Engineering documentation using standard GitHub-renderable Mermaid (`flowchart`, `erDiagram`, `classDiagram`, `sequenceDiagram`, `stateDiagram-v2` — never `C4Context` or `architecture-beta`).

## 2. Security & Privacy Architecture

### Dual-Lane Privacy Boundary
- **Lane A (Anonymous Surveillance & Supply):** Zero PII. Standard diseases roll counts `< 3` forward until the cumulative count reaches `>= 3`; notifiable diseases with 1–2 cases emit `count = NULL` and `low_count_present = true` immediately for the true `event_week`.
- **Lane B (Consented Telemedicine Relay):** Store-and-forward consultations with explicit patient consent, end-to-end encrypted outside `sync_outbox` over `/api/v1/consultations/sync`.

### Key Protection
- Raw `SQLCIPHER_KEY` must **NEVER** be stored in `.env`.
- Local nodes boot in `LOCKED` state (returning HTTP `503` on clinical routes) and unlock into volatile RAM via a startup passphrase using a pluggable `KeyProvider` (with a `TPMKeyProvider` interface defined for production).

### Key Separation & Revocation
- Each clinic receives three distinct certificates/keypairs signed by the Local Root CA:
  - `mtls` (`CLIENT_AUTH`) — mutual TLS authentication against Nginx.
  - `bundle_sign` (`CODE_SIGNING`, signing-only, strictly not `CLIENT_AUTH`) — offline bundle signing.
  - `lan` (`SERVER_AUTH`) — local LAN HTTPS serving.
- Offline bundles are sign-then-encrypted: ECDSA signature binding `batch_id`, `clinic_id`, and `event_week` + ephemeral AES-256-GCM payload encryption + central RSA-OAEP key wrapping.
- Stolen or compromised certificates are revoked via `ca.crl` (enforced by Nginx `ssl_crl`) and PostgreSQL `revoked_certs`.

### Missing-Data & Time-Series Integrity
- Aggregates are keyed by `event_week` (never receipt time).
- Unreported weeks remain explicitly `NULL` (never imputed as `0`).
- 3-year (156-week) synthetic seeder; Holt-Winters is benchmarked against Simple Moving Average (SMA) with automatic SMA fallback when `< 104` non-missing weeks exist.

### Field Resilience & Clinical Features
- Automated encrypted USB backups (`/mnt/usb-backup`) + restore script.
- Expiry-aware FEFO (First-Expired, First-Out) medicine batches + inter-clinic transfer suggestions.
- Autonomous offline `local_alerts` on clinic nodes.
- SHA-256 hash-chained, tamper-evident audit logs.

## 3. Database Split

### Local Clinic DB (10 SQLCipher-encrypted tables)
`users`, `patients`, `health_records`, `medicines`, `medicine_batches`, `medicine_usage_logs`, `sync_outbox`, `consultations`, `local_alerts`, `audit_logs`.

### Central Server DB (11 PostgreSQL tables)
- **Lane A (Zero-PII):** `central_users`, `clinics`, `revoked_certs`, `sync_batches`, `disease_aggregates`, `medicine_aggregates`, `forecasts`, `alerts`, `transfer_suggestions`.
- **Lane B (Segregated Consultation Relay & Audit):** `remote_consultations`, `central_audit_logs`.

## 4. Core State Machines

- **Node Security:** `LOCKED -> UNLOCKED`
- **Sync Outbox Batch:** `pending -> sent -> acknowledged` (`failed` retries using the same `batch_id`)
- **Central Alerts:** `open -> acknowledged -> resolved`
- **Consultations:** `queued -> synced -> replied -> reviewed`

## 5. Roles (RBAC)

- **Local offline auth:** `patient`, `health_worker`, `doctor`
- **Central auth:** `central_admin`

## 6. Out of v1 Scope (Future Scope Only)

- WebRTC video consultations
- Federated Learning (Flower/FedAvg)

## 7. Workflow, Git & Secret Hygiene

- **Branches:** `main` (stable milestones), `dev` (tested integration), short-lived `feat/*`.
- **Secret Hygiene:** NEVER print, log, modify, or commit `.env` files, `infra/certs/`, `backups/`, private keys, certs, CRLs, or `*.db` files.
- **Sandbox Rule:** Antigravity edits files and runs `npm --prefix frontend run lint` / `npm --prefix frontend run build` only; user runs `python`, `pip`, `pytest`, `git`, and `docker compose` in PowerShell.
