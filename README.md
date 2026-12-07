# TCF Offer Desk

Offer-letter automation for The Convergence Foundation's Talent Acquisition CoE: deterministic rules, human review, and privacy by design.

![Python 3.12](https://img.shields.io/badge/Python-3.12-blue)
![PostgreSQL 16](https://img.shields.io/badge/PostgreSQL-16-336791)
![Docker](https://img.shields.io/badge/Docker-Compose-2496ED)
![Stage](https://img.shields.io/badge/stage-demo-amber)
![Data](https://img.shields.io/badge/data-synthetic%20only-lightgrey)

---

## What it does and why

Manual offer-letter drafting across multiple entities and employment types is slow and error-prone: compensation breakdowns are recalculated by hand, unapproved wording creeps into templates, and candidate PII ends up scattered across emails and shared drives.

TCF Offer Desk replaces ad-hoc drafting with a deterministic, privacy-first workflow. Candidates submit their own details through a locked-down portal after explicit consent, a rules engine computes exact Indian CTC/stipend figures into integrity-locked templates, and every text deviation requires a reason code before reaching an approver. All personal data is encrypted per case in Vault Transit so cases can be crypto-erased on demand.

---

## The journey

```mermaid
flowchart LR
    A["TA creates case"] --> B["One-time link & OTP"]
    B --> C["Privacy notice & consent"]
    C --> D["Candidate details intake"]
    D --> E["Deterministic letter build"]
    E --> F["Reason-coded edits"]
    F --> G["Submit for approval"]
    G --> H["Approver passkey review"]
    H --> I["Signature"]
    I --> J["Dispatch"]
    J --> K["Candidate accepts"]

    classDef built fill:#dcfce7,stroke:#16a34a,color:#14532d
    classDef planned fill:#fef3c7,stroke:#d97706,color:#78350f
    class A,B,C,D,E,F,G built
    class H,I,J,K planned
```

---

## Architecture

```mermaid
flowchart TB
    subgraph StaffDoor["Staff Door (port 8443)"]
        S["Staff Browser + Device Cert"] --> N1["nginx (strict mTLS)"]
        N1 --> O["oauth2-proxy (Google Login)"]
        O --> D["desk (Flask Staff Dashboard)"]
    end

    subgraph CandDoor["Candidate Door (port 8444)"]
        C["Candidate Browser"] --> N2["nginx (TLS)"]
        N2 --> W["ModSecurity WAF (OWASP CRS)"]
        W --> P["portal (Flask Candidate Portal)"]
    end

    D --> CORE["core (Rules, Templates, Crypto, Audit)"]
    P --> CORE
    CORE --> PG["PostgreSQL 16 (Ciphertext + Hash Chain)"]
    CORE --> VT["HashiCorp Vault Transit (Per-Case Keys)"]
```

**Planned Zone 2 (AI Privacy Gateway):** A separate MCP privacy gateway will sit in Zone 2 so any AI assistant sees only de-identified, aggregate, or structural data—never candidate names, contact details, compensation, or raw letter text.

---

## Key design decisions

- **Strict two-zone data split:** Sensitive candidate PII and Vault keys stay in Zone 1 (`data` network); external edges (`staff_edge`, `cand_edge`) are isolated in Docker Compose so the candidate side can never reach `oauth2-proxy` or the staff app.
- **Deterministic rules engine (no AI):** Compensation splits, Indian number formatting, probation, duration, and notice defaults are computed deterministically in Python with no LLM in the loop.
- **Three process gates:**
  1. *Template coverage (P1):* Live templates are SHA-256 locked and restricted to an allow-list of 8 placeholders.
  2. *Reason-coded deviations (P2):* Any staff edit to a machine draft requires a valid reason code and note before submission.
  3. *Fingerprint-locked approval (P3):* Submitting binds the exact edited PDF SHA-256; any subsequent edit voids the submission.
- **Zero-trust access (toggleable for open demo):** Google login via `oauth2-proxy` is ON by default (`REQUIRE_STAFF_LOGIN=true`); strict mTLS is ON too (`REQUIRE_DEVICE_CERT=true`): nginx refuses any visitor without a device certificate from our own CA. Single-role separation (`STAFF_TA_EMAILS` vs `STAFF_APPROVER_EMAILS`) and nginx forged-header stripping remain active, and the two gates are switched live with `python -m scripts.staff_access status | mtls on|off | login on|off`, which keeps `.env`, the generated `nginx/snippets/staff-access.conf` and the running app in step (nginx is tested before reload and rolled back on failure; every switch is audited; turning both off needs `--i-understand-door-is-open` and `ALLOW_OPEN_STAFF_DOOR=1`). Do not edit the generated file by hand. Never run with Google login off on a public address. Candidates require a 256-bit one-time link, a 6-digit OTP, and a browser-bound `__Host-` session cookie.
- **Immutable audit log:** `audit_log` is hash-chained (`sha256(prev_hash + row)`) with PostgreSQL triggers blocking `UPDATE`, `DELETE`, and `TRUNCATE`, and rejects forbidden PII keys.

---

## Tech stack

| Layer | Demo (this repo) | Production equivalent |
|---|---|---|
| Key management & encryption | HashiCorp Vault 1.18 (Transit) | Cloud KMS / Managed HSM |
| Database | PostgreSQL 16 (Docker volume) | Cloud SQL / Managed PostgreSQL |
| Web application firewall | ModSecurity + OWASP CRS | Cloud Armor / Managed WAF |
| Staff authentication | `oauth2-proxy` (Google OAuth) + nginx mTLS | Google IAP / Enterprise SSO + MDM mTLS |
| PDF generation | WeasyPrint 70.0 + Pango | Containerized WeasyPrint / Managed PDF service |
| Application runtime | Python 3.12 + Flask + Gunicorn | Cloud Run / AKS / Managed Containers |

---

## Security and privacy (India DPDP Act)

Controls **implemented in code today**:
- **Per-case encryption & crypto-erase:** Each case has dedicated Vault Transit keys (`core/crypto.py`); destroying a case's key renders stored ciphertext permanently unreadable.
- **Explicit notice & consent:** Candidates view a versioned DPDP privacy notice before data entry; consent is recorded with notice version, IP, and a hashed browser identifier.
- **Age gate for internships:** Under-18 applicants are stopped at `PARENTAL_CONSENT_REQUIRED` without collecting personal details.
- **Data minimization in logs:** `audit_log` forbids PII keys (`name`, `email`, `phone`, `address`, `salary`, etc.), and ModSecurity uses `MODSEC_AUDIT_LOG_PARTS: AHZ` with `ACCESSLOG: /dev/null` so tokens, OTPs, and form inputs are not logged.
- **Least-privilege runtime:** `app` and `portal` connect using a restricted PostgreSQL role (`APP_DB_PASSWORD`) and a scoped Vault token (`VAULT_APP_TOKEN`).
- **Strict CSP & session binding:** Candidate pages use no inline scripts/styles or third-party resources; sessions use `__Host-od_session` (`Secure`, `HttpOnly`, `SameSite=Strict`).

**Planned:**
- Zone 2 MCP privacy gateway for AI-assisted workflows without PII exposure.
- External write-once audit log sink outside PostgreSQL.
- Automated retention/purge schedules and Cloud KMS auto-unseal.

---

## Status and roadmap

| Phase | Scope | Status |
|---|---|---|
| Phases 1–6 | Postgres + Vault Transit, mTLS + Google gate, crypto-erase & audit chain, WAF + candidate portal, rules engine + templates + PDF drafts, TA dashboard & deviation review | Done |
| Phase 7 | Approver queue and passkey verification | Planned |
| Phase 8 | Letter signing, dispatch, and candidate acceptance | Planned |
| Phase 9 | UI polish | Planned |
| Phase 10 | End-to-end run-through | Planned |
| Beyond | MCP privacy gateway (Zone 2), CI/CD, Azure deployment | Planned |

---

## Quick start (Windows PowerShell + Docker Desktop)

1. **Create `.env` from the template** and fill in database passwords, Google OAuth credentials, cookie secret, and staff emails:
   ```powershell
   Copy-Item .env.example .env
   ```
2. **Start PostgreSQL and Vault**, then initialize Vault (creates the unseal key, root token, transit engine, and scoped app token):
   ```powershell
   docker compose up -d postgres vault
   .\venv\Scripts\python.exe -m scripts.vault_bootstrap
   ```
3. **Run database migrations:**
   ```powershell
   .\venv\Scripts\python.exe -m db.migrate
   ```
4. **Issue a staff mTLS device certificate** (strict mTLS is ON, so every staff laptop needs one). The certificate manager asks for the CA passphrase, then prints a one-time link:
   ```powershell
   .\venv\Scripts\python.exe -m scripts.cert_manager
   ```
   Import the downloaded `.p12` into Windows (double-click it, choose "Current User", enter its one-time password) before opening the staff dashboard.
5. **Start the full stack:**
   ```powershell
   docker compose up -d
   ```
   - Staff dashboard (local): `https://localhost:8443`
   - Candidate portal (local): `https://localhost:8444`

For exposing the demo over Tailscale Funnel (`https://<device>.<tailnet>.ts.net`), `nginx/live/staff-live.conf`, and external verification, see [LIVE_DEMO_RUNBOOK.md](LIVE_DEMO_RUNBOOK.md).

---

## Running the checks

| Suite | Command | Expected result |
|---|---|---|
| Phase 3 (crypto, DB least privilege, audit) | `.\venv\Scripts\python.exe phase3_check.py` | `73 passed, 0 failed` |
| Phase 4 (candidate portal, OTP, CSP, sessions) | `.\venv\Scripts\python.exe phase4_check.py` | `122 passed, 0 failed` |
| Phase 5 (rules engine, templates, draft pipeline) | `docker compose --profile admin run --rm desk-check` | `181 passed, 0 failed` |
| Phase 6 (staff dashboard, deviations, mTLS gate) | `docker compose --profile admin run --rm desk-check` | `229 passed, 0 failed` |

---

## Repository layout

```text
.
├── app/            # Phase 2 mTLS + OAuth gate verification app
├── core/           # Shared domain logic: config, crypto, rules, templates, PDF render, audit
├── db/             # PostgreSQL migration runner and SQL migrations (001–010)
├── desk/           # Staff dashboard (Flask app, templates, static assets, Dockerfile)
├── nginx/          # Reverse proxy configs (staff mTLS on 8443, candidate TLS on 8444)
├── portal/         # Candidate portal (Flask app, DPDP notice, intake templates, Dockerfile)
├── scripts/        # Host CLI tools (Vault bootstrap, device certs, template publishing, live verify)
├── templates/      # Approved v4 offer-letter markdown templates and compensation rules
├── vault/          # Vault server HCL config, least-privilege app policy, and unseal script
├── docker-compose.yml
├── LIVE_DEMO_RUNBOOK.md
├── LICENSE
└── requirements.txt
```

---

## Honest limitations

- **Vault auto-unseal (static seal):** OpenBao unseals itself from a key FILE (`secrets/seal/unseal.key`, made by `python -m scripts.gen_seal_key`; on Azure later a vTPM-sealed tmpfs file, see `extras/vtpm/README.md`). No unseal key is in `.env` and there is no `vault-unseal` container (it remains only behind the compose profile `legacy-unseal` for the old mode). `.env` still holds `VAULT_DEV_ROOT_TOKEN`. Whoever can read the key file can open the Vault data; keep one copy in your password manager. Test: `python -m scripts.seal_check`.
- **Templates pending legal review:** The six v4 offer-letter templates and compensation rules are awaiting formal legal sign-off.
- **Google Workspace data region:** Confirming non-India data residency / transfer compliance for Google OAuth / Workspace is a pending legal check.
- **Synthetic data only:** All seeded organisations, staff accounts, and test cases in this repository are synthetic.

---

## Licence

Proprietary. All rights reserved. See [LICENSE](LICENSE).

