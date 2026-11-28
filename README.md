# GitHub Exposure Intelligence (GHEI)

Self-hosted defensive security intelligence platform for identifying potentially exposed secrets and credentials in publicly accessible GitHub content (and explicitly authorized private repositories).

GHEI uses **strictly deterministic analysis** — compiled regular expressions, Shannon entropy scoring, contextual keyword weighting, placeholder suppression, and optional Gitleaks CLI execution. It has **zero LLM, AI inference, or cloud AI dependencies**.

---

## Key Capabilities

- **On-Demand Dual Monitoring Modes**
  - **Global Discovery**: Searches public GitHub repositories using GitHub Code Search (`/search/code`) with customizable queries, checkpointing, and rate-limit awareness.
  - **Targeted Monitoring**: Monitors specific GitHub usernames (`user`), organizations (`org`), and individual repositories (`repo`), inspecting default-branch trees and incremental commit diffs via persisted commit checkpoints. Private repositories are blocked unless explicitly authorized (`allow_private=true`) and backed by an appropriately scoped token.
- **Deterministic Secret Detection (Module B)**
  - Configurable YAML rules (`config/rules/default_rules.yaml`) covering AWS, GCP, Azure, GitHub, GitLab, Slack, Stripe, SendGrid, PyPI, npm, Telegram, Discord webhooks, database URIs, PEM private key blocks, JWTs, and password/auth assignments.
  - Contextual Shannon entropy detection for unlabeled high-entropy secrets.
  - Built-in placeholder and false-positive filtering (`AKIAIOSFODNN7EXAMPLE`, `${ENV_VAR}`, `changeme`, lockfiles, binaries, test/doc paths).
  - Optional Gitleaks CLI integration (`--no-git` on ephemeral auto-cleaned temp files).
- **Mandatory Redaction & Non-Reversible Fingerprinting (Module D)**
  - Raw discovered secrets are **never** stored in SQLite/PostgreSQL, returned by APIs, rendered in the dashboard, emitted in application logs, or sent to Telegram/Discord.
  - Deduplication relies on keyed `HMAC-SHA256` fingerprints (`GHEI_HMAC_SECRET`).
- **Risk Assessment & Finding Lifecycle (Modules C & E)**
  - Deterministic severity (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `INFORMATIONAL`), 0–100 risk score, confidence, and rationale factors. Never claims a credential is active or valid.
  - Lifecycle statuses: `new`, `previously_observed`, `duplicate`, `acknowledged`, `resolved`, `false_positive`. Findings are never auto-deleted when absent in later scans.
- **Notifications, Exports & SOC Dashboard (Module F)**
  - Telegram Bot API and optional Discord webhook alerts with redacted previews and responsible disclosure guidance.
  - Exportable JSON and formula-injection-safe CSV reports.
  - Responsive desktop/mobile SOC dashboard served directly by FastAPI.

---

## Project Structure

```
ghei/
├── backend/
│   ├── app/
│   │   ├── api/            # FastAPI routers (auth, scans, findings, targets, rules, settings, reports, health)
│   │   ├── analysis/       # Risk assessment engine
│   │   ├── collectors/     # GitHub REST & GraphQL client
│   │   ├── core/           # Config, PBKDF2/JWT/Fernet crypto, redaction engine, security middleware
│   │   ├── database/       # SQLAlchemy 2.0 engine & session management (SQLite + PostgreSQL)
│   │   ├── detection/      # Regex engine, Shannon entropy, placeholder filter, Gitleaks adapter
│   │   ├── findings/       # Deduplication, triage, and disclosure guidance service
│   │   ├── models/         # ORM entities
│   │   ├── notifications/  # Telegram & Discord dispatchers
│   │   ├── schemas/        # Pydantic v2 request/response contracts
│   │   ├── services/       # Encrypted settings & scan orchestrator
│   │   └── main.py         # FastAPI entry point
│   └── tests/              # Pytest unit and integration test suite
├── config/rules/           # Default YAML rules and Gitleaks TOML configuration
├── docs/                   # Architecture and security/operations documentation
├── frontend/               # Lightweight SOC dashboard (HTML/CSS/ES Modules JS)
├── scripts/                # Bootstrap helper for local .env key generation
├── Dockerfile              # Hardened multi-arch Python 3.12 + Gitleaks v8.30.1 image
├── docker-compose.yml      # Self-hosted compose config (SQLite default + PostgreSQL profile)
├── .env.example            # Placeholder-only environment template
├── pytest.ini
└── requirements.txt
```

---

## Local Installation & Quick Start (Python 3.12+)

### 1. Create Virtual Environment & Install Dependencies

Linux / macOS:
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

Windows (PowerShell):
```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

### 2. Configure Environment Secrets

Generate a local `.env` from `.env.example` with fresh 256-bit random cryptographic keys and an initial admin password:

```bash
python scripts/bootstrap.py
```

Review `.env` and optionally add `GHEI_GITHUB_TOKEN`, `GHEI_TELEGRAM_BOT_TOKEN`, `GHEI_TELEGRAM_CHAT_ID`, or `GHEI_DISCORD_WEBHOOK_URL` (or configure them securely later in the Settings UI, where they are encrypted at rest).

> **Note:** Never commit `.env` to version control.

### 3. Run the Application

```bash
# From the repository root (ghei/)
PYTHONPATH=backend uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Windows (PowerShell):
```powershell
$env:PYTHONPATH = "backend"
.\.venv\Scripts\uvicorn.exe app.main:app --host 127.0.0.1 --port 8000
```

Open `http://127.0.0.1:8000` in your browser and sign in with your configured admin credentials. Interactive OpenAPI documentation is available at `http://127.0.0.1:8000/api/docs` and `http://127.0.0.1:8000/api/redoc`.

### 4. Run Automated Tests

```bash
pytest
```

All tests use synthetic test credentials and mock HTTP transports (`httpx.MockTransport`), making zero external network calls.

---

## Docker & Docker Compose Deployment

The included [Dockerfile](Dockerfile) builds a non-root container (`UID 10001`) based on `python:3.12-slim-bookworm` with SHA256-verified Gitleaks (`v8.30.1`) installed.

### SQLite Mode (Default)

1. Generate `.env` via `python scripts/bootstrap.py` (or populate `.env` from `.env.example`), setting `GHEI_APP_ENV=production` and `GHEI_DATABASE_URL=sqlite:////app/data/ghei.db`.
2. Build and start:
   ```bash
   docker compose up -d --build
   ```
3. Verify health:
   ```bash
   curl http://127.0.0.1:8000/api/health
   ```

### PostgreSQL Mode

1. Set `POSTGRES_PASSWORD` in `.env` and configure:
   ```env
   GHEI_DATABASE_URL=postgresql+psycopg://ghei_user:YOUR_DB_PASSWORD@postgres:5432/ghei
   ```
2. Start both services using the `postgres` profile:
   ```bash
   docker compose --profile postgres up -d --build
   ```

> **Reverse Proxy & Public HTTPS (`proxy` profile):** To expose GHEI securely to browsers over automated HTTPS via Caddy, set `GHEI_DOMAIN=your.domain.example` (or `<ip-dashed>.sslip.io`), `GHEI_COOKIE_SECURE=true`, and `GHEI_CORS_ORIGINS=https://your.domain.example` in `.env`, open TCP ports `80` and `443`, and run:
> ```bash
> docker compose --profile proxy up -d --build
> ```

---

## GitHub API Limitations & Coverage Notes

1. **Code Search Requires Authentication**: GitHub REST `/search/code` rejects anonymous requests with HTTP `401`. Global Discovery requires a configured GitHub token; Targeted Monitoring works on public repositories without a token (subject to lower unauthenticated rate limits of 60 requests/hour).
2. **Search Rate Limits**: Authenticated `/search/code` is limited to **10 requests/minute** (core REST API is 5,000 requests/hour).
3. **1,000-Result Query Cap**: GitHub Search returns at most 1,000 results (`per_page=100`, max 10 pages) per query.
4. **Query Semantics**: REST `/search/code` searches literal tokens and qualifiers (`filename:`, `extension:`, `org:`, `user:`, `repo:`) rather than arbitrary regexes. GHEI uses targeted search queries to fetch candidate files and evaluates full regular expressions, entropy, and Gitleaks locally.
5. **Default Branch & File Size Limits**: GitHub Code Search indexes only default branches, skips files over 384 KB, and excludes forks by default. Targeted Monitoring supplements this by scanning recursive repository trees and recent commit patches.

---

## Additional Documentation

- [Architecture & Database/API Design](docs/architecture.md)
- [Security Assumptions, Responsible Disclosure & Operations](docs/security_and_operations.md)
- [Development Progress Tracker](DEVELOPMENT.md)
