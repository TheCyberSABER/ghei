# GHEI — Security Assumptions, Responsible Disclosure & Operations Guide

## 1. Security Design & Threat Model

### 1.1 Zero Plaintext Secret Persistence
- `SecretDetectionEngine` computes the keyed `HMAC-SHA256` fingerprint and creates `redacted_preview` and `redacted_context` **inside the detection boundary** before returning `DetectedSecretCandidate`.
- No database model, Pydantic schema, notification payload, or CSV/JSON export stores or accepts raw credential values.
- `SecretRedactingFilter` is attached to the root Python logger, `uvicorn`, and `httpx` loggers so accidental URL token or header leaks are scrubbed before emission.
- Global exception handlers sanitize `HTTPException` and validation error strings via `RedactionEngine.redact_text()` and suppress stack traces in HTTP 500 responses.

### 1.2 Cryptography & Key Hygiene
- **HMAC Fingerprinting**: Keyed `HMAC-SHA256(GHEI_HMAC_SECRET, "{category}:{secret}")` enables deduplication across scans without storing reversible hashes or plaintext.
- **Settings Encryption**: Runtime overrides for GitHub tokens, Telegram bot tokens, and Discord webhook URLs are encrypted using `cryptography.fernet.Fernet` derived from `GHEI_ENCRYPTION_KEY`.
- **Password Hashing**: Operator accounts use PBKDF2-HMAC-SHA256 (`310,000` iterations, 16-byte random salt) verified with constant-time comparison (`hmac.compare_digest`).
- **Session & CSRF Protection**: Browser logins set an `HttpOnly`, `SameSite=Strict` session cookie alongside a per-session `csrf` claim verified via `X-CSRF-Token` on all mutating (`POST`, `PUT`, `PATCH`, `DELETE`) requests. Bearer authentication is also supported for programmatic API clients.

### 1.3 Production Hardening Requirements
When `GHEI_APP_ENV=production`:
1. `GHEI_HMAC_SECRET`, `GHEI_SESSION_SECRET`, and `GHEI_ENCRYPTION_KEY` **must** be explicitly set in the environment (startup fails otherwise).
2. `GHEI_ADMIN_PASSWORD` or `GHEI_ADMIN_PASSWORD_HASH` **must** be supplied if no admin user exists yet.
3. Place GHEI behind a TLS-terminating reverse proxy (`GHEI_COOKIE_SECURE=true`) and restrict `GHEI_CORS_ORIGINS` to your dashboard origin.
4. Restrict host binding to `127.0.0.1` or an internal VPN interface (`GHEI_BIND_ADDR=127.0.0.1` in `docker-compose.yml`).

### 1.4 Non-Goals & Defensive Guardrails
- GHEI **never** attempts to log in with, replay, verify, or test discovered credentials against third-party services.
- GHEI **never** performs git pushes, issue creation, pull requests, or destructive repository operations.
- GHEI **never** auto-contacts maintainers or publishes findings externally.

---

## 2. Responsible Disclosure Workflow

When GHEI surfaces a candidate exposure:
1. **Manual Triage**: Inspect the redacted context, file path, entropy, and risk factors in the Findings detail view to verify whether the match is a real exposure or a benign fixture (`false_positive`).
2. **Never Test the Secret**: Confirm exposure scope purely from repository context and commit metadata without probing external APIs.
3. **Locate Official Security Channel**: Use the `security_policy_url` (`SECURITY.md` discovered via GitHub GraphQL) or the repository owner profile link stored in `disclosure_channel`.
4. **Private Outreach**: Notify the maintainer privately with the repository, file path, commit SHA, and redacted preview (last/first characters only), advising immediate credential revocation/rotation and history remediation.
5. **Track Lifecycle**: Update finding status through `acknowledged` → `resolved` (with audit-logged resolution notes). Findings remain preserved for auditability even if removed from GitHub in subsequent scans.

---

## 3. Operational Runbook

### Managing Rules
- Default rules reside in `config/rules/default_rules.yaml` and sync into `detection_rules` on startup.
- Operators can toggle built-in rules or add custom regex rules via **Settings → Detection Rules** or `POST /api/rules` / `PATCH /api/rules/{rule_id}`.
- Gitleaks supplemental allowlists live in `config/rules/gitleaks.toml`.

### Rotating Cryptographic Keys
- Rotating `GHEI_SESSION_SECRET` invalidates active browser/API sessions cleanly.
- Rotating `GHEI_ENCRYPTION_KEY` requires re-entering stored runtime tokens in Settings (`PUT /api/settings`).
- Rotating `GHEI_HMAC_SECRET` changes newly computed fingerprints; keep `GHEI_HMAC_SECRET` stable across upgrades to preserve historical finding deduplication.

### Backups
- **SQLite**: Back up the `data/ghei.db` file (or `ghei_data` Docker volume) while using SQLite online backup (`sqlite3 ghei.db ".backup backup.db"`).
- **PostgreSQL**: Standard `pg_dump` against the `ghei` database.
