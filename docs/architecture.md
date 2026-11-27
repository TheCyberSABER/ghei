# GitHub Exposure Intelligence (GHEI) — Architecture & Design

## 1. System Overview

GitHub Exposure Intelligence (GHEI) is a self-hosted, deterministic defensive security intelligence platform designed to identify potentially exposed credentials and sensitive tokens in publicly accessible GitHub content (and explicitly authorized private targets).

GHEI strictly operates without LLM APIs, AI inference, credential validation/exploitation, or automated public disclosure.

```
+-------------------------------------------------------------------+
|                   Lightweight SOC Web Dashboard                   |
|   Overview | Scan Center | Findings | Targets | Settings | Reports |
+---------------------------------+---------------------------------+
                                  | HTTPS / Cookie+CSRF / Bearer JWT
                                  v
+-------------------------------------------------------------------+
|                       FastAPI Backend API                         |
|  Auth & Rate Limit | Security Headers | Audit Log | Error Shield  |
+----+------------------+------------------+------------------+-----+
     |                  |                  |                  |
     v                  v                  v                  v
+----------+   +----------------+   +--------------+   +-----------+
| Module A |   | Module B + C   |   | Module D + E |   | Module F  |
| GitHub   |-->| Detection &    |-->| Redaction &  |-->| Reports & |
| Collector|   | Risk Engine    |   | Finding Mgmt |   | Alerts    |
+----+-----+   +--------+-------+   +------+-------+   +-----+-----+
     |                  |                  |                 |
     v                  v                  v                 v
GitHub REST &     Gitleaks CLI +      SQLAlchemy ORM     Telegram /
GraphQL APIs      Regex + Entropy    (SQLite/Postgres)   Discord /
                                                         JSON & CSV
```

## 2. Independent Modules

### Module A: GitHub Collector (`backend/app/collectors/github_client.py`, `scanner_service.py`)
- **Global Discovery**: Uses GitHub Code Search (`GET /search/code`) and Repository Search (`GET /search/repositories`) across configured search dorks/patterns.
- **Targeted Monitoring**: Accepts `user`, `org`, and `repo` targets. Enumerates target repositories, inspects default branch trees (`GET /repos/{owner}/{repo}/git/trees/{branch}?recursive=1`) and recent commits (`GET /repos/{owner}/{repo}/commits`), and fetches file contents within configurable size and exclusion limits.
- **GraphQL Enrichment**: Queries `/graphql` for repository metadata, primary owner, and `securityPolicyUrl` (`SECURITY.md`) to populate responsible disclosure guidance efficiently.
- **Private Repositories**: Disabled by default (`allow_private=False`). Only queried when an operator explicitly marks a target `allow_private=True` AND supplies an authorized GitHub token.
- **Resilience**: Honors `X-RateLimit-Remaining`, `X-RateLimit-Reset`, and `Retry-After`; performs exponential backoff with jitter on HTTP 429/5xx; persists `ScanCheckpoint` records (`last_commit_sha`, `last_cursor`, `last_page`); supports cooperative scan cancellation.

### Module B: Secret Detection Engine (`backend/app/detection/`)
- **Rule Loader**: Loads modular YAML rules from `config/rules/default_rules.yaml` merged with database rule toggles/custom rules.
- **Deterministic Layers**:
  1. Compiled regex pattern matching across API keys, cloud credentials, database URIs, private key PEM headers, authentication secrets, password assignments, and webhook secrets.
  2. Shannon entropy analyzer on contextual assignments (`password`, `secret`, `token`, `api_key`, `auth`, `credential`, `private_key`) to catch unlabeled or bespoke high-entropy secrets.
  3. False-positive & placeholder filter (`PlaceholderFilter`) removing common documentation placeholders (`changeme`, `example`, `your_api_key`, `${ENV_VAR}`, `AKIAIOSFODNN7EXAMPLE`, low-entropy repeating sequences) and binary/lockfile paths.
  4. Optional Gitleaks CLI engine (`GitleaksScanner`) running `gitleaks detect --no-git` on ephemeral sanitized temp files that are immediately removed in a `finally` block, merging deduplicated matches.

### Module C: Risk Assessment Engine (`backend/app/analysis/risk_engine.py`)
- Computes severity (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `INFORMATIONAL`), `risk_score` (0-100), and `confidence` (0.0-1.0) using:
  - Rule base severity & specificity
  - Secret category impact
  - File path context (production config vs test/docs/examples)
  - Shannon entropy score
  - Placeholder suspicion check
  - Duplicate/prior observation context
- Explicitly records that static detection **cannot** verify whether a credential is active or valid.

### Module D: Secret Redaction Engine (`backend/app/core/redaction.py`)
- Enforces zero plaintext secret storage across DB, UI, logs, errors, and alerts.
- Generates truncated redacted previews (never revealing >= 50% of short secrets or > 8 characters total).
- Sanitizes surrounding context lines (`redacted_context`) so matched secrets and secondary credentials on the same line are masked.
- Computes non-reversible keyed `HMAC-SHA256` fingerprints using `GHEI_HMAC_SECRET` from environment variables.
- Attaches `SecretRedactingFilter` to Python logging handlers to scrub accidental token leakage from logs.

### Module E: Finding Management (`backend/app/findings/service.py`)
- Supports lifecycle statuses: `new`, `previously_observed`, `duplicate`, `acknowledged`, `resolved`, `false_positive`.
- Exact `(repository_full_name, file_path, fingerprint)` re-detections deduplicate cleanly (`occurrence_count` incremented, `last_seen_at` updated, `new` transitions to `previously_observed` on subsequent scans while `false_positive`/`acknowledged` stay preserved).
- Same-fingerprint detections in different paths/repos link via `duplicate_of_id` and default to `duplicate` status to reduce alert fatigue.
- Never deletes findings automatically when absent from a subsequent scan.

### Module F: Reporting & Notifications (`backend/app/notifications/`, `backend/app/api/reports.py`)
- Dispatches alerts via Telegram Bot API and optional Discord Webhook with finding ID, repository, file path, category, severity, timestamp, redacted preview, and responsible disclosure guidance.
- Exports filtered JSON and formula-injection-safe CSV reports.

## 3. GitHub API Capabilities & Coverage Limitations

Documented operational boundaries for Global Discovery and Targeted Monitoring:

1. **Authentication Requirement for Code Search**: GitHub's REST `/search/code` endpoint requires authentication (a valid GitHub PAT). Unauthenticated global code searches are rejected by GitHub (`401 Unauthorized`). Global discovery falls back gracefully or reports clear actionable errors when no token is configured.
2. **Strict Search Rate Limits**: Authenticated `/search/code` is limited to **10 requests per minute** (compared to 30/min for repository search and 5,000/hour for core REST API). Large global scans must pace queries or checkpoint across runs.
3. **1,000 Result Cap per Query**: GitHub Search API returns at most 1,000 items (`per_page=100`, max 10 pages) per query.
4. **No Arbitrary Regex in REST Code Search**: REST `/search/code` supports literal keywords and qualifiers (`filename:`, `extension:`, `org:`, `user:`, `repo:`), not arbitrary regexes. GHEI searches targeted high-signal literal prefixes/filenames first, then fetches matched files and runs full regex + entropy + Gitleaks inspection locally.
5. **Indexing Coverage**: GitHub Code Search indexes only the **default branch** of repositories, skips files larger than **384 KB**, excludes forks by default, and may lag behind newly pushed commits. Targeted monitoring inspects explicit commit history and full recursive trees to mitigate this for known targets.
6. **Non-Destructive Read-Only Posture**: GHEI performs read-only API calls and never clones into bare unprotected directories or pushes/modifies repositories.

## 4. Database Schema

SQLAlchemy ORM models compatible with both SQLite and PostgreSQL:

- `users`: Operator accounts (`id`, `username`, `password_hash`, `role`, `is_active`, `created_at`, `last_login_at`)
- `targets`: Monitored `user` / `org` / `repo` entities (`id`, `target_type`, `identifier`, `display_name`, `enabled`, `allow_private`, `authorization_note`, `scan_commits`, `max_commits`, `created_at`, `updated_at`, `last_scanned_at`)
- `scans`: On-demand scan executions (`id`, `scan_mode`, `status`, `cancel_requested`, `config_snapshot`, `target_ids`, `progress_message`, `items_discovered`, `files_scanned`, `commits_scanned`, `findings_new`, `findings_deduplicated`, `error_message`, `started_at`, `completed_at`, `created_at`, `created_by`)
- `scan_checkpoints`: Persistent checkpoints keyed by target/query (`id`, `checkpoint_key`, `last_commit_sha`, `last_cursor`, `last_page`, `metadata_json`, `updated_at`)
- `findings`: Redacted exposure findings (`id`, `fingerprint`, `secret_category`, `rule_id`, `rule_name`, `detection_engine`, `redacted_preview`, `redacted_context`, `repository_full_name`, `organization`, `repository_url`, `is_private_repo`, `file_path`, `line_number`, `commit_sha`, `commit_author`, `severity`, `risk_score`, `confidence`, `entropy_score`, `is_placeholder_suspected`, `risk_factors`, `status`, `duplicate_of_id`, `occurrence_count`, `first_scan_id`, `last_scan_id`, `detected_at`, `last_seen_at`, `resolved_at`, `resolution_note`, `disclosure_channel`, `notified_at`)
- `detection_rules`: Modular rule definitions & runtime overrides (`id`, `rule_id`, `name`, `category`, `pattern`, `severity`, `keywords`, `min_entropy`, `enabled`, `is_builtin`, `description`, `created_at`, `updated_at`)
- `app_settings`: Encrypted/non-secret runtime configuration (`key`, `value_json`, `encrypted_value`, `is_secret`, `updated_at`)
- `audit_logs`: Security audit trail (`id`, `timestamp`, `actor`, `action`, `resource_type`, `resource_id`, `details`, `ip_address`)

## 5. REST API Contracts

- `GET /api/health` — Public health check (DB & Gitleaks status, no secrets)
- `POST /api/auth/login` — Authenticate operator; sets `HttpOnly` cookie + returns Bearer token & CSRF token
- `POST /api/auth/logout` — Clear session cookie
- `GET /api/auth/me` — Current operator profile
- `POST /api/scans/global` — Trigger on-demand Global Discovery scan
- `POST /api/scans/targeted` — Trigger on-demand Targeted Monitoring scan
- `GET /api/scans` — List scans with pagination/filter
- `GET /api/scans/{scan_id}` — Detailed scan progress & summary
- `POST /api/scans/{scan_id}/cancel` — Request cooperative cancellation
- `GET /api/findings` — Search and filter findings (repo, org, severity, category, status, dates)
- `GET /api/findings/{finding_id}` — Detailed finding view with disclosure guidance
- `PATCH /api/findings/{finding_id}` — Update status, resolution note, duplicate link
- `GET /api/targets` — List configured targets
- `POST /api/targets` — Create target (user, org, or repo)
- `PATCH /api/targets/{target_id}` — Update target settings
- `DELETE /api/targets/{target_id}` — Remove target (findings retained!)
- `GET /api/rules` / `POST /api/rules` / `PATCH /api/rules/{rule_id}` — Manage detection rules
- `GET /api/settings` / `PUT /api/settings` — Masked config read & encrypted update
- `POST /api/settings/github/test` — Verify GitHub API auth & rate limits safely
- `POST /api/settings/notifications/test` — Dispatch test Telegram/Discord alert (synthetic non-secret payload)
- `GET /api/reports/summary` — Dashboard metrics & breakdown statistics
- `GET /api/reports/export` — Export findings as sanitized JSON or CSV
- `GET /api/audit-logs` — View recent security audit events
