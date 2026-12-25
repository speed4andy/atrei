# Progress log

## 2026-12-25 — M0 complete

**Backend**

- Policy engine (`src/atrei/policy/`): scope matcher with domain/wildcard/IP/CIDR/port matching,
  exclusions, IDN normalization, IPv4-mapped IPv6 normalization and always-blocked metadata
  ranges/hosts; shell and HTTP classifier; ordered fail-closed rules (15 rules).
- Security: scrypt password hashing, hashed session tokens, one-time setup token file (`0600`),
  login/setup throttling, CSRF double-submit enforcement, CSP and baseline security headers,
  loopback bind guard.
- API: `/api/v1/auth/*`, `/api/v1/engagements` CRUD + lifecycle, `/api/v1/policy/check`,
  `/api/v1/policy/rules`, `/api/v1/audit`, `/api/v1/audit/verify`, `/api/v1/dashboard/summary`,
  `/api/v1/health`.
- Audit: hash-chained append service with verification; concurrent append test.
- CLI: `serve`, `doctor`, `policy check` (exit codes 0/2/1, `--json`, `--shell`), `policy rules`,
  `db upgrade`, `db info`.
- Database: SQLAlchemy 2 models and Alembic initial migration (`0001_m0_initial`), SQLite WAL.

**Frontend** (`web/`)

- React 19 + TypeScript + Vite + TanStack Query + i18next (Czech/English) + lucide-react.
- Screens: first-run setup, login, dashboard, engagements (create form with advanced scope
  exclusions/tools, status filters, lifecycle actions), Policy Tester (presets, manual scope or
  engagement binding, rule catalog, decision result), audit log (expandable entries, chain
  verification).
- Custom dark responsive theme; language switch persisted in `localStorage`; accessible labels.

**Verification**

- Backend: `uv run pytest` — 266 passed. `uv run ruff check src tests` clean; `uv run mypy` clean.
- Frontend: `npm test` — 29 passed; `npm run build` clean.
- Live smoke test: `atrei serve --port 8799` served the built console and API, printed the setup
  token, setup/login/CSRF/engagement lifecycle/policy checks/audit verification worked over HTTP.

**Notes / deferred**

- Docker daemon/Colima not running on the development machine during M0; required before M1
  sandbox/E2E tests.
- `gh` CLI not installed yet; needed for M7 publication under `speed4andy`.

## 2026-12-25 — M1 complete

**Backend**

- Sandbox runtime (`src/atrei/runtime/`): `RunManager` orchestrates per-run internal networks,
  gateway and worker containers, health checks, task execution, outputs, finalization, cancel,
  stale-run recovery and orphan cleanup; thin Docker CLI wrapper with labels and preflight.
- Egress gateway (`src/atrei/gateway/`): per-run scope policy, DNS resolver (UDP+TCP), HTTP proxy
  (GET/HEAD/OPTIONS only, capped CONNECT tunnels), token-bucket limiter, JSONL decision log,
  healthcheck and container entrypoint.
- Tool catalog (`src/atrei/tools/catalog.py`): strict argv builders and output parsers for `curl`,
  `dig`, `nmap` (TCP connect through proxychains-ng + gateway CONNECT), `httpx`, `katana` and
  `subfinder` (passive, opt-in sources).
- DB: `runs`, `run_tasks`, `egress_decisions` + migration `0002_m1_runtime`.
- API: `GET /api/v1/tools`, `GET/POST /api/v1/runs`, `GET /api/v1/runs/{id}`,
  `POST /api/v1/runs/{id}/cancel`, `GET .../tasks/{task_id}/output`, `GET .../egress`
  (allow/deny filter + counts); audit events for run lifecycle.
- CLI: `atrei runtime status|build|prepare`, `atrei runs list|show|start|cancel`.
- Docker images: `docker/worker/Dockerfile` (projectdiscovery httpx/katana/subfinder, curl, dig,
  nmap, proxychains-ng, non-root worker) and `docker/gateway/Dockerfile`; `scripts/build-images.sh`.

**Frontend** (`web/`)

- **Recon runs** page: engagement picker (active only), tool picker limited to engagement
  `allowed_tools`, targets input, start run, run list with polling, run detail with summary, task
  table, cancel, per-task output + parsed result, egress decisions table with allow/deny filters.
- "Start recon" button on active engagements; new nav entry; Czech + English strings; status
  badges for run/task states.

**Verification**

- Backend: `uv run ruff format --check src tests`, `uv run ruff check src tests`, `uv run mypy`
  clean; `uv run pytest` — 340 passed, 5 skipped (Docker E2E gated by `ATREI_E2E_DOCKER=1`).
- Docker E2E: `ATREI_E2E_DOCKER=1 uv run pytest tests/e2e` — 5 passed against a local lab
  container: web recon happy path, DNS + safe port scan, redirect/scope escapes blocked, cancel
  running run, worker without direct route.
- Frontend: `npm test` — 31 passed; `npm run build` clean (424 kB JS, 35.6 kB CSS).

**Notes / deferred**

- Egress decisions are imported from the gateway log when the run finishes (not live).
- `dnsx`, `nuclei`, safe `sqlmap` modes, evidence store, findings and reports are M2 work.
- `gh` CLI still not installed; needed for M7 publication under `speed4andy`.

## Next: M2

- Content-addressed evidence store with redaction; findings model with CWE/CVSS, dedupe keys and
  statuses (`open`, `verified`, `needs_manual_verification`, `false_positive`, `accepted_risk`,
  `fixed`); verification rules requiring linked evidence; safe-active web checks (`nuclei`
  non-destructive templates, header/TLS checks, safe read-only `sqlmap` detection); Czech/English
  HTML + JSON reports.
