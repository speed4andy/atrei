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

## Next: M1

- Worker container image and runner, egress gateway with scope/DNS pinning enforcement, baseline
  recon adapters (subfinder, dig, nmap safe modes, httpx, katana), run lifecycle in API/UI, local
  lab E2E proving no out-of-scope egress.
