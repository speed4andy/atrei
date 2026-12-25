# Roadmap

ATREI is built milestone by milestone. Each milestone ends with green checks, documentation and a
commit on `main`.

| Milestone | Theme | Status |
| --- | --- | --- |
| M0 | Foundation: policy engine, auth, engagements, audit, API/CLI/UI skeleton, CI | ✅ done |
| M1 | Sandbox runtime, egress gateway, baseline safe recon | 🚧 next |
| M2 | Evidence store, findings, verified proof, reports | ⏳ |
| M3 | Agent runtime: planner, workers, LLM profiles, budgets, approvals | ⏳ |
| M4 | Web/API test coverage, OAST, session capture, coverage ledger | ⏳ |
| M5 | MCP, skills pack, memory, notifications, exports, docs | ⏳ |
| M6 | Hardening, security self-test, signed release 1.0 | ⏳ |
| M7 | GitHub publication, full English README, release assets | ⏳ |

## M0 — Foundation (done)

**Goal:** a safe-by-default local platform skeleton with a real, tested policy core.

- [x] Repository, `pyproject.toml`, `uv` lockfile, MIT license, contributor docs, ADRs.
- [x] Deterministic policy engine: scope matcher, normalization, always-blocked metadata
      endpoints, classifier for shell and HTTP actions, ordered rules, `ALLOW`/`ASK`/`DENY`.
- [x] First-run setup token (0600 file + CLI print), scrypt password hashing, sessions, CSRF,
      login/setup throttling, loopback bind guard, security headers.
- [x] Engagement CRUD with mandatory authorization record, normalized scope, lifecycle and
      policy integration.
- [x] Hash-chained audit log, integrity verification endpoint and dashboard summary.
- [x] FastAPI `/api/v1`, CLI (`serve`, `doctor`, `policy check/rules`, `db upgrade/info`).
- [x] React console (Czech + English): setup, login, dashboard, engagements, policy tester,
      audit log with verification.
- [x] Backend tests (policy, auth, API, audit, CLI), frontend tests (Vitest), CI workflow.

**Exit criteria:** `uv run pytest`, `uv run ruff check`, `uv run mypy`, `npm run build`,
`npm test` all pass; `atrei serve` verified live.

## M1 — Engagements runtime, sandbox, egress gateway, baseline recon

**Goal:** tools actually run, but only inside a sandbox whose only network path is a scope-aware
gateway.

- Runner service and job queue (DB-backed) with per-task worker containers.
- Worker image: non-root user, read-only root filesystem, dropped capabilities, `no-new-privileges`,
  memory/CPU/PID limits, writable scratch tmpfs, no external network route.
- Egress gateway (authenticated HTTP forward proxy + DNS resolver for workers) enforcing the active
  engagement scope, port allowlist, DNS pinning and metadata-IP blocking; every request logged.
- Tool adapters with strict argument builders (no shell interpolation from target data).
  Baseline recon pack: `subfinder`, `dig`/`dnsx` (passive lookups), `nmap` (safe modes only),
  `httpx`, `katana` (safe crawl depth).
- Run lifecycle in API + UI: start recon run, live status, cancel, per-task logs.
- E2E test against a local lab target proving out-of-scope requests are blocked at the gateway and
  that a worker has no direct external connectivity.

## M2 — Evidence store, findings, verification, reports

**Goal:** every claimed finding is backed by minimal, tamper-evident proof and produces a report.

- Content-addressed evidence store under `<data_dir>/evidence`, metadata in DB, redaction of
  cookies/auth headers/tokens.
- Findings model: title, severity, CWE, CVSS v3.1/v4.0 vector, affected asset/parameter, confidence,
  dedupe key, status (`open`, `verified`, `needs_manual_verification`, `false_positive`,
  `accepted_risk`, `fixed`), retest history.
- Verification rules: a finding is `verified` only when linked evidence satisfies the check type
  (e.g. stored request/response pair, template match with matched-at). Invasive proof remains
  `needs_manual_verification`.
- Safe-active web checks: `nuclei` (non-destructive templates only), `sqlmap` in safe read-only
  detection modes (no OS shell, no file read/write, no risk levels above allowed), header/TLS
  checks.
- Reports in Czech and English: HTML (printable) and JSON download; Jinja2 with auto-escaping.

## M3 — Agent runtime

**Goal:** an autonomous loop that plans, executes through the policy engine, and reports — with
budgets and approvals on by default.

- Orchestrator: `goals → planner → workers → reporter`; execution graph with dual view (intended
  plan vs executed/observed) for auditability.
- LLM provider abstraction: OpenAI, Anthropic, OpenAI-compatible endpoints, Ollama, and a mock
  provider for tests. Profiles with failover and rotation; keys stored encrypted/at-rest.
- Planner/worker prompts treat target content as untrusted. Every tool call is normalized and
  evaluated by the policy engine right before execution.
- Approval queue: `ASK` decisions become pending approvals in UI/API with exact action details;
  approve/deny is audited; nothing runs without approval.
- Budgets on by default: tokens, cost, wall time, tool calls, requests per second; fail closed.
- Agent run UI: timeline, steps, decisions, approvals, budget usage, stop button.

## M4 — Web/API coverage, OAST, session capture, coverage ledger

- HTTP/API testing workflows: endpoint discovery from OpenAPI and observed traffic, auth/session
  context capture (operator-supplied or browser-imported; never credential attacks).
- Safe OAST integration for blind vulnerability confirmation (DNS/HTTP callbacks correlated to
  payloads; OAST tokens redacted from evidence).
- Coverage ledger: map tested endpoints/parameters to findings and gaps so the operator sees what
  was and was not covered.
- Findings dedupe/triage improvements and retest workflow.

## M5 — Ecosystem and experience

- Read-only MCP integrations (issue trackers, asset inventories) with explicit configuration.
- Versioned skills pack (methodology guides loaded into agent context), memory of engagement
  facts with operator review and redaction.
- Notifications (webhook/chat) with safe payloads, exports (JSON/Markdown/SARIF where sensible),
  full operator documentation in English and Czech.

## M6 — Hardening, security self-test, 1.0

- Security self-test suite derived from `THREAT_MODEL.md` (scope bypass, prompt injection,
  gateway bypass, tamper detection, report escaping).
- Dependency, secret and container image scanning in CI; SBOM; reproducible release builds.
- Rate limiting and audit append safety for multi-process deployments; PostgreSQL verification.
- Version 1.0.0 release artifacts and migration notes.

## M7 — Publication

- Public GitHub repository under `speed4andy`, complete English README in the style of
  `BaaRai/ARTEX` with architecture, safety model, installation, screenshots/GIFs, usage, roadmap
  and license.
- Release tag and assets; issues enabled for feedback.
