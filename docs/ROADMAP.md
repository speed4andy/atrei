# Roadmap

ATREI is built milestone by milestone. Each milestone ends with green checks, documentation and a
commit on `main`.

| Milestone | Theme | Status |
| --- | --- | --- |
| M0 | Foundation: policy engine, auth, engagements, audit, API/CLI/UI skeleton, CI | ✅ done |
| M1 | Sandbox runtime, egress gateway, baseline safe recon | ✅ done |
| M2 | Evidence store, findings, verified proof, reports | ✅ done |
| M3 | Agent runtime: planner, workers, LLM profiles, budgets, approvals | 🚧 next |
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

## M1 — Engagements runtime, sandbox, egress gateway, baseline recon (done)

**Goal:** tools actually run, but only inside a sandbox whose only network path is a scope-aware
gateway.

- [x] Runner service (`RunManager`) with DB-backed runs/tasks (`runs`, `run_tasks`,
      `egress_decisions`, migration `0002_m1_runtime`) and one worker container per task.
- [x] Worker image (`docker/worker/Dockerfile`): non-root `10001:10001`, read-only root filesystem,
      dropped capabilities, `no-new-privileges`, memory/CPU/PID limits, `noexec` scratch tmpfs, no
      external network route; stdin JSON task protocol, fixed tool whitelist, no shell.
- [x] Egress gateway (`docker/gateway/Dockerfile`, `src/atrei/gateway/`): scope-enforcing DNS
      resolver (UDP+TCP, A/AAAA only) and HTTP proxy (read-only methods + capped `CONNECT` tunnels)
      per run; active-scope/port checks, DNS resolution, resolved-IP validation, metadata and
      loopback always blocked, connections pinned to validated IPs, token-bucket rate limiting,
      JSONL decision log imported into `egress_decisions`; gateway attached only to the shared
      `atrei-egress` bridge, workers isolated on a per-run `--internal` network.
- [x] Tool adapters with strict argument builders (no shell interpolation from target data) and
      defensive output parsers: `curl`, `dig`, `nmap` (TCP connect of allowed ports via
      proxychains-ng → gateway CONNECT), `httpx`, `katana` (depth 1, bounded), `subfinder` (passive;
      opt-in `ATREI_PASSIVE_SOURCE_HOSTS`).
- [x] Run lifecycle in API + CLI + UI: `POST/GET /api/v1/runs`, cancel, per-task output, egress
      decisions; `atrei runtime status|build|prepare`, `atrei runs list|show|start|cancel`; console
      **Recon runs** page with live polling, tool picker, cancel, task output and egress table;
      "Start recon" on active engagements.
- [x] Fail-closed lifecycle: gateway health wait, hard worker timeout, policy re-check before each
      task, run summary counts, audit events (`run.created`, `run.started`,
      `run.cancel_requested`, `run.finished`), stale-run recovery and orphan cleanup at startup.
- [x] Unit tests for gateway policy/DNS/proxy, tool catalog, Docker wrapper, run manager, runs API
      and CLI; Docker E2E suite (`tests/e2e/`, `ATREI_E2E_DOCKER=1`) with a local lab container
      proving happy-path recon (curl/httpx/katana/dig/nmap), blocking of redirects to metadata,
      loopback and out-of-scope hosts, cancellation and the absence of any direct worker route.
- [x] CI job `e2e-docker` building both images and running the Docker E2E tests.

**Deferred to M2+:** `dnsx`, `nuclei`, safe `sqlmap` modes, evidence/findings/reports. Egress
decisions are imported when a run finishes.

## M2 — Evidence store, findings, verification, reports (done)

**Goal:** every claimed finding is backed by minimal, tamper-evident proof and produces a report.

- [x] Content-addressed evidence store under `<data_dir>/evidence/sha256/...` with atomic writes
      (`0600`), deterministic redaction before hashing (auth/cookie/API-key headers, bearer/basic
      tokens, JWTs, PEM keys, URL userinfo, secret params/JSON/`.env` assignments), recorded
      redaction labels, SHA-256 + size verification endpoint and CLI (`evidence verify`).
- [x] Evidence kinds `http_exchange`, `nuclei_match`, `port_scan`, `crawl_result`, `tool_output`,
      `manual_note`; `evidence` table, manual evidence API/CLI, redacted content viewer.
- [x] Findings model (`findings`, `finding_evidence`, `finding_events`, migration
      `0003_m2_evidence_findings`): title, description, remediation, severity, category,
      asset/parameter, CWE id, CVSS v3.1 vector + computed base score (pure-Python calculator) or
      explicit score, structurally validated CVSS v4.0 vector, confidence, proof requirement,
      source tool, first/last seen, dedupe key unique per engagement.
- [x] Verification rule in code: `verified` only with linked `proof` evidence of the required
      kind; supporting-only evidence → `needs_manual_verification`; no evidence → `open`; API
      returns `409` for `verified` without proof; triage statuses (`false_positive`,
      `accepted_risk`, `fixed`) are protected from automated overwrites; reopen re-derives status;
      append-only per-finding history + hash-chained audit events.
- [x] Offline analyzers at run finalization (and stale-run recovery): `curl` HTTP header/cookie
      findings with CWE/CVSS (verified via `http_exchange`), `nuclei` match findings from template
      metadata (verified via `nuclei_match`), `nmap` open-port informational findings (verified via
      `port_scan`), `katana` sensitive-path exposure findings (need `http_exchange`, or verified
      when the same URL was captured by `curl` in the same run), `httpx`/`dig`/`subfinder` outputs
      archived as `tool_output` evidence. Analyzer failures never block run finalization.
- [x] Safe-active checks: bundled, repository-authored, non-destructive `nuclei` templates
      (`atrei-exposed-env`, `atrei-exposed-git-config`, `atrei-directory-listing`) executed in the
      hardened worker through the egress gateway (`-pt http -ni -duc -c 1 -retries 0`, no
      fuzzing/headless/OAST); deterministic HTTP header/cookie analysis.
- [x] Reports in Czech and English: immutable snapshots stored as self-contained printable HTML
      (Jinja2 auto-escaping, inline CSS, no scripts/external assets) + `atrei.report.v1` JSON under
      `<data_dir>/reports/<engagement_id>/` with SHA-256 of both; sandbox CSP + `nosniff` +
      `Content-Disposition` on download (`inline`/`attachment`).
- [x] API (`/evidence`, `/findings`, `/reports`), CLI (`findings list|show|status`,
      `evidence list|show|verify`, `report generate|list|download`), console **Findings** page
      (filters, detail, CWE/CVSS, verification reason, triage, evidence viewer + integrity check,
      history, report generation/download); run detail shows evidence/new-finding counts and links
      to findings.
- [x] Tests: redaction + CVSS, evidence/findings services, analyzers, reports, API (CSRF/auth/
      audit), CLI, Docker E2E nuclei → finding → evidence → report flow (6 E2E tests), Vitest for
      the Findings page.

**Deferred to M4:** safe read-only `sqlmap` detection modes, TLS certificate inspection, OAST.
Reports are snapshots; automatic findings cover hardening/exposure indicators, not exploited
vulnerabilities.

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
