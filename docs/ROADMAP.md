# Roadmap

ATREI is built milestone by milestone. Each milestone ends with green checks, documentation and a
commit on `main`.

| Milestone | Theme | Status |
| --- | --- | --- |
| M0 | Foundation: policy engine, auth, engagements, audit, API/CLI/UI skeleton, CI | ✅ done |
| M1 | Sandbox runtime, egress gateway, baseline safe recon | ✅ done |
| M2 | Evidence store, findings, verified proof, reports | ✅ done |
| M3 | Agent runtime: planner, workers, LLM profiles, budgets, approvals | ✅ done |
| M4 | Web/API test coverage, OAST, coverage ledger, retest | ✅ done |
| M5 | Skills pack, memory, notifications, exports, docs | 🚧 next |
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

## M3 — Agent runtime (done)

**Goal:** an autonomous loop that plans, executes through the policy engine, and reports — with
budgets and approvals on by default.

- [x] Orchestrator (`agent/manager.py`): `goals → planner → policy/approvals → sandboxed steps →
  reporter`; state machine `queued → planning → [awaiting_approval] → running → reporter →
  succeeded/failed/cancelled/budget_exhausted`; append-only timeline (`agent_events`) and dual view
  of intended plan vs. executed sandbox run (`agent_steps.run_id/task_id`).
- [x] LLM provider abstraction (`llm/`): OpenAI, Anthropic, OpenAI-compatible endpoints, Ollama and
  a deterministic offline mock provider; profiles with failover and round-robin rotation; API keys
  Fernet-encrypted at rest (`<data_dir>/llm.key`, `0600`), never returned by API/logs/audit.
- [x] Planner prompts carry scope, catalog, goal, candidate in-scope URLs/IPs and budgets; strict
  JSON plan parsing; every step validated against catalog + engagement tools, normalized by the
  runner's builders, deduplicated and evaluated by the deterministic policy engine. `DENY` steps are
  recorded and never executed. Reporter prompts wrap step output as untrusted data; deterministic
  fallback summary when the reporter LLM fails.
- [x] Approval queue: `ASK` steps create pending `agent_approvals` (exact action, rationale, expiry
  = min(24 h, engagement window)); the run pauses before executing anything until every pending
  approval is decided; approve/deny via API/CLI/console is audited and appended to the timeline;
  approved `ASK` tasks are accepted at runtime only for that exact verdict (`allow_ask` +
  `run_tasks.approval_granted`).
- [x] Sandboxed execution through the M1 `RunManager` (one short internal run per step) so network
  isolation, egress gateway, rate limits, evidence and findings apply; `/api/v1/agent-runs/{id}/cancel`
  cancels the active internal run and finalizes as `cancelled`.
- [x] Budgets on by default and fail-closed: tokens (12 000), cost USD (1.00, profile pricing),
  wall clock (600 s), tool calls (8), plan size (8); checked before and after every LLM call and
  before every step; exhaustion → `budget_exhausted`.
- [x] API (`/llm/profiles`, `/agent-runs`, `/approvals`), CLI (`atrei llm list|add|remove`,
  `atrei agent start|list|show|cancel`, `atrei approvals list|approve|deny`), console **Agent**
  page (profile manager, run form with budgets, run list/detail polling, approval cards, steps
  table with verdicts, reporter summary, timeline, cancel); audit events for profile changes, run
  lifecycle and approval decisions; Czech + English strings.
- [x] Tests: LLM providers/SecretBox/router/profile service; agent manager (planning, policy
  denials, approval/deny/expiry, budgets, cancellation, planner/reporter failures, failover
  recording); API (profiles, agent runs, approvals, CSRF, audit); CLI; Docker E2E (mock LLM →
  real sandbox steps → findings → summary; ASK step → operator approval → resume); Vitest for the
  Agent page.

**Deferred to M4+:** chat-style multi-turn worker LLM loops (M3 executes deterministic planned
tool steps), automatic resume of agent runs after a server crash, OAST/tool-specific deep checks.

## M4 — Web/API coverage, OAST, coverage ledger, retest (done)

**Goal:** see what was tested and what is missing, confirm blind interactions safely, and retest
findings in a scoped way.

- [x] OpenAPI 3.x import (JSON/YAML, offline, ≤ 2 MB, ≤ 500 operations) into `api_endpoints`
      (`POST /api/v1/engagements/{id}/api-spec`, `atrei coverage import --file`, UI textarea in the
      Coverage panel) with method/path/operationId/summary/parameters/auth_required (root security
      inheritance + explicit `security: []` override) and per-engagement upsert.
- [x] Coverage ledger (`GET /api/v1/engagements/{id}/coverage`, `atrei coverage show [--gaps]`,
      Findings → Coverage panel): merges spec endpoints with paths observed in evidence
      (`http_exchange`, `crawl_result`, `nuclei_match`), template matching for `/users/{id}`,
      per-entry `tested|gap`, evidence/finding/verified counts, max severity, totals and
      coverage percentage; crawl-only discoveries remain gaps until tested.
- [x] Safe OAST correlation: `oast_tokens` (random `atrei…` tokens, TTL 1–168 h capped by
      engagement validity, description, callback history ≤ 25, counts), public
      `GET/POST /api/v1/oast/callback/<token>` (unknown 404, expired 410, fixed header subset,
      32 KB body cap, redaction, CSRF-exempt, no session), callbacks stored as redacted
      `oast_callback` evidence with integrity verification; `oast_callback` is a proof requirement
      that verifies a finding only when linked as proof; API/CLI (`oast create|list`).
- [x] Retest workflow: `POST /api/v1/findings/{id}/retest` (UI "Run retest") schedules a scoped
      normal sandbox run with the finding's source tool on its asset (`created_by retest:<actor>`,
      full policy evaluation, runtime preflight 503, audit `finding.retest_requested`); findings
      without an adapter → 409/422. Re-observation of a `fixed` finding reopens it and re-derives
      the evidence-backed status; `false_positive` / `accepted_risk` stay protected.
- [x] Console: Coverage panel (totals, spec import, entries table) and retest button on the
      Findings page; Czech + English strings.
- [x] Tests: coverage import/ledger service + API, OAST service/API redaction + verification +
      expiry, retest service/API + fixed-reopen rule, CLI, Docker E2E (OAST callback → verified
      finding, coverage from live curl+nuclei evidence, retest run re-observes a finding), Vitest
      coverage/retest test; ADR 0007 and docs.

**Deferred beyond 1.0:** safe read-only `sqlmap` detection modes and TLS certificate inspection
(not required for the read-only/safe-active baseline); browser-imported session capture.

## M5 — Skills pack, memory, notifications, exports (done)

- [x] Versioned skills pack (`src/atrei/skills/*.md`: `web-recon`, `api-review`; read-only Markdown
      with front matter, shipped in the wheel); `GET /api/v1/skills`; up to 5 skills selectable per
      agent run (`agent_runs.skills`), rendered into the planner prompt as methodology hints that
      never override catalog/policy/approvals/budgets.
- [x] Engagement memory (`engagement_memories`): operator notes (title/content/pinned, ≤ 200 per
      engagement) via API (`GET/POST /engagements/{id}/memories`, `DELETE /memories/{id}`), audited
      and CSRF-protected; pinned/recent notes injected into planner prompts as data (not
      permissions), never into reporter prompts.
- [x] Webhook notifications (`notification_channels`): channels (http/https URL without
      credentials, event subscription `approval.requested`/`agent_run.finished`, enabled) via API;
      `send_notifications` posts a fixed safe envelope (no prompts/tool output/secrets), 5 s
      timeout, best effort; emitted by the agent runtime when pausing for approval and on
      finalization; channel writes audited.
- [x] Exports: `GET /api/v1/engagements/{id}/export?format=sarif|markdown|json` and
      `atrei report export` — SARIF 2.1.0 (rules by CWE/category, severity levels, locations,
      fingerprints, properties), Markdown (summary tables + per-finding sections with evidence
      metadata), JSON (`atrei.export.v1` with evidence and history); audited `findings.exported`.
- [x] DB migration `0006_m5_workspace`; tests for skills/memory/notifications/exports services,
      agent prompt injection of skills+memory and notification emission, API, CLI; ADR 0008 and
      docs.
- [ ] Read-only MCP integrations: intentionally not shipped in 1.0 (API/CLI, exports and webhooks
      cover integration needs without adding an external protocol client to the trust boundary).
- [ ] Editing UI for memory/notifications: API/CLI only in 1.0.

## M6 — Hardening, security self-test, release 1.0 (done)

- [x] Security self-test suite (`tests/test_security_selftest.py`, 10 tests) derived from the
      threat model: policy scope/metadata bypass attempts, gateway loopback/metadata blocking,
      prompt-injected planner steps denied and never executed, untrusted output wrapping in
      reporter prompts, report escaping and evidence redaction, evidence tamper detection, audit
      chain tamper detection, OAST callback redaction, non-loopback bind guard, CSRF enforcement.
- [x] `docs/SECURITY_SELF_TEST.md` mapping controls to tests; CI backend job runs the self-test
      explicitly and builds the Python package.
- [x] Version bumped to **1.0.0** (`pyproject.toml`, `atrei.__version__`, web package, UI fallback,
      tests).
- [x] `scripts/release.sh`: runs backend gates, security self-test and web tests/build, then
      produces `dist/atrei-1.0.0-py3-none-any.whl`, `dist/atrei-1.0.0.tar.gz`,
      `dist/atrei-web-1.0.0.tar.gz` and `dist/SHA256SUMS`.
- [x] Documentation finalized for 1.0 (README, changelog, roadmap, progress, ADR 0001–0008).
- [ ] Signed release / SBOM / dependency scanning automation remain manual follow-ups (release
      artifacts are unsigned and checksummed). Read-only MCP integrations are not part of 1.0.

## M7 — Publication (prepared; awaiting GitHub authentication)

- [x] Final English README in the style of `BaaRai/ARTEX` (centered header with logo, badges,
      quick links, how it works with Mermaid diagrams, feature tables, CLI, configuration,
      security model, testing/release, roadmap, documentation links, MIT license).
- [x] `web/public/logo.svg`, `docs/RELEASE_NOTES_1.0.0.md`, `scripts/publish.sh` (creates
      public `speed4andy/atrei`, pushes `main` and tag `v1.0.0`, publishes the release with
      wheel, sdist, web bundle and `SHA256SUMS`).
- [x] Release artifacts built in `dist/` with checksums; tag `v1.0.0` created locally.
- [ ] Publish: `gh auth login` followed by `./scripts/publish.sh` (blocked on GitHub
      credentials in the execution environment: `gh` is installed but not logged in, no token
      or SSH key is available, and `speed4andy/atrei` does not exist yet).

