# Changelog

All notable changes to ATREI are documented in this file. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); the project uses semantic versioning.

## [1.0.0] — 2026-12-25 (M6)

First stable release. Includes everything from milestones M0–M5 (see the milestone sections
below for detailed change lists) plus the M6 hardening work:

### Added

- Security self-test suite (`tests/test_security_selftest.py`, 10 threat-model-derived tests) and
  `docs/SECURITY_SELF_TEST.md` control-to-test mapping.
- `scripts/release.sh` producing wheel, sdist, web bundle and `SHA256SUMS` in `dist/`.
- CI backend job runs the security self-test explicitly and builds the Python package.

### Changed

- Version bumped to 1.0.0 across the package, CLI, API and web console.
- Final documentation for 1.0 (README, roadmap, security model, ADR 0001–0008).

### Distribution

- Self-contained wheel/sdist: the built web console (`atrei/webui`) and runtime Dockerfiles
  (`atrei/runtime_assets`) are bundled by `scripts/prepare-package.sh`, so `atrei serve` and
  `atrei runtime build` work from an installed package without a git checkout; `build_images`
  assembles a temporary build context when no source checkout is present.
- Multi-arch runtime images published to GHCR: `ghcr.io/speed4andy/atrei/worker:1.0.0` and
  `ghcr.io/speed4andy/atrei/gateway:1.0.0` (`linux/amd64`, `linux/arm64`).
- Published: PyPI `atrei 1.0.0` (`pip install atrei`, `uv tool install atrei`) via trusted
  publishing and GHCR images `ghcr.io/speed4andy/atrei/{worker,gateway}:1.0.0`; launch kit in
  `docs/LAUNCH.md`.
- CI package job builds the wheel, installs it in a clean environment and smoke-tests the bundled
  console and runtime assets.

### Notes

- Release artifacts are unsigned and checksummed; SBOM/dependency scanning and signing remain
  manual follow-ups. MCP integrations are intentionally not part of 1.0.

## [Unreleased] — M5

### Added

- Skills pack (`src/atrei/skills/*.md`: `web-recon`, `api-review`; read-only Markdown bundled in
  the wheel), `GET /api/v1/skills`, and `skills` selection on agent runs (≤ 5) rendered into the
  planner prompt as methodology hints that never override policy/approvals/budgets.
- Engagement memory (`engagement_memories`): operator notes per engagement with pinned flag, API
  (`GET/POST /engagements/{id}/memories`, `DELETE /memories/{id}`), audit events
  `memory.created/deleted`, injected into planner prompts as data (not reporter prompts).
- Webhook notifications (`notification_channels`): channels with URL/event subscription/enabled,
  API CRUD (`/api/v1/notifications/channels`), audited changes, best-effort safe JSON delivery for
  `approval.requested` and `agent_run.finished` (identifiers/statuses/counters only, 5 s timeout).
- Exports: `GET /api/v1/engagements/{id}/export?format=sarif|markdown|json` and
  `atrei report export` — SARIF 2.1.0, Markdown summary and `atrei.export.v1` JSON; audited
  `findings.exported`.
- DB migration `0006_m5_workspace`; tests for skills/memory/notifications/exports services, agent
  prompt integration and notification emission, API and CLI; ADR 0008 and docs.

## [Unreleased] — M4

### Added

- Coverage ledger: offline OpenAPI 3.x import (JSON/YAML, ≤ 2 MB, ≤ 500 operations) into
  `api_endpoints` via `POST /api/v1/engagements/{id}/api-spec`, `atrei coverage import --file` or
  the console Coverage panel; `GET /api/v1/engagements/{id}/coverage` / `atrei coverage show`
  merges spec endpoints with paths observed in `http_exchange`, `crawl_result` and `nuclei_match`
  evidence (template matching `/users/{id}` ↔ `/users/42`), marks each endpoint `tested` or `gap`
  with evidence/finding/verified counts, max severity and coverage percentage.
- Safe OAST correlation: `oast_tokens` (per-engagement random tokens, TTL 1–168 h capped by
  engagement validity, bounded callback history), public `GET/POST /api/v1/oast/callback/<token>`
  (fixed header subset, 32 KB body cap, redaction, CSRF-exempt, minimal status responses) storing
  callbacks as content-addressed redacted `oast_callback` evidence; `oast_callback` proof
  requirement verifies findings only when linked as proof; API (`/oast-tokens`,
  `/engagements/{id}/oast-tokens`) and CLI (`atrei oast create|list`).
- Retest workflow: `POST /api/v1/findings/{id}/retest` / console "Run retest" schedules a scoped
  sandbox run with the finding's source tool on its asset through normal policy and audit
  (`finding.retest_requested`); findings without an automatic adapter are refused (409/422);
  re-observation of a `fixed` finding reopens it and re-derives the evidence-backed status while
  `false_positive`/`accepted_risk` stay protected.
- DB migration `0005_m4_coverage` (`api_endpoints`, `oast_tokens`); console Coverage panel
  (totals, spec import textarea, entries table), retest button, Czech + English strings.
- Tests: coverage import/ledger service + API, OAST service/API (redaction, verification, expiry),
  retest service/API and fixed-reopen rule, CLI, Docker E2E (OAST → verified finding, coverage
  from live curl+nuclei evidence, retest run re-observing a finding), Vitest coverage/retest test;
  ADR 0007 and docs.

## [Unreleased] — M3

### Added

- Agent runtime (`agent/`, `services/agents.py`): goal-driven state machine
  `queued → planning → [awaiting_approval] → running → reporter → terminal`, strict JSON plan
  parsing, catalog validation, target normalization, deterministic policy evaluation per step,
  `DENY` recorded/never executed, sandboxed step execution through `RunManager` (one internal run
  per step, linked via `agent_steps.run_id/task_id`), append-only timeline (`agent_events`) and
  deterministic fallback reporter summary.
- Approval queue: `agent_approvals` for `ASK` steps with exact action, rationale and expiry
  (min(24 h, engagement validity)); the run waits in `awaiting_approval` before executing anything;
  approve/deny via API/CLI/console is audited and appended to the timeline; `run_tasks.approval_granted`
  allows only the exact operator-approved `ASK` verdict at runtime.
- LLM layer (`llm/`): OpenAI, Anthropic, OpenAI-compatible, Ollama and offline mock providers;
  Fernet-encrypted API keys at rest (`<data_dir>/llm.key`, `0600`); `LLMRouter` with named-first
  failover and round-robin rotation; per-attempt timeline records without secrets; profile CRUD
  (`llm_profiles`) exposing only `has_api_key` and a 4-character hint.
- Fail-closed budgets on by default: tokens, cost USD (profile pricing), wall clock, tool calls and
  plan size; exhaustion → `budget_exhausted`.
- DB migration `0004_m3_agent_runtime` (`llm_profiles`, `agent_runs`, `agent_steps`,
  `agent_approvals`, `agent_events`, `run_tasks.approval_granted`).
- API: `/api/v1/llm/profiles` (CRUD), `/api/v1/agent-runs` (create/list/detail/cancel),
  `/api/v1/approvals` (list/get/decision); audit events `llm_profile.created/updated/deleted`,
  `agent_run.created/cancel_requested/started/finished`, `approval.approved/denied`.
- CLI: `atrei llm list|add|remove` (`--api-key-env`), `atrei agent start|list|show|cancel`,
  `atrei approvals list|approve|deny`; CLI waits for approval pause or terminal state.
- Console: **Agent** page (LLM profile manager, new-run form with engagement, planner/reporter
  profile, goal and budgets, run list with polling, detail with usage-vs-budget cards, pending
  approval cards with approve/deny and note, plan steps table with verdicts/status/linked run,
  reporter summary, timeline, cancel) and navigation entry; Czech + English strings.
- Tests: LLM providers/router/SecretBox/profile service, agent manager, agent/approval API, CLI,
  Docker E2E for agent runs (mock LLM, approval flow), Vitest Agent page tests; ADR 0006 and docs.

## [Unreleased] — M2

### Added

- Content-addressed evidence store (`<data_dir>/evidence/sha256/...`) with deterministic redaction
  before hashing (auth/cookie/API-key headers, bearer/basic tokens, JWTs, private keys, URL
  userinfo, secret query/JSON/`.env` assignments), recorded redaction labels, SHA-256 + size
  integrity verification, and evidence kinds `http_exchange`, `nuclei_match`, `port_scan`,
  `crawl_result`, `tool_output`, `manual_note`.
- Findings model with CWE, CVSS v3.1 vector + computed base score (pure-Python calculator) or
  explicit score, CVSS v4.0 vector validation, confidence, proof requirement, dedupe key unique
  per engagement, evidence links and append-only per-finding history (`findings`,
  `finding_evidence`, `finding_events`, `reports`; migration `0003_m2_evidence_findings`).
- Proof-gated verification: `verified` only with linked `proof` evidence of the required kind;
  supporting-only evidence → `needs_manual_verification`; API `409` when verifying without proof;
  triage statuses (`false_positive`, `accepted_risk`, `fixed`) protected from automated overwrite;
  reopen re-derives status from evidence.
- Offline run analyzers: `curl` HTTP header/cookie findings, `nuclei` matches, `nmap` open-port
  findings, `katana` sensitive-path exposure findings, archived `httpx`/`dig`/`subfinder` output;
  wired into run finalization and stale-run recovery without blocking them.
- `nuclei` tool adapter with bundled non-destructive read-only templates (`atrei-exposed-env`,
  `atrei-exposed-git-config`, `atrei-directory-listing`) in the worker image, run through the
  egress gateway with `-pt http -ni -duc -c 1 -retries 0`.
- Czech/English report snapshots: self-contained printable HTML (Jinja2 auto-escaping, no scripts
  or external resources) + `atrei.report.v1` JSON under `<data_dir>/reports/` with SHA-256 of both,
  served with sandbox CSP, `nosniff` and inline/attachment disposition.
- API: `/api/v1/evidence` (create/list/metadata/content/verify), `/api/v1/findings`
  (list with counts and filters, create/merge, detail, attach evidence, triage status),
  `/api/v1/reports` (generate/list/metadata/download html|json); audit events
  `evidence.created`, `finding.created`, `finding.reobserved`, `finding.evidence_linked`,
  `finding.status_changed`, `finding.verified`, `report.generated`.
- CLI: `atrei findings list|show|status`, `atrei evidence list|show|verify`,
  `atrei report generate|list|download`.
- Console: **Findings** page (filters, detail with CWE/CVSS, verification reason, triage note and
  actions, evidence redacted-content viewer + integrity verification, history, report generation
  and download links), "Findings" shortcuts on engagements, evidence/new-finding counts and link
  on run detail; Czech + English strings.
- Docker E2E coverage for nuclei → verified finding → evidence integrity → triage → reports;
  docs updated (architecture, security, threat model, roadmap, ADR 0005).

## [Unreleased] — M1

### Added

- Sandbox runtime: per-run internal Docker network, hardened single-use worker containers
  (non-root, read-only root FS, `--cap-drop ALL`, `no-new-privileges`, resource limits), gateway
  lifecycle with health check, worker hard timeouts, run directories under `<data_dir>/runs`.
- Egress gateway: per-run scope policy, DNS resolver (UDP + TCP), HTTP proxy (`GET`/`HEAD`/
  `OPTIONS` only, capped `CONNECT` tunnels), resolved-IP validation, DNS pinning, metadata and
  loopback always blocked, shared rate limiter, JSONL decision log, `blocked_by_atrei_gateway`
  JSON denials.
- Tool catalog and adapters: `curl`, `dig`, `nmap` (TCP connect of allowed ports via
  proxychains-ng), `httpx`, `katana` (depth 1), `subfinder` (passive, opt-in sources) with strict
  argv builders and defensive output parsers.
- Database: `runs`, `run_tasks`, `egress_decisions` (migration `0002_m1_runtime`).
- API: `GET /api/v1/tools`, `POST/GET /api/v1/runs`, `GET /api/v1/runs/{id}`,
  `POST /api/v1/runs/{id}/cancel`, task output, egress decisions with allow/deny filter and
  counts; audit events `run.created`, `run.started`, `run.cancel_requested`, `run.finished`.
- CLI: `atrei runtime status|build|prepare`, `atrei runs list|show|start|cancel`.
- Console: **Recon runs** page (engagement/tool/target form, run list with live polling, run detail
  with summary, task table, per-task output + parsed result, cancel, egress decisions table with
  filters), "Start recon" on active engagements, Czech + English strings.
- Docker images `atrei-worker:local` / `atrei-gateway:local`, `scripts/build-images.sh`, Docker E2E
  test suite (`tests/e2e/`) and CI job `e2e-docker`.
- Documentation: runtime and gateway sections in architecture, security and threat model, ADR
  0004.

### Changed

- `dig` is accepted in engagement `allowed_tools` alongside the existing scanners.
- A run with any failed task is finalized as `failed` (per-task details remain available).

## [0.1.0] — 2026-12-25 (M0)

### Added

- Deterministic policy engine (`ALLOW` / `ASK` / `DENY`) with scope matcher (domains, wildcards,
  IPv4/IPv6, CIDR, ports, exclusions), IDN and IPv4-mapped IPv6 normalization, always-blocked
  metadata endpoints, shell/HTTP classifier and 15 ordered fail-closed rules.
- Local-first authentication: one-time setup token (`0600` file + CLI print), scrypt passwords,
  hashed session tokens, CSRF protection, login/setup throttling, loopback bind guard.
- Engagement management with mandatory authorization record, normalized scope validation and
  lifecycle (`draft → active → paused → completed → archived`).
- Hash-chained audit log with verification endpoint and concurrent-append safety.
- FastAPI `/api/v1` API (auth, engagements, policy, audit, dashboard, health) with security
  headers and strict CSP.
- CLI: `serve`, `doctor`, `policy check`, `policy rules`, `db upgrade`, `db info`.
- React 19 + TypeScript console (Czech/English): setup, login, dashboard, engagements, Policy
  Tester, audit log with chain verification.
- Documentation: architecture, threat model, security model, roadmap, progress log, ADRs,
  contributing guide; GitHub Actions CI for backend and frontend.

[1.0.0]: https://github.com/speed4andy/atrei/releases/tag/v1.0.0
[0.1.0]: https://github.com/speed4andy/atrei/releases/tag/v0.1.0
