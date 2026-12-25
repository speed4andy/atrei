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

## 2026-12-25 — M2 complete

**Backend**

- Evidence store (`services/evidence.py`, `redaction.py`): content-addressed blobs under
  `<data_dir>/evidence/sha256/...` written atomically (`0600`), 11 deterministic redaction rules
  applied before hashing (auth/cookie/API-key headers, bearer/basic tokens, JWT, PEM private keys,
  URL userinfo, secret params/JSON fields/`.env` assignments), recorded redaction labels, SHA-256
  and size integrity verification.
- Findings (`findings/`, `services/findings.py`): CWE, CVSS v3.1 vector + computed base score
  (pure-Python calculator) or explicit score, CVSS v4.0 structural validation, confidence, proof
  requirement, dedupe key unique per engagement, evidence links, append-only history
  (`finding_events`); proof-gated verification rule (`verified` only with linked proof of the
  required kind; supporting-only → `needs_manual_verification`; no evidence → `open`), triage
  statuses protected from automated overwrite, reopen re-derives status.
- Analyzers (`services/analyzers.py`): offline analysis of completed tasks at run finalization and
  stale-run recovery — `curl` header/cookie findings, `nuclei` matches with template
  severity/CWE/CVSS, `nmap` open ports, `katana` sensitive-path exposure findings (need
  `http_exchange` proof unless same-run `curl` captured the URL), archived `httpx`/`dig`/
  `subfinder` output. Analyzer failures never block finalization (`analysis_error` in summary).
- Tool catalog: added `nuclei` adapter (bundled read-only templates, `-pt http -ni -duc -c 1
  -retries 0`, gateway proxy); worker image rebuilt with nuclei binary and
  `/opt/atrei/nuclei-templates` (3 repository-authored templates).
- DB: `evidence`, `findings`, `finding_evidence`, `finding_events`, `reports` + migration
  `0003_m2_evidence_findings`.
- Reports (`services/reports.py`, `reports/templates/report.html.j2`): Czech + English snapshots
  stored as self-contained printable HTML (auto-escaped, inline CSS, no scripts/external assets)
  and `atrei.report.v1` JSON under `<data_dir>/reports/<engagement_id>/` (mode `0600`), SHA-256 of
  both recorded; download with sandbox CSP, `nosniff`, inline/attachment disposition.
- API: `/api/v1/evidence` (POST/list/metadata/content/verify), `/api/v1/findings` (list with
  counts and filters, POST create/merge with evidence ids, detail, attach evidence, status),
  `/api/v1/reports` (POST generate, list, metadata, download html|json); audit events for evidence,
  findings and reports.
- CLI: `atrei findings list|show|status`, `atrei evidence list|show|verify`,
  `atrei report generate|list|download` (CLI writes audit events for triage/verification and
  report generation).

**Frontend** (`web/`)

- **Findings** page: engagement/status/severity filters with counts, findings list with severity
  and status badges, detail with CWE/CVSS v3.1/v4.0, verification reason, triage note and actions
  (verify / false positive / accept risk / mark fixed / reopen), evidence cards with redacted
  content viewer and per-evidence integrity verification, history table, report generation (CS/EN)
  and open/download HTML/JSON links; "Findings" shortcut on engagement cards; run detail shows
  evidence/new-finding counts and a link to findings; navigation entry; Czech + English strings.

**Verification**

- Backend: `uv run ruff format --check src tests`, `uv run ruff check src tests`, `uv run mypy`
  clean; `uv run pytest` — 407 passed, 6 skipped (Docker E2E gated by `ATREI_E2E_DOCKER=1`).
- Docker E2E: `ATREI_E2E_DOCKER=1 uv run pytest tests/e2e` — 6 passed (previous 5 + nuclei →
  verified finding → redacted evidence integrity → triage → Czech/English reports with
  download/hash checks).
- Frontend: `npm test` — 33 passed; `npm run build` clean (451.30 kB JS, 40.31 kB CSS).
- Live smoke test: `atrei serve --port 8799` + lab container on `atrei-egress`; `curl` + `nuclei`
  run (2 tasks, 7 findings, 2 evidence) and `nmap` run (1 finding, 1 evidence); nuclei `.env`
  finding verified with CWE-538 / CVSS 7.5; evidence content redacted (`DB_PASSWORD=[REDACTED]`)
  and hash-verified; triage accepted_risk → reopen → verified; CS + EN reports generated (8
  findings, 8 verified) with sandbox CSP and escaping; audit chain valid; CLI `findings list/show`,
  `evidence list/verify`, `report list/download` checked against the same data directory.

**Notes / deferred**

- `sqlmap` safe read-only modes, TLS certificate inspection and OAST are deferred to M4; automatic
  findings cover HTTP hardening/exposure indicators and bundled nuclei templates, not exploited
  vulnerabilities.
- Redaction is best effort; reports are immutable snapshots.
- `gh` CLI still not installed; needed for M7 publication under `speed4andy`.

## 2026-12-25 — M3 complete

**Backend**

- LLM layer (`src/atrei/llm/`): `LLMProvider` implementations for OpenAI, Anthropic,
  OpenAI-compatible endpoints, Ollama and a deterministic offline mock provider; `SecretBox`
  (Fernet, local key `<data_dir>/llm.key` mode `0600`); `LLMRouter` with named-first failover,
  round-robin rotation for unnamed calls, per-attempt logs without secrets; profile CRUD service
  exposing only `has_api_key` and a 4-character hint.
- Agent runtime (`src/atrei/agent/`): `AgentManager` state machine
  `queued → planning → [awaiting_approval] → running → reporter → succeeded/failed/cancelled/
  budget_exhausted`; strict JSON plan parsing; catalog/engagement tool validation; target
  normalization with `build_invocation`; dedupe; policy evaluation per step; `DENY` recorded and
  never executed; `ASK` steps create pending `agent_approvals` (exact action, rationale, expiry
  min(24 h, engagement window)) and pause the run before any execution; operator approve/deny
  resumes execution; approved `ASK` tasks get `run_tasks.approval_granted` and pass the runtime
  check only for that exact verdict; steps execute through `RunManager` as short internal runs
  linked by `agent_steps.run_id/task_id`; reporter LLM with untrusted-output wrapping and
  deterministic fallback; timeline in `agent_events`; fail-closed budgets (tokens 12 000, cost
  $1.00, wall 600 s, tool calls 8, steps 8); cancellation kills the active internal run.
- Planner/reporter prompts (`agent/prompts.py`): scope/catalog/goal/candidate URLs+IPs/budget
  lines (mock provider builds a plan from them), explicit safety rules, untrusted-data blocks.
- DB: `llm_profiles`, `agent_runs`, `agent_steps`, `agent_approvals`, `agent_events`,
  `run_tasks.approval_granted` + migration `0004_m3_agent_runtime`.
- API: `/api/v1/llm/profiles` (CRUD), `/api/v1/agent-runs` (create/list/detail/cancel),
  `/api/v1/approvals` (list/get/decision); audit events for profiles, agent runs and approvals.
- CLI: `atrei llm list|add|remove` (API key from `--api-key-env`), `atrei agent start|list|show|
  cancel` (waits for approval pause or terminal state), `atrei approvals list|approve|deny`.

**Frontend** (`web/`)

- **Agent** page: LLM profile manager (add with provider/model/base URL/key/priority,
  enable/disable, delete; hints show only key state), new-run form (active engagement,
  planner/reporter profile, goal, fail-closed budget fields), run list with polling, detail with
  usage-vs-budget cards, pending approval cards (approve/deny with note, expiry), plan steps table
  (policy verdict, rule, approval marker, status, linked sandbox run, error), reporter summary,
  timeline and cancel; navigation entry; Czech + English strings.

**Verification**

- Backend: `uv run ruff format --check src tests`, `uv run ruff check src tests`, `uv run mypy`
  clean; `uv run pytest` — 444 passed, 8 skipped (Docker E2E gated by `ATREI_E2E_DOCKER=1`).
- Docker E2E: `ATREI_E2E_DOCKER=1 uv run pytest tests/e2e` — 8 passed (M1/M2 suite + agent run with
  mock LLM: plan curl+nmap, real sandbox steps, verified findings, reporter summary; and agent run
  on an engagement without active-check permission: pauses awaiting approval, operator approves via
  API, run resumes and completes).
- Frontend: `npm test` — 35 passed; `npm run build` clean (487.36 kB JS, 44.37 kB CSS).
- Live smoke test via CLI against a lab container on `atrei-egress`: `atrei llm add` mock
  profile; `atrei agent start` (allow_active_checks=true) → succeeded with curl 200 and nmap
  open port 8080, 2 steps done, 1 281 tokens, findings verified; `atrei agent start` on an
  engagement without active-check permission → `awaiting_approval` with pending nmap approval;
  `atrei approvals approve` → succeeded (2 steps done, nmap marked `[approved]`, 1 272 tokens);
  `atrei agent cancel` on another awaiting run → `cancelled`.

**Notes / deferred**

- `worker_profile` is accepted and stored for forward compatibility; M3 executes deterministic
  planned tool steps rather than a free-form worker LLM loop.
- Agent runs are executed by the process that started them (server or CLI); runs interrupted by a
  killed process are not automatically resumed in M3 (they can be cancelled).
- `gh` CLI still not installed; needed for M7 publication under `speed4andy`.

## 2026-12-25 — M4 complete

**Backend**

- Coverage ledger (`services/coverage.py`, `api_endpoints`): offline OpenAPI 3.x JSON/YAML import
  (≤ 2 MB, ≤ 500 operations, root security inheritance, explicit `security: []` override,
  parameters, operationId, summary) with per-engagement upsert; `build_coverage` merges spec
  endpoints with paths observed in evidence, matches path templates, marks `tested`/`gap` with
  evidence/finding/verified counts, max severity, totals and coverage percentage.
- OAST (`services/oast.py`, `oast_tokens`, evidence kind `oast_callback`): random per-engagement
  tokens with TTL and bounded callback history; public GET/POST `/api/v1/oast/callback/<token>`
  (fixed header subset, 32 KB body cap, redaction, CSRF-exempt, 404/410 for unknown/expired,
  minimal status JSON) storing callbacks as content-addressed `oast_callback` evidence; proof
  requirement verifies findings only when linked as proof.
- Retest: `request_retest` creates a normal scoped sandbox run with the finding's source tool on
  its asset (policy-checked, one task, `retest:<actor>`, audited); findings without an adapter are
  refused; re-observation of a `fixed` finding reopens it and re-derives status from merged
  evidence while `false_positive`/`accepted_risk` stay protected.
- DB: `api_endpoints`, `oast_tokens` + migration `0005_m4_coverage`.
- API: `POST /engagements/{id}/api-spec`, `GET /engagements/{id}/coverage`,
  `POST/GET /engagements/{id}/oast-tokens`, `GET /oast-tokens/{id}`, public
  `GET/POST /oast/callback/{token}`, `POST /findings/{id}/retest`; audit events
  `coverage.spec_imported`, `oast_token.created`, `finding.retest_requested`.
- CLI: `atrei coverage import|show`, `atrei oast create|list`.

**Frontend** (`web/`)

- Findings page: Coverage panel (totals, OpenAPI spec import textarea + button, entries table with
  tested/gap badges, observed marker, evidence/findings counts, max severity) and "Run retest"
  action in the triage box; Czech + English strings.

**Verification**

- Backend: `uv run ruff format --check src tests`, `uv run ruff check src tests`, `uv run mypy`
  clean; `uv run pytest` — 455 passed, 9 skipped (Docker E2E gated by `ATREI_E2E_DOCKER=1`).
- Docker E2E: `ATREI_E2E_DOCKER=1 uv run pytest tests/e2e` — 9 passed (M1–M3 suite + M4 flow:
  public OAST callback → redacted evidence → verified finding, OpenAPI import + coverage ledger
  from live curl/nuclei evidence, retest run re-observing a curl header finding, manual finding
  retest refused with 409).
- Frontend: `npm test` — 36 passed; `npm run build` clean (495.94 kB JS, 45.47 kB CSS).

**Notes / deferred**

- Safe read-only `sqlmap` detection modes and TLS certificate inspection are deferred beyond 1.0;
  browser-imported session capture is not included (manual findings/evidence remain available).
- The OAST callback endpoint is intentionally unauthenticated and bounded; use an operator relay
  for internet-reachable callbacks and keep the API on loopback.
- `gh` CLI still not installed; needed for M7 publication under `speed4andy`.

## 2026-12-25 — M5 complete

**Backend & interfaces**

- Skills pack (`src/atrei/skills/`): read-only Markdown skills `web-recon`, `api-review` with front
  matter, bundled in the wheel; `GET /api/v1/skills`; up to 5 skills selectable per agent run
  (`agent_runs.skills`) and rendered into planner prompts as "hints, not permissions".
- Engagement memory (`services/memory.py`, `engagement_memories`): title/content/pinned notes
  (≤ 200 per engagement) via `GET/POST /api/v1/engagements/{id}/memories` and
  `DELETE /api/v1/memories/{id}`; audited; pinned/recent notes injected into planner prompts as
  data (never reporter prompts).
- Webhook notifications (`services/notifications.py`, `notification_channels`): channel CRUD API,
  audited; best-effort JSON POST for `approval.requested` (emitted when a run pauses with pending
  approvals) and `agent_run.finished` (status/counters) with fixed safe envelope and 5 s timeout.
- Exports (`services/exports.py`): SARIF 2.1.0, Markdown and `atrei.export.v1` JSON via
  `GET /api/v1/engagements/{id}/export?format=...` and `atrei report export`; audited
  `findings.exported`.
- DB migration `0006_m5_workspace` (`agent_runs.skills`, `engagement_memories`,
  `notification_channels`).

**Verification**

- Backend: ruff format/check, mypy clean; `uv run pytest` — 465 passed, 9 skipped.
- Frontend: unchanged from M4 — 36 passed; build clean (495.94 kB JS, 45.47 kB CSS).
- Docker E2E: unchanged from M4 — 9 passed.
- Skills, memory, notifications and export services are covered by unit/API/CLI tests; the agent
  prompt integration test asserts skills + memory appear in the planner prompt and that
  `approval.requested` / `agent_run.finished` webhooks carry only safe identifiers/counters.

**Notes / deferred**

- Read-only MCP integrations and memory/notification UI are intentionally not part of 1.0
  (API/CLI cover them).
- `gh` CLI still not installed; needed for M7 publication under `speed4andy`.

## 2026-12-25 — M6 complete (release 1.0.0)

**Hardening & release**

- Security self-test suite `tests/test_security_selftest.py` (10 tests): policy scope bypass and
  metadata/loopback attempts, gateway loopback/metadata blocking even when scoped, prompt-injected
  planner steps denied and never executed, planner/reporter prompt trust boundaries, report
  escaping + evidence redaction, evidence tamper detection, audit-chain tamper detection, OAST
  callback redaction, non-loopback bind guard, CSRF enforcement. Mapping in
  `docs/SECURITY_SELF_TEST.md`.
- Version 1.0.0 across `pyproject.toml`, `atrei.__version__`, web package/UI fallback and tests.
- `scripts/release.sh`: runs ruff format/check, mypy, full pytest, security self-test and web
  tests/build, then emits `dist/atrei-1.0.0-py3-none-any.whl`, `dist/atrei-1.0.0.tar.gz`,
  `dist/atrei-web-1.0.0.tar.gz` and `dist/SHA256SUMS`.
- CI backend job runs the security self-test explicitly and builds the package (`uv build`).

**Verification**

- `./scripts/release.sh` exit 0: backend 475 passed, 9 skipped (Docker E2E gated); security
  self-test 10 passed; frontend 36 passed + production build; artifacts built and checksummed.
- Docker E2E suite unchanged from M4: 9 tests (run with `ATREI_E2E_DOCKER=1`).

**Notes / follow-ups**

- Release artifacts are unsigned; SBOM/dependency scanning and signing remain operator/CI
  follow-ups. Read-only MCP integrations and memory/notification UI are out of scope for 1.0.
- `gh` CLI still not installed; needed for M7 publication under `speed4andy`.

## Next: M7

- Publish the repository publicly under `speed4andy/atrei` with a complete English README,
  release tag `v1.0.0` and built artifacts/checksums.



## 2026-12-25 — M7 prepared (publication pending)

- Final English README (ARTEX-style), `docs/RELEASE_NOTES_1.0.0.md` and `scripts/publish.sh`
  added; release artifacts rebuilt in `dist/` with `SHA256SUMS` and
  tag `v1.0.0` moved to the final commit.
- Publication to GitHub (`speed4andy/atrei`) is blocked on authentication in this environment:
  `gh` 2.108.0 is installed, `gh auth status` reports no login, no `GH_TOKEN`/`GITHUB_TOKEN`
  is set, no git credential/SSH key for github.com is present, and the repository does not
  exist yet (GitHub API returns 404 for `speed4andy/atrei`; the user `speed4andy` exists).
- To finish: run `gh auth login` (or export `GH_TOKEN`) and execute `./scripts/publish.sh`.

## 2026-12-25 — M7 complete (published)

- Published publicly at <https://github.com/speed4andy/atrei> (default branch `main`) and
  release <https://github.com/speed4andy/atrei/releases/tag/v1.0.0> with assets
  `atrei-1.0.0-py3-none-any.whl`, `atrei-1.0.0.tar.gz`, `atrei-web-1.0.0.tar.gz` and
  `SHA256SUMS`.
- GitHub CLI authenticated as `speed4andy` via device flow (`repo,workflow` scopes) and the
  repo-local git credential helper (`!gh auth git-credential`); `scripts/publish.sh` fixed to
  avoid a duplicate `origin` remote when creating the repository.
- CI follow-up: the GitHub Actions `e2e-docker` job runs on a rootless/userns-remapped Docker
  daemon; the e2e lab fixture now makes only its mounted log directory/file writable
  (`0777`/`0666`) so the lab no longer fails with `PermissionError` on `requests.jsonl`, and added
  an egress probe plus lab logs to failure diagnostics. CI is green on the final commit.

## 2026-12-25 — README accuracy audit

- Verified README claims against the code and fixed three overstatements: `nuclei` bundles
  three templates (`.env`, `.git/config`, directory listing) — `phpinfo.php` is flagged from
  `katana` crawl results, not by a nuclei template (also corrected in `tools/catalog.py`,
  `skills/web-recon.md`, `docs/ARCHITECTURE.md`); SQLite is the bundled and tested store in
  1.0 while other SQLAlchemy URLs need their own driver and are outside the 1.0 test matrix;
  Node requirement is 20.19+ / 22.12+ (Vite 8) and the test count is 475 unit/API/CLI tests
  (484 collected with Docker E2E). Packaging classifier updated to Production/Stable.

## 2026-12-25 — Own tagline

- Replaced the ARTEX-derived tagline with ATREI's own: "Autonomous security assessment —
  governed by code, backed by proof." (README and release notes).
- `scripts/publish.sh` now also runs `gh release edit` so the release title and notes stay in
  sync with `docs/RELEASE_NOTES_<version>.md` on republish (the existing-release branch
  previously only re-uploaded assets).

## 2026-12-25 — README hero rewrite

- Replaced the abstract opening with a plain description: ATREI is a self-hosted pentest tool
  for authorized web & network security assessments, followed by a concrete "What it does"
  list (recon & checks, AI agent with policy/approvals/budgets, evidence-first findings,
  coverage/OAST/retest, reports/exports, local-first console & CLI, no lab mode).

## 2026-12-25 — Distribution: self-contained wheels, GHCR images, launch kit

- `scripts/prepare-package.sh` bundles `web/dist` as `atrei/webui` and the Docker build
  context (Dockerfiles, worker files, nuclei templates, metadata) as `atrei/runtime_assets`
  before `uv build`; `runtime.docker.build_images` materialises a temporary build context
  from those assets + installed package when no git checkout exists. Verified from a clean
  venv: `atrei serve` finds the bundled console and `atrei runtime build` builds both
  images from the wheel outside the repository.
- GHCR workflow builds multi-arch (`linux/amd64` + `linux/arm64`) runtime images and pushes
  `ghcr.io/speed4andy/atrei/{worker,gateway}:1.0.0` and `:latest`; verified with an anonymous
  manifest check and a local pull on arm64.
- PyPI workflow (`publish-pypi.yml`) prepared for trusted publishing; publishing awaits the
  pending trusted publisher configuration on PyPI (project `atrei`).
- `docs/LAUNCH.md` contains launch texts for X, LinkedIn, Reddit, Hacker News and Czech
  channels; README quick start documents source install and prebuilt GHCR images.
- PyPI trusted publisher configured with lowercase repository path; `publish-pypi.yml` run
  51825805776 succeeded. `atrei 1.0.0` is live on PyPI (wheel 380 kB, sdist 619 kB); verified
  `pip install atrei` in a clean venv (CLI, bundled console and runtime assets present).
  README now has the PyPI badge and install options A (PyPI) / B (source) / C (GHCR).
