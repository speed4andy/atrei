# Architecture

ATREI is a local-first, single-operator security assessment platform. It separates **what the LLM
proposes** from **what is allowed to run**: every action crosses a deterministic policy engine
before it reaches a tool, and every result becomes hash-chained audit data and (from M2) evidence.

```
             ┌──────────────────────────── local machine (127.0.0.1) ───────────────────────────┐
             │                                                                                  │
  Operator ──┼─► Web console (React) / CLI (Typer)                                              │
             │        │  session cookie + CSRF header                                           │
             │        ▼                                                                          │
             │   FastAPI  /api/v1  ──►  services (engagements, findings, runs, approvals)       │
             │        │                         │                                                │
             │        │                         ├──► Policy engine (pure code: ALLOW/ASK/DENY) │
             │        │                         ├──► Audit log (hash-chained, append-only API)  │
             │        │                         └──► SQL (SQLite WAL)│
             │        ▼                                                                          │
             │   Orchestrator (goals → planner → workers → reporter)        [M3]                 │
             │        │          LLM proposals only; budgets on by default                      │
             │        ▼                                                                          │
             │   Sandbox runner (one container per task, non-root, RO FS, no external route) [M1]│
             │        │                                                                          │
             │        ▼                                                                          │
             │   Egress gateway (scope-aware HTTP/DNS proxy, DNS pinning)                    [M1]│
             └────────┼──────────────────────────────────────────────────────────────────────────┘
                      ▼
             Authorized targets only
```

## Components

### Policy engine (`src/atrei/policy/`) — implemented in M0

Pure Python, no I/O, no LLM. Inputs are an `Action` and a `PolicyContext` (scope + engagement
status + validity window + clock); output is a deterministic `PolicyDecision`.

- **Scope matcher** (`scope.py`): deny-by-default matching for domains (exact and `*.` wildcards),
  domain exclusions, IPv4/IPv6 addresses and CIDRs, and ports (default 80/443). Inputs are
  normalized (lowercase, IDN punycode, IPv4-mapped IPv6 → IPv4). Private, loopback and link-local
  ranges can be in scope only when explicitly listed; metadata endpoints and cloud metadata
  hostnames are **always** blocked, regardless of scope.
- **Classifier** (`classify.py`): maps an action proposal to an `ActionClass` and risk tags.
  Shell commands are conservatively classified (unknown commands are treated as state-changing and
  require approval); hard-prohibited tools and tags are denied. HTTP methods POST/PUT/PATCH/DELETE
  are state-changing and never auto-allowed.
- **Rules** (`constants.py`, `engine.py`): ordered, fail-closed rules with stable IDs. The first
  matching rule wins:

  | Rule ID | Verdict | Meaning |
  | --- | --- | --- |
  | `safety.prohibited_tag` | DENY | Risk tag on the always-prohibited list |
  | `safety.prohibited_tool` | DENY | Tool on the always-prohibited list |
  | `safety.prohibited_action` | DENY | Action class `prohibited` |
  | `engagement.*` | DENY | Engagement not active, not yet valid or expired |
  | `scope.*` | DENY | Missing target, invalid scope or target outside scope |
  | `action.passive` / `action.read_only` | ALLOW | Local/passive work and read-only probes in scope |
  | `action.active_check` | ALLOW/ASK | Non-destructive scans; allowed only with explicit engagement permission |
  | `action.state_changing` | ASK | Always requires explicit operator approval |
  | `policy.fail_closed` | DENY | Internal error fallback |

The LLM never produces policy decisions. In M3+ it only proposes actions that are normalized and
evaluated by this engine.

### Sandbox runtime (`src/atrei/runtime/`, `docker/`) — implemented in M1

Runs are executed in Docker containers orchestrated by `RunManager` (`runtime/runner.py`); all
Docker calls go through a thin, shell-free CLI wrapper (`runtime/docker.py`) with stable labels
(`atrei.managed=true`, `atrei.run=<id>`, `atrei.role=gateway|worker|run-network|egress`).

- **Per-run topology**: one internal network (`atrei-run-<id>-int`, `--internal`) per run, one
  gateway container attached to it (and, after its health check passes, to the shared
  `atrei-egress` bridge), and one single-use worker container per task. Workers have no route
  except to the gateway and use it as their only DNS server.
- **Hardened containers**: non-root (`10001:10001`), read-only root filesystem, `--cap-drop ALL`,
  `no-new-privileges`, memory/CPU/PID limits and a small `noexec` tmpfs for scratch. Secrets are
  never passed in; the worker receives exactly one JSON task (`tool`, fixed `argv`, timeout) on
  stdin and maps logical tool names to absolute binaries without a shell.
- **Egress gateway** (`src/atrei/gateway/`, image `atrei-gateway:local`): a per-run process that
  serves a scope-enforcing DNS resolver (UDP + TCP 53, A/AAAA only) and an HTTP proxy on port 3128
  (plain `GET`/`HEAD`/`OPTIONS` without bodies, plus capped `CONNECT` tunnels). Every decision is
  re-validated in code: engagement status and validity window, domain/port scope, DNS resolution,
  then resolved-IP checks (always-blocked metadata and loopback ranges, exclusions, private IPs
  only when covered by an in-scope range). Connections are pinned to the validated address. A
  shared token bucket enforces the engagement's `rate_limit_rps`; every allow/deny is appended to
  a JSONL decision log.
- **Lifecycle**: creating a run (`POST /api/v1/runs`) validates tools, targets and the task
  budget, evaluates every planned `(tool, target)` pair with the policy engine and stores the plan
  as `runs` + `run_tasks`. A background thread then prepares the run directory
  (`<data_dir>/runs/<run_id>/`), starts the gateway, re-checks policy and engagement state before
  each task, runs the worker under a hard timeout, stores stdout/stderr files plus a parsed
  summary, imports egress decisions, computes summary counts and writes `run.started` /
  `run.finished` audit events. Cancellation marks the run, removes its containers and finalizes it
  as `cancelled`; runs interrupted by a server restart are failed at startup with their egress log
  imported and labels-based orphan cleanup.
- **CLI**: `atrei runtime status|build|prepare` and `atrei runs list|show|start|cancel`.

Detailed rationale: [ADR 0004](adr/0004-sandbox-egress-gateway.md).

### Tool catalog (`src/atrei/tools/catalog.py`) — implemented in M1

Baseline adapters with fixed argv builders (no shell interpolation; targets are passed after
`--` or as distinct validated argv elements) and defensive output parsers:

| Tool | Class | Target | Notes |
| --- | --- | --- | --- |
| `curl` | read-only probe | URL | GET with `--max-redirs 5` and http/https-only redirects; headers + body captured |
| `dig` | read-only probe | hostname | A lookup through the gateway DNS resolver, `+short` |
| `nmap` | active check | IP address | `-sT -Pn -n` over the engagement's allowed ports; routed through the gateway `CONNECT` proxy via `proxychains-ng`; no SYN/UDP/scripts/OS detection |
| `httpx` | read-only probe | URL | single-thread JSON-lines fingerprint (status, title, redirect location) through the gateway proxy |
| `katana` | active check | URL | depth 1, bounded rate, no raw bodies, through the gateway proxy |
| `nuclei` | active check | URL | bundled non-destructive templates only (`.env`, `.git/config`, directory listing); fixed GET probes via the gateway, no fuzzing/OAST/headless |
| `subfinder` | passive | hostname | passive enumeration; only reaches configured public passive sources (empty by default, i.e. no egress) |
| `tlscheck` | active check | host[:port] or `https://` URL | stdlib probe (`docker/worker/tlscheck.py`); each handshake is its own gateway `CONNECT` tunnel; the canonical target always carries the port (default 443) so the policy engine checks it |

Every invocation carries the gateway proxy (`HTTP(S)_PROXY`, `-http-proxy`, `-proxy`, `--proxy`, or
the `nmap-proxied` wrapper) and the gateway IP as the worker's DNS server.

`tlscheck` reports only what it saw: the leaf certificate (DER), the verdict of the worker's public
trust store and which of TLS 1.0-1.3 the server accepts (a server that demands a client certificate
is judged by what it sent before refusing the handshake). An IP target is name-checked only against
IP address SANs; a certificate without any leaves the name listed as not checked. `tools/tls.py`
decodes the certificate offline and applies the deterministic rules; certificate fields are
server-controlled, so they are stripped of control characters and length-capped, and finding text
never quotes certificate names. A rate-limited tunnel is retried until the probe deadline, and the
evidence summary names any check that did not complete. The gateway resolves the name itself and
connects to one address per tunnel, so a host with several addresses is checked on the address the
gateway picks.

### Evidence, findings and reports (`src/atrei/redaction.py`, `findings/`, `reports/`, `services/{evidence,findings,analyzers,reports}.py`) — implemented in M2

M2 turns raw tool output into trustworthy findings. Auto-created findings are always backed by
stored evidence; “verified” is gated by code, not by a model or a UI convention.

- **Evidence store**: content-addressed blobs under `<data_dir>/evidence/sha256/<aa>/<sha256>`
  (atomic write, `0600`). Content is redacted *before* hashing (auth/cookie/API-key headers, JWTs,
  private keys, URL userinfo, secret query/JSON/`.env` assignments) and the applied rule labels are
  recorded. `GET /api/v1/evidence/{id}/verify` recomputes SHA-256 and size to detect tampering or
  missing blobs. Kinds: `http_exchange`, `nuclei_match`, `port_scan`, `crawl_result`, `tool_output`,
  `manual_note`, `tls_certificate`.
- **Run analysis** (`services/analyzers.py`) runs at run finalization (and stale-run recovery) on
  completed tasks only, never blocks finalization, and writes:
  - `curl` → `http_exchange` evidence + deterministic HTTP header/cookie findings (CSP, HSTS,
    X-Frame-Options/frame-ancestors, X-Content-Type-Options, Referrer-Policy, Permissions-Policy,
    server banner, cookie HttpOnly/Secure/SameSite) with CWE and CVSS v3.1 vectors;
  - `nuclei` → one `nuclei_match` evidence per match (redacted request/response excerpt) + finding
    with the template's severity, CWE, CVSS and remediation;
  - `nmap` → `port_scan` evidence + informational findings for open ports;
  - `katana` → `crawl_result` evidence + exposure findings for sensitive paths (`.env`, VCS
    metadata, `.DS_Store`, `phpinfo.php`); these need an `http_exchange` proof and remain
    `needs_manual_verification` unless a `curl` exchange for the same URL was captured in the same
    run;
  - `tlscheck` → `tls_certificate` evidence + certificate, trust and protocol findings;
  - `httpx`, `dig`, `subfinder` → `tool_output` evidence only.
- **Findings**: title, description, remediation, severity, category, asset/parameter, CWE, CVSS
  v3.1 vector + computed base score (`findings/cvss.py`) or explicit score, CVSS v4.0 vector
  (structurally validated), confidence, proof requirement, source tool, timestamps. Dedupe key
  = `sha256(engagement|category|asset|parameter|key)[:40]` unique per engagement; re-observation
  merges evidence and re-evaluates verification while never overriding operator triage
  (`false_positive`, `accepted_risk`, `fixed`).
- **Verification rule** (`findings/rules.py`): `verified` ⇔ a linked `proof` evidence whose kind
  equals `proof_requirement`; evidence that does not satisfy it → `needs_manual_verification`; no
  evidence → `open`. `POST /findings/{id}/status` returns `409` when `verified` is requested without
  proof evidence; `open` re-derives the evidence-backed status from a triage state. Every
  transition is appended to `finding_events` (actor, note, from/to) and API writes go to the
  hash-chained audit log.
- **Reports**: immutable snapshots rendered in Czech or English (`reports/templates/report.html.j2`
  with Jinja2 auto-escaping, self-contained inline CSS, no scripts/external assets) and stored as
  `reports` rows + files `{html,json}` under `<data_dir>/reports/<engagement_id>/` with SHA-256 of
  both. JSON uses schema `atrei.report.v1`. Download responses set a sandbox CSP
  (`default-src 'none'`), `nosniff` and `Content-Disposition` (inline/attachment).
- **API**: `/api/v1/evidence` (POST manual evidence, list, metadata, redacted content, verify),
  `/api/v1/findings` (list with counts/filters, POST create/merge, detail, attach evidence, status),
  `/api/v1/reports` (POST generate, list, metadata, download html/json).
- **CLI**: `atrei findings list|show|status`, `atrei evidence list|show|verify`,
  `atrei report generate|list|download`.

Rationale and trade-offs: [ADR 0005](adr/0005-evidence-findings-reports.md).

### Agent runtime (`src/atrei/llm/`, `agent/`, `services/{llm,agents}.py`) — implemented in M3

The LLM proposes; deterministic code decides; the sandbox executes; a reporter summarizes.

- **LLM provider abstraction** (`llm/`): `OpenAIProvider` (also OpenAI-compatible endpoints via
  `base_url`), `AnthropicProvider`, `OllamaProvider`, an offline scriptable `MockProvider`, a thin
  `LLMRouter` with failover (named profile first, then remaining enabled profiles by priority;
  round-robin start when no profile is named) and per-attempt logs without secrets. Profiles
  (`llm_profiles`) keep provider, model, base URL, pricing per 1k tokens, limits, priority, enabled
  flag, and the API key Fernet-encrypted at rest with `<data_dir>/llm.key` (`0600`); the API only
  exposes `has_api_key` and a 4-character hint.
- **Agent run state machine** (`agent/manager.py`, `AgentManager`):
  `queued → planning → [awaiting_approval] → running → reporter → succeeded | failed | cancelled |
  budget_exhausted`.
  - **Planning**: the planner LLM receives engagement scope, the fixed sandbox catalog, operator
    goal, candidate in-scope URLs/IPs and budget limits, and must return strict JSON steps. The
    output is parsed defensively; invalid output fails the run (`plan.invalid`).
  - **Policy + approvals**: every proposed step is validated against the catalog/engagement
    `allowed_tools`, normalized with `build_invocation`, deduplicated, and evaluated by the policy
    engine. `DENY` steps are recorded as denied and never executed; `ASK` steps create pending
    `agent_approvals` (exact tool/target/action class/rationale, TTL = min(24 h, engagement
    validity)) and pause the run before any step executes. An operator approves or denies via API
    or CLI; decisions are audited, appended to the timeline, and when no approval is pending the
    run thread resumes automatically. Approved `ASK` steps are only accepted for that exact
    verdict, never for `DENY` (`plan_run(..., allow_ask=True)` + `run_tasks.approval_granted`).
  - **Execution**: allowed/approved steps run sequentially through `RunManager` as short internal
    recon runs (one per step, `created_by="agent:<id>"`), inheriting M1 isolation/gateway and M2
    evidence/findings. `agent_steps.run_id/task_id` links the intended plan to the executed run —
    the dual view of plan decisions vs. observed execution.
  - **Budgets**: `max_tokens`, `max_cost_usd`, `max_wall_seconds`, `max_tool_calls`, `max_steps`
    with safe defaults (12 000 / $1.00 / 600 s / 8 / 8). Checked before and after every LLM call and
    before every step; exhaustion aborts fail-closed with `budget_exhausted`.
  - **Reporting**: the reporter LLM receives statistics and truncated step output wrapped as
    untrusted data; if it fails, a deterministic fallback summary is stored. `agent_runs.result`
    keeps the summary, reporter profile/model and statistics.
  - **Timeline & audit**: `agent_events` stores an append-only timeline (`run.started`,
    `llm.called/failed`, `plan.created/invalid/empty`, `step.planned/denied/started/finished/failed`,
    `approval.requested/approved/denied/expired`, `budget.exhausted`, `run.finished`); API writes
    are audited (`llm_profile.*`, `agent_run.created`, `agent_run.cancel_requested`,
    `approval.approved/denied`) and the runtime records `agent_run.started/finished`.
  - **Cancellation** marks the run, cancels the active internal sandbox run, expires pending
    approvals, skips pending/awaiting steps and finalizes `cancelled`.
- **API/CLI/console**: `/api/v1/llm/profiles`, `/api/v1/agent-runs`, `/api/v1/approvals`;
  `atrei llm list|add|remove`, `atrei agent start|list|show|cancel`,
  `atrei approvals list|approve|deny` (keys supplied via env var); console **Agent** page with
  profile manager, run form with budgets, run list/detail polling, pending approval cards, steps
  table, reporter summary and timeline.

Rationale: [ADR 0006](adr/0006-agent-runtime-goals-plan-policy-approvals.md).

### Coverage ledger, OAST and retest (`services/{coverage,oast}.py`, `api_endpoints`, `oast_tokens`) — implemented in M4

- **Coverage ledger**: OpenAPI 3.x JSON/YAML documents supplied by the operator (≤ 2 MB, parsed
  offline, never fetched by the server) are imported into `api_endpoints` (method, path template,
  operationId, summary, parameters, `auth_required` with root-security inheritance; unique per
  engagement, ≤ 500 operations). `build_coverage` merges spec endpoints with paths observed in
  evidence (`http_exchange`, `crawl_result`, `nuclei_match`), matches observed paths against path
  templates (`/users/{id}` ↔ `/users/42`) and marks each entry `tested` (evidence count > 0 or a
  finding maps to the path) or `gap`, with evidence/finding/verified counts, max severity, totals
  and coverage percentage. API: `POST /engagements/{id}/api-spec`,
  `GET /engagements/{id}/coverage`; CLI `atrei coverage import|show`; console Coverage panel.
- **OAST correlation**: `oast_tokens` holds random `atrei<20 hex>` tokens per engagement with TTL,
  callback count/timestamps and bounded callback history (25). Public
  `GET/POST /api/v1/oast/callback/<token>` (no session, CSRF-exempt) records a fixed header
  subset, capped body (32 KB), redacted query/path/body as content-addressed **`oast_callback`**
  evidence and returns only a status JSON (`unknown` 404, `expired` 410). `oast_callback` is a
  proof requirement: findings become `verified` only when such evidence is linked as proof.
  API: `/engagements/{id}/oast-tokens`, `/oast-tokens/{id}`; CLI `atrei oast create|list`.
- **Retest**: `request_retest` schedules a normal scoped sandbox run (`tools=[source_tool]`,
  `targets=[asset]`, `created_by=retest:<actor>`) through the standard planning/policy path and
  records a `retest_requested` finding event (audited). Re-observation of a `fixed` finding reopens
  it and re-derives its evidence-backed status; `false_positive`/`accepted_risk` stay protected.
  API: `POST /findings/{id}/retest`; console "Run retest" button.

Rationale: [ADR 0007](adr/0007-coverage-oast-retest.md).

### Skills, memory, notifications and exports (M5)

- `src/atrei/skills/` ships read-only Markdown methodology skills (`web-recon`, `api-review`) with
  simple front matter; `render_skills` validates/caps them (≤ 5 selected, ≤ 3000 chars) and the
  planner prompt receives them under an explicit "hints, not permissions" heading
  (`agent_runs.skills`, `GET /api/v1/skills`).
- `engagement_memories` stores operator notes (title/content/pinned, ≤ 200 per engagement) via
  `/api/v1/engagements/{id}/memories` and `DELETE /api/v1/memories/{id}`; `memory_prompt_text`
  puts pinned/recent notes into the planner prompt as data (never reporter prompts).
- `notification_channels` + `services/notifications.py` deliver best-effort JSON webhooks for
  `approval.requested` and `agent_run.finished` (`{source, event, ts, data}` with safe counters
  only, 5 s timeout); channels are managed at `/api/v1/notifications/channels`.
- `services/exports.py` renders SARIF 2.1.0, Markdown and `atrei.export.v1` JSON on demand
  (`GET /api/v1/engagements/{id}/export?format=...`, `atrei report export`), audited as
  `findings.exported`.
- Migration `0006_m5_workspace`; rationale in [ADR 0008](adr/0008-skills-memory-notifications-exports.md).

### API (`src/atrei/api/`)

FastAPI with `/api/v1` routes for auth, engagements, policy, audit, system status, tools, runs,
evidence, findings, reports, LLM profiles, agent runs, approvals, coverage, OAST tokens and the
public OAST callback relay, skills, engagement memory, notification channels and finding exports.
OpenAPI and Swagger/ReDoc are available at `/api/docs` and `/api/redoc` (loopback only). The
built React console is served from `/` when present.

- **Authentication**: single local admin account created on first run using a one-time setup token
  written to `<data_dir>/setup_token` (mode `0600`, directory `0700`) and printed by `atrei serve`.
  Passwords use scrypt with per-hash salts. Sessions are random 256-bit tokens stored hashed in
  the database and carried in an `HttpOnly`, `SameSite=Strict` cookie.
- **CSRF**: double-submit cookie. Cookie-authenticated unsafe requests must send
  `X-CSRF-Token` matching the `atrei_csrf` cookie; login/setup are exempt and rely on the setup
  token and throttling.
- **Throttling**: failed logins and setup attempts are rate limited per IP/account with a
  `Retry-After` response and lockout window.
- **Bind guard**: the app refuses non-loopback hosts unless `ATREI_ALLOW_NON_LOCAL=true` is set
  deliberately (for use behind an authenticated local reverse proxy).
- **Headers**: strict CSP for the console (`script-src 'self'`, no inline scripts), `nosniff`,
  `X-Frame-Options: DENY`, `no-referrer`, no-store on API responses.

### Engagements and scope (`src/atrei/services/engagements.py`)

An engagement is the authorization boundary. It always requires an `authorization_ref`,
`authorized_by`, and a validity window (`valid_from` < `valid_until`). Scope lists (domains, IPs,
ports, exclusions, allowed tools) are validated and normalized on every write. Lifecycle:

```
draft ──► active ──► paused ──► active
  │         │          │
  │         ├──► completed ──► archived
  │         └──► archived       ▲
  └─────────────────────────────┘
```

Only `draft` and `archived` engagements can be deleted; `archived` engagements are read-only.
The policy engine denies every action for engagements that are not `active` or whose window has
not started/expired.

### Audit (`src/atrei/audit.py`)

Audit entries are appended under a lock (safe for the current single-process server) and hash
chained: `entry_hash = sha256(canonical_json(prev_hash, ts, actor, event, subject, details))`.
The `/api/v1/audit/verify` endpoint recomputes the chain and reports the first invalid entry.
Audit data records decisions and lifecycle events; it never stores secrets.

### Persistence (`src/atrei/db/`)

SQLAlchemy 2 ORM + Alembic migrations. SQLite in WAL mode with foreign keys and a busy timeout is
the default store (`<data_dir>/atrei.db`) and the only backend covered by the 1.0 test suite.
`ATREI_DATABASE_URL` accepts any SQLAlchemy URL, but other backends (e.g. PostgreSQL) require
installing their driver and are outside the 1.0 test matrix.

### Web console (`web/`)

React 19 + TypeScript + Vite. TanStack Query manages server state; i18next provides Czech and
English UI strings; lucide-react provides icons. Views: first-run setup, login, dashboard,
engagements (create, lifecycle actions, "Start recon", "Findings"), **Recon runs** (M1: choose an
active engagement, pick sandbox tools limited to those enabled on the engagement, enter targets,
start a run, follow live run/task state with polling, cancel, inspect per-task output and parsed
results, filter egress decisions, jump to findings), **Findings** (M2: filters by
engagement/status/severity, severity and status badges, detail with CWE/CVSS, verification reason,
triage note and status actions, evidence links with redacted content viewer and per-evidence
integrity verification, history table, report generation in CS/EN and download links), policy
tester with rule catalog, **Agent** (M3: LLM profile manager, new-run form with engagement,
planner/reporter profile, goal and budgets, run list with polling, detail with usage-vs-budget
cards, pending approval cards with approve/deny and note, plan steps table with policy verdicts
and linked sandbox runs, reporter summary and timeline, cancel), and audit log with chain
verification. Styling is a custom, dependency-free dark theme in `web/src/styles.css`.

### CLI (`src/atrei/cli/main.py`)

Typer application:

- `atrei serve` — start API + console (loopback only by default; prints first-run token)
- `atrei doctor` — writable data dir, database/migrations, web build, Docker availability
- `atrei policy check` — evaluate an action or shell command; exit `0` allow, `2` ask/usage, `1` deny
- `atrei policy rules` — print the rule catalog
- `atrei db upgrade|info` — migrations and active database info
- `atrei runtime status|build|prepare` — Docker/image/network readiness, build runtime images
- `atrei runs list|show|start|cancel` — scoped recon runs from the terminal
- `atrei findings list|show|status` — evidence-backed findings and triage
- `atrei evidence list|show|verify` — evidence metadata, redacted content, integrity check
- `atrei report generate|list|download` — Czech/English HTML + JSON report snapshots
- `atrei llm list|add|remove` — LLM profiles (API key via `--api-key-env`, encrypted at rest)
- `atrei agent start|list|show|cancel` — goal-driven agent runs (waits for approval/finish)
- `atrei approvals list|approve|deny` — operator approval queue for ASK-level steps
- `atrei coverage import|show` — OpenAPI import and coverage ledger (tested endpoints, gaps)
- `atrei oast create|list` — out-of-band interaction tokens and callback correlation
- `atrei report export` — SARIF 2.1.0 / Markdown / JSON finding exports

## Target runtime architecture (M4–M6)

| Layer | Milestone | Responsibility |
| --- | --- | --- |
| Sandbox runner | M1 ✅ | One container per task; non-root user, read-only root filesystem, dropped capabilities, memory/CPU/PID limits, per-run internal network with no external route |
| Egress gateway | M1 ✅ | Only network path out of sandboxes; enforces engagement scope, port allowlist, DNS pinning and metadata-IP blocking, rate limits and logs every decision |
| Baseline recon | M1 ✅ | `subfinder`, `dig`, `nmap` safe TCP connect over allowed ports, `httpx`, `katana`, `curl` — all subject to policy, gateway and rate limits |
| Safe active checks | M2 ✅ | Bundled non-destructive `nuclei` templates (fixed GET probes), deterministic HTTP header/cookie and exposure analysis; `tlscheck` TLS inspection (added after 1.0); deeper checks (safe `sqlmap` modes, OAST) remain M4 |
| Evidence & findings | M2 ✅ | Content-addressed redacted evidence, CWE/CVSS findings, dedupe, proof-gated `verified` rule, history and triage |
| Reports | M2 ✅ / M5 | Czech/English self-contained HTML + JSON snapshots (M2); Markdown/SARIF exports and docs (M5) |
| Agent runtime | M3 ✅ | `goals → planner → (policy / approvals) → sandbox steps → reporter`; OpenAI/Anthropic/Ollama/OpenAI-compatible/mock providers with encrypted keys, failover and rotation; budgets on by default, fail closed; approval queue; append-only timeline and audit |
| Deeper web checks | M4 | API/HTTP coverage, safe read-only `sqlmap` detection modes, TLS inspection, safe OAST, session capture, coverage ledger |
| Agent runtime | M3 | `goals → planner → workers → reporter`; LLM providers (OpenAI, Anthropic, compatible endpoints, Ollama) with failover, profile rotation, budgets, approvals and a mock provider for tests |
| Web coverage | M4 | API/HTTP testing, safe OAST callback correlation, session capture (opt-in, never credential attacks), coverage ledger |
| Ecosystem | M5 | Read-only MCP integrations, versioned skills pack, engagement memory, notifications, exports |
| Hardening | M6 | Security self-test, dependency/secret scanning, threat-model verification, reproducible release 1.0 |

## Non-negotiable safety boundaries

ATREI does not implement autonomous brute-force, password spraying, credential stuffing, account
creation or modification, password resets, persistence, web shells, lateral movement, EDR bypass,
cloud role abuse or destructive actions. These are enforced as denied tools/tags/actions in code
and defended in depth in the sandbox and egress layers.
