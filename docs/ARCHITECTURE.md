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
             │        │                         └──► SQL (SQLite WAL by default, PostgreSQL opt)│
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

Six baseline adapters with fixed argv builders (no shell interpolation; targets are passed after
`--` or as distinct validated argv elements) and defensive output parsers:

| Tool | Class | Target | Notes |
| --- | --- | --- | --- |
| `curl` | read-only probe | URL | GET with `--max-redirs 5` and http/https-only redirects; headers + body captured |
| `dig` | read-only probe | hostname | A lookup through the gateway DNS resolver, `+short` |
| `nmap` | active check | IP address | `-sT -Pn -n` over the engagement's allowed ports; routed through the gateway `CONNECT` proxy via `proxychains-ng`; no SYN/UDP/scripts/OS detection |
| `httpx` | read-only probe | URL | single-thread JSON-lines fingerprint (status, title, redirect location) through the gateway proxy |
| `katana` | active check | URL | depth 1, bounded rate, no raw bodies, through the gateway proxy |
| `subfinder` | passive | hostname | passive enumeration; only reaches configured public passive sources (empty by default, i.e. no egress) |

Every invocation carries the gateway proxy (`HTTP(S)_PROXY`, `-http-proxy`, `-proxy`, or the
`nmap-proxied` wrapper) and the gateway IP as the worker's DNS server.

### API (`src/atrei/api/`)

FastAPI with `/api/v1` routes for auth, engagements, policy, audit, system status, tools and runs.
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
the default store (`<data_dir>/atrei.db`); PostgreSQL is supported via `ATREI_DATABASE_URL`.

### Web console (`web/`)

React 19 + TypeScript + Vite. TanStack Query manages server state; i18next provides Czech and
English UI strings; lucide-react provides icons. Views: first-run setup, login, dashboard,
engagements (create, lifecycle actions, "Start recon"), **Recon runs** (M1: choose an active
engagement, pick sandbox tools limited to those enabled on the engagement, enter targets, start a
run, follow live run/task state with polling, cancel, inspect per-task output and parsed results,
filter egress decisions), policy tester with rule catalog, and audit log with chain verification.
Styling is a custom, dependency-free dark theme in `web/src/styles.css`.

### CLI (`src/atrei/cli/main.py`)

Typer application:

- `atrei serve` — start API + console (loopback only by default; prints first-run token)
- `atrei doctor` — writable data dir, database/migrations, web build, Docker availability
- `atrei policy check` — evaluate an action or shell command; exit `0` allow, `2` ask/usage, `1` deny
- `atrei policy rules` — print the rule catalog
- `atrei db upgrade|info` — migrations and active database info
- `atrei runtime status|build|prepare` — Docker/image/network readiness, build runtime images
- `atrei runs list|show|start|cancel` — scoped recon runs from the terminal

## Target runtime architecture (M2–M6)

| Layer | Milestone | Responsibility |
| --- | --- | --- |
| Sandbox runner | M1 ✅ | One container per task; non-root user, read-only root filesystem, dropped capabilities, memory/CPU/PID limits, per-run internal network with no external route |
| Egress gateway | M1 ✅ | Only network path out of sandboxes; enforces engagement scope, port allowlist, DNS pinning and metadata-IP blocking, rate limits and logs every decision |
| Baseline recon | M1 ✅ | `subfinder`, `dig`, `nmap` safe TCP connect over allowed ports, `httpx`, `katana`, `curl` — all subject to policy, gateway and rate limits |
| Safe active web checks | M2 | `nuclei` (non-destructive templates only), `sqlmap` in safe read-only detection modes, header/TLS checks; all subject to policy and rate limits |
| Evidence store | M2 | Content-addressed, minimal request/response proof with redaction; findings with CWE/CVSS, confidence and dedupe keys; “verified” only with attached evidence |
| Reports | M2/M5 | Czech/English HTML + JSON + Markdown reports generated from structured findings |
| Agent runtime | M3 | `goals → planner → workers → reporter`; LLM providers (OpenAI, Anthropic, compatible endpoints, Ollama) with failover, profile rotation, budgets, approvals and a mock provider for tests |
| Web coverage | M4 | API/HTTP testing, safe OAST callback correlation, session capture (opt-in, never credential attacks), coverage ledger |
| Ecosystem | M5 | Read-only MCP integrations, versioned skills pack, engagement memory, notifications, exports |
| Hardening | M6 | Security self-test, dependency/secret scanning, threat-model verification, reproducible release 1.0 |

## Non-negotiable safety boundaries

ATREI does not implement autonomous brute-force, password spraying, credential stuffing, account
creation or modification, password resets, persistence, web shells, lateral movement, EDR bypass,
cloud role abuse or destructive actions. These are enforced as denied tools/tags/actions in code
and defended in depth in the sandbox and egress layers.
