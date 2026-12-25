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

### API (`src/atrei/api/`)

FastAPI with `/api/v1` routes for auth, engagements, policy, audit and system status. OpenAPI and
Swagger/ReDoc are available at `/api/docs` and `/api/redoc` (loopback only). The built React
console is served from `/` when present.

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
English UI strings; lucide-react provides icons. Views in M0: first-run setup, login, dashboard,
engagements (create, lifecycle actions), policy tester with rule catalog, and audit log with
chain verification. Styling is a custom, dependency-free dark theme in `web/src/styles.css`.

### CLI (`src/atrei/cli/main.py`)

Typer application:

- `atrei serve` — start API + console (loopback only by default; prints first-run token)
- `atrei doctor` — writable data dir, database/migrations, web build, Docker availability
- `atrei policy check` — evaluate an action or shell command; exit `0` allow, `2` ask/usage, `1` deny
- `atrei policy rules` — print the rule catalog
- `atrei db upgrade|info` — migrations and active database info

## Target runtime architecture (M1–M6)

| Layer | Milestone | Responsibility |
| --- | --- | --- |
| Sandbox runner | M1 | One container per task; non-root user, read-only root filesystem, dropped capabilities, memory/CPU/PID limits, per-task network with no external route |
| Egress gateway | M1 | Only network path out of sandboxes; enforces engagement scope, port allowlist, DNS pinning and metadata-IP blocking, and logs every request |
| Baseline scanners | M1–M2 | Passive/safe-active recon first (`subfinder`, `dig`, `nmap` safe modes, `httpx`, `katana`), then web checks (`nuclei`, safe `sqlmap` modes); all subject to policy and rate limits |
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
