<div align="center">

# ATREI

**Self-hosted pentest tool for authorized web & network security assessments.**

[![Release](https://img.shields.io/badge/release-1.0.0-2dd4bf)](https://github.com/speed4andy/atrei/releases/tag/v1.0.0)
[![PyPI](https://img.shields.io/badge/pypi-atrei-2dd4bf)](https://pypi.org/project/atrei/)
[![License](https://img.shields.io/badge/license-MIT-2dd4bf)](LICENSE)
[![CI](https://github.com/speed4andy/atrei/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/speed4andy/atrei/actions/workflows/ci.yml)
[![Python](https://img.shields.io/badge/python-3.12%2B-2dd4bf)](pyproject.toml)
[![React](https://img.shields.io/badge/React-19-2dd4bf)](web/package.json)
[![Docker](https://img.shields.io/badge/runtime-Docker-2dd4bf)](docker/)

[What it does](#what-it-does) · [Quick start](#quick-start) · [How it works](#how-it-works) · [Features](#features) · [CLI](#cli) · [Configuration](#configuration) · [Security](#security-model) · [Docs](#documentation)

</div>

---

ATREI runs real reconnaissance and safe-active tools — `curl`, `httpx`, `dig`, `katana`, `nuclei`,
`nmap`, `subfinder` and `tlscheck` — inside isolated Docker sandboxes behind a scope-enforcing
egress gateway. It checks HTTP headers, cookies and server banners, crawls a site for exposed paths,
runs safe nuclei templates (`.env`, `.git/config`, directory listing), inspects TLS certificates and
protocol versions, resolves DNS and checks allowed TCP ports; an AI agent can also plan and execute
the assessment from a plain-language goal.

The agent (OpenAI, Anthropic, OpenAI-compatible, Ollama or an offline mock) only proposes: a
deterministic **policy engine** decides `ALLOW` / `ASK` / `DENY` for every step, `ASK` steps wait
in an operator approval queue, and fail-closed budgets cap tokens, cost, time and tool calls.
Every finding is tied to redacted, hash-verified evidence and can be exported as a Czech/English
HTML/JSON report, SARIF, Markdown or JSON.

*Autonomous security assessment — governed by code, backed by proof.*

### What it does

- **Web recon & vulnerability checks** — `curl` / `httpx` HTTP probes (headers, cookies, server
  banner, redirect chains), `katana` bounded crawl, bundled non-destructive `nuclei` templates,
  `dig` A lookups and safe `nmap` TCP connect scans of the ports you allow. Nothing outside the
  engagement scope, allowed ports and authorization window can be reached.
- **AI agent with brakes** — goal → plan → policy verdicts (`ALLOW` / `ASK` / `DENY`) → sandboxed
  steps → summary, with `awaiting_approval` for `ASK` steps, an append-only timeline, and fail-closed
  budgets on tokens, cost (USD), wall time, tool calls and steps.
- **Evidence-first findings** — content-addressed evidence is redacted before hashing and verified
  by SHA-256; `verified` is granted only with linked proof evidence; findings carry CWE, CVSS
  v3.1/v4.0, dedupe and triage history (`false_positive`, `accepted_risk`, `fixed`).
- **Coverage, OAST & retest** — OpenAPI import with endpoint coverage vs. gaps, safe OAST callback
  tokens for blind-vulnerability proof, and one-click retest that reopens `fixed` findings when they
  are re-observed.
- **Reports, exports & team flow** — Czech/English printable HTML + JSON reports with a sandbox CSP,
  SARIF 2.1.0 / Markdown / JSON exports, skill packs, engagement memory and webhook notifications.
- **Local-first console & CLI** — React console (Czech/English) and Typer CLI on one loopback server
  (`127.0.0.1:8787`), SQLite by default, model-agnostic LLM profiles, MIT.
- **No lab mode** — ATREI never implements or auto-approves brute force, credential attacks, account
  changes, persistence, lateral movement, EDR bypass, cloud role abuse or destructive actions.

> **ATREI 1.0** — milestones M0–M7 are complete and 1.0 is published. See [docs/ROADMAP.md](docs/ROADMAP.md).

---

## Quick start

You need a running Docker daemon (Docker Desktop, Colima, …).

**Option A — install from PyPI (easiest):**

```bash
pip install atrei            # or: uv tool install atrei
atrei runtime build          # builds the bundled Dockerfiles (or use prebuilt images below)
atrei runtime status         # Docker + images + egress network check
atrei doctor
atrei serve                  # http://127.0.0.1:8787
```

The wheel bundles the built console and the runtime Dockerfiles, so no git checkout or Node build
is needed.

**Option B — install from source** (Python 3.12+ with [uv](https://docs.astral.sh/uv/), Node.js
20.19+ or 22.12+):

```bash
git clone https://github.com/speed4andy/atrei.git && cd atrei
uv sync --dev
(cd web && npm install && npm run build)
uv run atrei runtime build      # build atrei-worker:local and atrei-gateway:local
uv run atrei runtime status     # Docker + images + egress network check
uv run atrei doctor
uv run atrei serve              # http://127.0.0.1:8787
```

**Option C — prebuilt runtime images (GHCR, linux/amd64 + linux/arm64):**

Instead of building the sandbox images locally, pull the published images and point ATREI at
them (works with either install option above):

```bash
docker pull ghcr.io/speed4andy/atrei/worker:1.0.0
docker pull ghcr.io/speed4andy/atrei/gateway:1.0.0
export ATREI_WORKER_IMAGE=ghcr.io/speed4andy/atrei/worker:1.0.0
export ATREI_GATEWAY_IMAGE=ghcr.io/speed4andy/atrei/gateway:1.0.0
```

`atrei runtime status`, `atrei doctor` and every run then use these images — no `atrei runtime
build` needed. Without these variables ATREI uses the local `atrei-worker:local` /
`atrei-gateway:local` images.

On first start ATREI prints a one-time **setup token** (also stored in `<data_dir>/setup_token`,
mode `0600`). Open the console, enter the token and create the local admin account. Data lives in
`~/.atrei` (override with `ATREI_DATA_DIR`).

**First run in five minutes**

1. Create an engagement with its authorization record and scope, then activate it.
2. On the engagement card click **Start recon**: pick `curl` / `httpx` / `katana` / `dig` / `nmap` /
   `nuclei`, enter an in-scope target and run. Follow tasks, output and egress decisions live.
3. Open **Findings**: review CWE/CVSS metadata, read redacted evidence and verify its integrity,
   triage, generate Czech/English reports or import an OpenAPI spec in the Coverage panel.
4. For the agent: `atrei llm add --name mock --provider mock --model mock-planner`, then start an
   agent run on **Agent** (or `atrei agent start <engagement-id> --goal "..."`). `ASK` steps wait
   for your approval; approved steps run in the same sandbox.

Frontend development with hot reload: `cd web && npm run dev` (proxies `/api` to `127.0.0.1:8787`).

---

## How it works

```mermaid
flowchart LR
  subgraph Local["Local machine (127.0.0.1) · web console + CLI"]
    UI["React console / Typer CLI"] --> API["FastAPI /api/v1"]
    API --> POLICY["Policy engine (code)"]
    API --> DB[("SQLite (default)")]
    API --> AUDIT["Hash-chained audit"]
    AGENT["Agent runtime: planner LLM → reporter LLM"] --> POLICY
    AGENT --> APPROVE["Approval queue (ASK)"]
    API --> RUN["Sandbox runner"]
    RUN --> GW["Per-run egress gateway: DNS + HTTP proxy"]
  end
  RUN -. per-run internal network .-> WORKER["Worker container: curl, dig, nmap, httpx, katana, nuclei, subfinder, tlscheck"]
  WORKER --> GW
  GW --> SCOPE["Scope + resolved-IP validation, DNS pinning, rate limit"]
  SCOPE --> TARGET["Authorized targets only"]
  RUN --> ANALYSIS["Offline analyzers → redacted evidence → findings"]
  ANALYSIS --> DB
  DB --> REPORTS["HTML/JSON reports · SARIF/Markdown/JSON exports"]
```

- **API + services** validate requests, persist state and record security-relevant events in a
  hash-chained audit log (`/api/v1/audit/verify`).
- **Policy engine** (`src/atrei/policy/`) evaluates scope (domains, wildcards, IPs, CIDRs, ports,
  exclusions), engagement status and validity window, metadata/loopback blocking, prohibited
  tools/tags and action classes.
- **Sandbox runtime** (`src/atrei/runtime/`) starts a per-run internal network, a gateway container
  and one short-lived worker per task (non-root, read-only root filesystem, dropped capabilities,
  `no-new-privileges`, memory/CPU/PID limits, `noexec` scratch tmpfs). Workers receive one JSON task
  and use the gateway as their only DNS server and HTTP proxy.
- **Egress gateway** (`src/atrei/gateway/`) re-validates every DNS query, HTTP request and CONNECT
  tunnel in code after resolution, pins connections to validated IPs, refuses non-read-only
  methods/bodies, rate-limits and logs every decision as JSONL (imported into `egress_decisions`).
- **Analyzers** (`src/atrei/services/analyzers.py`) turn completed task output into redacted,
  content-addressed evidence and deduplicated findings with CWE/CVSS.
- **Agent runtime** (`src/atrei/agent/`) wraps the same sandbox: planner LLM → policy verdicts and
  operator approvals → sandboxed steps → reporter LLM summary, with an append-only timeline.

---

## Features

### Safety by default

- **Policy engine in pure Python** (15 ordered fail-closed rules): `ALLOW` / `ASK` / `DENY`,
  deny-by-default scope, exclusions taking precedence, IDN/punycode and IPv4-mapped IPv6
  normalization, metadata/link-local/loopback always blocked, state-changing actions always `ASK`.
- **No lab mode.** ATREI never implements or auto-approves brute force, password spraying, credential
  attacks, account creation or modification, persistence, lateral movement, EDR bypass, cloud role
  abuse or destructive actions.
- **Local-first security**: loopback bind guard, scrypt password hashing, hashed session tokens,
  CSRF double-submit protection, login/setup throttling, strict CSP/security headers, `0600` secret
  files (`setup_token`, `llm.key`), hash-chained audit log.
- **Redaction before storage**: authorization/cookie/API-key headers, bearer/basic tokens, JWTs,
  PEM private keys, URL userinfo and secret query/JSON/`.env` assignments are replaced with
  `[REDACTED]` before hashing evidence.
- **Proof-gated verification**: `verified` only with linked `proof` evidence of the required kind
  (see the evidence table below); the API returns `409` for `verified` without proof.

### Sandboxed recon and safe-active checks

| Tool | What it does | Target | Default class |
| --- | --- | --- | --- |
| `curl` | GET with up to 5 redirects (each hop re-validated), captures headers + body | URL | read-only probe |
| `httpx` | single-thread status/title/redirect fingerprint through the gateway | URL | read-only probe |
| `katana` | bounded crawl, depth 1, no raw bodies, through the gateway | URL | active check (`allow_active_checks`) |
| `nuclei` | bundled non-destructive GET templates (`.env`, `.git/config`, directory listing) | URL | active check |
| `nmap` | TCP connect scan of the engagement's allowed ports via proxychains-ng → gateway CONNECT | IP address | active check |
| `dig` | A lookup through the gateway's scope-enforcing DNS resolver | hostname | read-only probe |
| `subfinder` | passive subdomain lookup; reaches only `ATREI_PASSIVE_SOURCE_HOSTS` (empty by default) | hostname | passive |
| `tlscheck` | TLS handshakes only (no application data): leaf certificate, public trust-store verdict and accepted TLS 1.0-1.3 versions | host, host:port or `https://` URL | active check |

Every run gets: an internal Docker network, a dedicated gateway attached to the shared
`atrei-egress` bridge, JSONL egress logs, hard worker timeouts, cancellation, stale-run recovery
and orphan cleanup at startup. The Docker E2E suite proves a worker has no direct route to the lab
or the internet and that redirects to metadata, loopback or out-of-scope hosts are blocked before
reaching them.

### Evidence, findings and reports

| Source | Evidence kind | Automatic finding | Proof requirement |
| --- | --- | --- | --- |
| `curl` | `http_exchange` | missing CSP/HSTS/X-Frame-Options/X-Content-Type-Options/Referrer-Policy/Permissions-Policy, server banner, cookie flags (CWE + CVSS) | `http_exchange` → verified |
| `nuclei` | `nuclei_match` | bundled template matches with template severity/CWE/CVSS/remediation | `nuclei_match` → verified |
| `nmap` | `port_scan` | open TCP port (informational) | `port_scan` → verified |
| `katana` | `crawl_result` | sensitive path (`.env`, VCS metadata, `.DS_Store`, `phpinfo.php`) | `http_exchange` → needs manual verification unless a same-run curl exchange exists |
| `tlscheck` | `tls_certificate` | expired, not yet valid or soon expiring certificate, self-signed or untrusted chain, host name mismatch, weak key or signature, TLS 1.0/1.1 accepted (CWE + CVSS) | `tls_certificate` → verified |
| `httpx`, `dig`, `subfinder` | `tool_output` | archived only | — |
| OAST callback | `oast_callback` | (operator-linked) blind vulnerability proof | `oast_callback` → verified |

- **Findings**: title, description, remediation, severity, category, asset/parameter, CWE, CVSS
  v3.1 vector with computed base score (or explicit score), validated CVSS v4.0 vector, confidence,
  proof requirement, source tool, timestamps, evidence links, append-only history (`finding_events`)
  and dedupe key unique per engagement.
- **Evidence store**: `<data_dir>/evidence/sha256/<aa>/<sha256>`, atomic writes `0600`,
  `GET /api/v1/evidence/{id}/verify` (and `atrei evidence verify`) recompute SHA-256 and size to
  detect tampering or deletion.
- **Triage**: `false_positive`, `accepted_risk`, `fixed`; `fixed` findings reopen automatically when
  re-observed by a retest run; `false_positive`/`accepted_risk` are never overridden by automation.
- **Reports**: immutable snapshots in Czech or English — printable self-contained HTML (auto-escaped,
  inline CSS, no scripts/external resources) and `atrei.report.v1` JSON under
  `<data_dir>/reports/<engagement_id>/` with SHA-256 of both; downloaded with a sandbox CSP,
  `nosniff` and inline/attachment disposition.

### Agent runtime

```mermaid
flowchart LR
  GOAL["Goal + scope + skills + memory"] --> PLANNER["Planner LLM (JSON plan)"]
  PLANNER --> POLICY["Policy engine (per step)"]
  POLICY -->|ALLOW| QUEUE["Executable steps"]
  POLICY -->|ASK| APPROVAL["Approval queue (pauses run)"]
  POLICY -->|DENY| DENIED["Recorded, never executed"]
  APPROVAL -->|operator approves| QUEUE
  APPROVAL -->|operator denies| DENIED
  QUEUE --> SANDBOX["Sandbox step (internal run)"]
  SANDBOX --> FINDINGS["Evidence + findings + coverage"]
  QUEUE --> REPORTER["Reporter LLM → summary + timeline"]
```

- **LLM profiles**: OpenAI, Anthropic, OpenAI-compatible endpoints (`base_url`), Ollama and an
  offline deterministic **mock** provider. API keys are Fernet-encrypted at rest
  (`<data_dir>/llm.key`, `0600`) and never returned by the API, logs or audit (only
  `has_api_key` + a 4-character hint). The router tries the named profile first and fails over
  through other enabled profiles by priority; unnamed calls rotate round-robin.
- **Policy + approvals**: every step is validated against the sandbox catalog and engagement
  `allowed_tools`, normalized with the runner's target builders and evaluated by the policy engine.
  `ASK` steps pause the run in `awaiting_approval` before any step executes; each approval is
  exact (tool, target, action class, rationale), expires after 24 h / with the engagement window,
  and is audited. Approved `ASK` tasks pass the runtime check only for that exact verdict.
- **Budgets on by default, fail closed**: tokens (12 000), cost USD (1.00 from profile pricing),
  wall clock (600 s), tool calls (8), plan size (8). Exhaustion ends the run as `budget_exhausted`.
- **Execution**: allowed/approved steps run sequentially through the M1 sandbox as short internal
  recon runs (linked via `agent_steps.run_id`), so isolation, gateway, evidence and findings apply.
- **Timeline**: append-only `agent_events` (`run.started`, `llm.called/failed`, `plan.created`,
  `step.*`, `approval.*`, `budget.exhausted`, `run.finished`) is shown in the console and API.
- **Reporter**: the reporter LLM receives statistics and step output wrapped as explicit untrusted
  data; a deterministic fallback summary is used when it fails.

### Coverage ledger, OAST and retest

- **Coverage ledger**: import an OpenAPI 3.x document (JSON/YAML, offline, ≤ 2 MB, ≤ 500
  operations) via the console Coverage panel, `POST /api/v1/engagements/{id}/api-spec` or
  `atrei coverage import`; the ledger merges spec endpoints with paths observed in evidence
  (`http_exchange`, `crawl_result`, `nuclei_match`, path-template matching `/users/{id}` ↔
  `/users/42`) and marks each endpoint `tested` or `gap` with evidence/finding counts, max severity
  and coverage percentage.
- **Safe OAST correlation**: per-engagement random tokens (`atrei oast create` or API), public
  `GET/POST /api/v1/oast/callback/<token>` relay (fixed header subset, 32 KB body cap, redaction,
  CSRF-exempt, unknown `404`, expired `410`, minimal status responses) storing callbacks as
  content-addressed `oast_callback` evidence; proves findings with `proof_requirement:
  "oast_callback"`.
- **Retest**: `POST /api/v1/findings/{id}/retest` (or **Run retest** in the console) schedules a
  scoped sandbox run with the finding's source tool on its asset through the normal policy path;
  manual findings without an adapter are refused (`409`/`422`).

### Skills, memory, notifications and exports

- **Skills pack**: read-only bundled Markdown methodology skills (`web-recon`, `api-review`;
  `GET /api/v1/skills`) selectable per agent run (≤ 5) and rendered into planner prompts as
  methodology hints, never permissions.
- **Engagement memory**: operator notes per engagement (`GET/POST
  /api/v1/engagements/{id}/memories`, `DELETE /api/v1/memories/{id}`) injected into planner
  prompts as data.
- **Webhook notifications**: channels (`/api/v1/notifications/channels`) for
  `approval.requested` and `agent_run.finished`; payloads carry identifiers, statuses and counters
  only — never prompts, tool output or secrets.
- **Exports**: SARIF 2.1.0, Markdown and `atrei.export.v1` JSON via
  `GET /api/v1/engagements/{id}/export?format=sarif|markdown|json` or `atrei report export`.

### Console

The React 19 console (Czech + English, persisted language switch, custom dark teal theme) is served
at `/` when built:

| Page | What it does |
| --- | --- |
| Dashboard | Engagement/audit/policy overview, audit chain status, safety boundaries |
| Engagements | Create and manage authorization records, scope, tools, lifecycle; shortcuts to Recon and Findings |
| Recon runs | Start scoped runs, live task status, cancel, per-task output + parsed results, egress decisions by allow/deny, link to findings |
| Findings | Filters, CWE/CVSS metadata, verification reason, triage + retest, evidence redacted-content viewer with integrity check, history, CS EN reports, Coverage panel with OpenAPI import |
| Agent | LLM profile manager (mock/OpenAI/Anthropic/Ollama/compatible), run form with budgets, run list/detail polling, pending approval cards (approve/deny with note), steps table, reporter summary, timeline, cancel |
| Policy Tester | Evaluate proposed actions against the deterministic engine with rule catalog |
| Audit log | Expandable entries and hash-chain verification |

---

## CLI

```bash
atrei --help
atrei doctor
atrei serve                                  # http://127.0.0.1:8787 + first-run setup token

# policy & diagnostics
atrei policy rules
atrei policy check --tool curl --class read_only_probe --target https://example.com --domain example.com
atrei db upgrade && atrei db info

# runtime & recon runs
atrei runtime build && atrei runtime status
atrei runs start <engagement-id> --tool curl --tool dig --target example.com --wait
atrei runs list --engagement <engagement-id> --json
atrei runs show <run-id> && atrei runs cancel <run-id>

# evidence, findings, reports
atrei findings list --engagement <engagement-id> [--status verified] [--severity high]
atrei findings show <finding-id> --json
atrei findings status <finding-id> --status accepted_risk --note "known risk"
atrei evidence list --engagement <engagement-id> && atrei evidence verify <evidence-id>
atrei report generate <engagement-id> --language cs
atrei report download <report-id> --format html --output report.html
atrei report export <engagement-id> --format sarif --output atrei.sarif

# agent, approvals, coverage, OAST
atrei llm add --name mock --provider mock --model mock-planner
atrei llm add --name primary --provider openai --model gpt-4o-mini --api-key-env OPENAI_API_KEY
atrei agent start <engagement-id> --goal "Map the web surface and check allowed ports"
atrei agent list && atrei agent show <agent-run-id> && atrei agent cancel <agent-run-id>
atrei approvals list --pending
atrei approvals approve <approval-id> --note "approved for this window"
atrei approvals deny <approval-id>
atrei coverage import <engagement-id> --file openapi.yaml && atrei coverage show <engagement-id> --gaps
atrei oast create <engagement-id> --description "Blind SSRF probe" --ttl-hours 24
atrei oast list <engagement-id>
```

`atrei policy check` exits `0` for ALLOW, `2` for ASK/usage errors and `1` for DENY. API keys are
read from environment variables (`--api-key-env`), never from command-line arguments.

---

## Configuration

All settings use the `ATREI_` environment prefix (or a local `.env` file).

| Variable | Default | Purpose |
| --- | --- | --- |
| `ATREI_DATA_DIR` | `~/.atrei` | Data directory (database, evidence, reports, runs, keys) |
| `ATREI_HOST` / `ATREI_PORT` | `127.0.0.1` / `8787` | Bind address (non-loopback refused without `ATREI_ALLOW_NON_LOCAL=true`) |
| `ATREI_DATABASE_URL` | `sqlite:///<data_dir>/atrei.db` | SQLAlchemy URL; SQLite in WAL mode is the bundled and tested store in 1.0 (other backends need their own driver and are outside the 1.0 test matrix) |
| `ATREI_WEB_DIR` | auto-detect `web/dist` | Built console directory |
| `ATREI_WORKER_IMAGE` / `ATREI_GATEWAY_IMAGE` | `atrei-worker:local` / `atrei-gateway:local` | Runtime images built from this repository |
| `ATREI_DOCKER_BIN` / `ATREI_EGRESS_NETWORK` | `docker` / `atrei-egress` | Docker CLI and shared outbound bridge |
| `ATREI_PASSIVE_SOURCE_HOSTS` | empty | Comma-separated public passive sources `subfinder` may reach (e.g. `crt.sh`) |
| `ATREI_RUN_MAX_TASKS` | `25` | Maximum tasks per recon run |
| `ATREI_MAX_EVIDENCE_BYTES` | `1000000` | Evidence blob cap (content truncated above) |
| `ATREI_SESSION_TTL_HOURS` | `168` | Session lifetime |
| `ATREI_LOGIN_MAX_FAILURES` / `ATREI_LOGIN_LOCKOUT_SECONDS` | `5` / `300` | Login/setup throttling |
| `ATREI_ALLOW_NON_LOCAL` | `false` | Allow non-loopback bind (only behind an authenticated TLS reverse proxy) |

Data directory layout: `atrei.db`, `setup_token` (removed after setup), `llm.key` (Fernet key for
LLM API keys, `0600`), `evidence/sha256/...`, `reports/<engagement_id>/...`, `runs/<run_id>/...`.
LLM providers, budgets and notification channels are configured at runtime through the console/API.

---

## Security model

- **Supported deployment**: single operator, local loopback (`127.0.0.1:8787`). Keep the data
  directory (`~/.atrei`, mode `0700`) private; the database, evidence and reports are sensitive.
- **Authorization**: every engagement requires an authorization reference, authorizing person and
  validity window; policy and gateway deny actions outside the scope or window.
- **Key controls**: policy engine in code, per-run network isolation + egress gateway with DNS
  pinning, hardened containers, redacted content-addressed evidence, proof-gated verification,
  HTML-escaping reports with sandbox CSP, encrypted LLM keys, approval queue, fail-closed budgets,
  audited writes, hash-chained audit log, security self-test derived from the threat model.
- **Known limitations**: redaction is best-effort; reports are snapshots; the audit chain is
  tamper-evident, not tamper-proof; the OAST callback relay is public by design (bounded and
  redacted — front it with your own relay/tunnel and keep the API on loopback); Docker daemon
  access is root-equivalent on the host; agent runs execute in the process that started them;
  `sqlmap` safe modes, TLS certificate inspection, read-only MCP integrations and memory/notification
  UI are not part of 1.0 (`tlscheck` was added after it; run `atrei runtime build` to get it into
  the worker image). Release artifacts are unsigned and checksummed.

See [docs/SECURITY.md](docs/SECURITY.md), [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) and
[docs/SECURITY_SELF_TEST.md](docs/SECURITY_SELF_TEST.md).

---

## Testing, self-test and release

```bash
# backend gates
uv run ruff format --check src tests
uv run ruff check src tests
uv run mypy
uv run pytest -o addopts="" -q                 # 475 unit/API/CLI tests (484 collected with Docker E2E)
uv run pytest tests/test_security_selftest.py -q

# Docker end-to-end tests (local lab container, no public internet)
uv run atrei runtime build
ATREI_E2E_DOCKER=1 uv run pytest tests/e2e -o addopts="" -q

# frontend
cd web && npm test && npm run build

# full release: all gates + artifacts + dist/SHA256SUMS
./scripts/release.sh
```

`scripts/release.sh` produces `dist/atrei-1.0.0-py3-none-any.whl`, `dist/atrei-1.0.0.tar.gz`,
`dist/atrei-web-1.0.0.tar.gz` and `dist/SHA256SUMS`.

---

## Roadmap

| Milestone | Scope | Status |
| --- | --- | --- |
| M0 | Foundation, policy engine, local auth, API/CLI/UI skeleton, CI | ✅ |
| M1 | Sandbox runtime, egress gateway, baseline recon | ✅ |
| M2 | Evidence store, findings, proof-gated verification, reports | ✅ |
| M3 | Agent runtime: planner/workers, LLM profiles, budgets, approvals | ✅ |
| M4 | Coverage ledger, OAST correlation, retest workflow | ✅ |
| M5 | Skills pack, engagement memory, notifications, exports | ✅ |
| M6 | Hardening, security self-test, release 1.0.0 | ✅ |
| M7 | GitHub publication, release tag `v1.0.0`, release assets | ✅ |

Post-1.0 candidates: safe read-only `sqlmap` detection modes, OAST UI,
memory/notification console panels, signed releases and SBOM automation.

---

## Documentation

- [Architecture](docs/ARCHITECTURE.md) · [Threat model](docs/THREAT_MODEL.md) · [Security model](docs/SECURITY.md) · [Security self-test](docs/SECURITY_SELF_TEST.md)
- [Roadmap](docs/ROADMAP.md) · [Progress log](docs/PROGRESS.md) · [ADRs (0001–0008)](docs/adr/)
- [Changelog](CHANGELOG.md) · [Contributing](CONTRIBUTING.md) · [Security policy](SECURITY.md)

## License

MIT — see [LICENSE](LICENSE).

Use ATREI only against systems you own or are explicitly authorized in writing to test. You are
responsible for complying with the engagement terms and applicable law.
