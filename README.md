# ATREI

**Safe-by-default autonomous security assessment.** Evidence-first findings, scope enforced in
code and network, sandboxed tooling, and a local-first web console + CLI.

> ATREI 1.0 — safe-by-default autonomous security assessment. Milestones M0–M6 are complete.

## Why ATREI

Autonomous pentest agents are powerful, but most of them put safety in the prompt. ATREI puts
it in the code:

- **Policy engine, not prompt hope.** Every tool call is classified and evaluated before it
  runs: `ALLOW`, `ASK` (human approval) or `DENY`. The LLM proposes, the policy decides.
- **Scope enforced where it matters.** Deny-by-default matching for domains, wildcards, IPs,
  CIDRs and ports, with exclusions taking precedence and metadata/link-local ranges always
  blocked. Sandbox egress is routed through a scope-aware gateway (M1).
- **Evidence-first findings.** A finding is never marked *verified* without a captured
  request/response or equivalent proof. Findings carry CWE/CVSS, dedupe keys and retest status.
- **Deterministic baseline first.** Real scanners do the repeatable work; LLM agents plan and
  fill gaps. Budgets are on by default.
- **Safe-by-default boundaries.** No autonomous brute-force, credential stuffing, account
  creation, persistence, lateral movement, EDR bypass or destructive actions. Ever.
- **Local-first.** One local web console (`127.0.0.1:8787`) plus a CLI, SQLite by default,
  PostgreSQL optional. Model-agnostic: OpenAI, Anthropic, OpenAI-compatible endpoints or Ollama.
- **MIT licensed.** Audit it, extend it, self-host it.

## Status

| Milestone | Scope | Status |
| --- | --- | --- |
| M0 | Foundation, policy engine, local auth, API/CLI/UI skeleton, CI | ✅ |
| M1 | Sandbox runtime, egress gateway, baseline recon | ✅ |
| M2 | Evidence store, findings, verification, reports | ✅ |
| M3 | Agent runtime (planner/workers), LLM profiles, budgets, approvals | ✅ |
| M4 | Web/API coverage ledger, OAST correlation, retest workflow | ✅ |
| M5 | Skills pack, memory, notifications, exports, docs | ✅ |
| M6 | Hardening, security self-test, release 1.0 | 🚧 next |
| M7 | GitHub publication, full English README, release assets | 🚧 next |

Details: [docs/ROADMAP.md](docs/ROADMAP.md) · [docs/PROGRESS.md](docs/PROGRESS.md)

## Quick start (development)

Requirements: Python 3.12+ with [uv](https://docs.astral.sh/uv/), Node.js 20+, and a running
Docker daemon (Docker Desktop, Colima, …) for sandboxed scans.

```bash
git clone <repo> && cd atrei
uv sync --dev
(cd web && npm install && npm run build)
uv run atrei runtime build      # build atrei-worker:local and atrei-gateway:local
uv run atrei runtime status     # Docker + images + egress network check
uv run atrei doctor
uv run atrei serve
```

On first start ATREI prints a one-time **setup token**. Open <http://127.0.0.1:8787>, enter the
token, and create the local admin account. Session data lives in `~/.atrei` (override with
`ATREI_DATA_DIR`).

Frontend (dev with hot reload):

```bash
cd web
npm install
npm run build     # required once for `atrei serve` to serve the console
npm run dev       # http://127.0.0.1:5173, proxies /api to 127.0.0.1:8787
```

## CLI

```bash
atrei --help
atrei doctor
atrei serve                                  # http://127.0.0.1:8787 + first-run setup token
atrei policy rules
atrei policy check --tool curl --class read_only_probe \
  --target https://example.com --domain example.com
atrei policy check --shell "rm -rf /"        # DENY, exit code 1
atrei db upgrade
atrei db info

atrei runtime build                         # build worker + gateway images (first build takes a while)
atrei runtime status                        # Docker daemon, images, egress network
atrei runtime prepare                       # create the shared atrei-egress network
atrei runs list --engagement <id>           # recent runs
atrei runs start <engagement-id> \
  --tool curl --tool dig --target example.com --wait
atrei runs show <run-id> --json
atrei runs cancel <run-id>

atrei findings list --engagement <id>       # evidence-backed findings (filter --status/--severity)
atrei findings show <finding-id>            # detail with evidence links and history
atrei findings status <finding-id> --status accepted_risk --note "known risk"
atrei evidence list --engagement <id>       # stored, redacted evidence metadata
atrei evidence verify <evidence-id>         # recompute SHA-256 and size of the stored blob
atrei report generate <engagement-id> --language cs
atrei report list --engagement <id>
atrei report download <report-id> --format html --output report.html

atrei llm add --name mock --provider mock --model mock-planner      # offline demo profile
atrei llm add --name primary --provider openai --model gpt-4o-mini \
  --api-key-env OPENAI_API_KEY --priority 10                      # key read from env, encrypted
atrei llm list
atrei agent start <engagement-id> --goal "Map the web surface and check allowed ports"
atrei agent show <agent-run-id>
atrei approvals list --pending
atrei approvals approve <approval-id> --note "approved for this window"
atrei approvals deny <approval-id>
atrei agent cancel <agent-run-id>

atrei coverage import <engagement-id> --file openapi.yaml
atrei coverage show <engagement-id> [--gaps] [--json]
atrei oast create <engagement-id> --description "Blind SSRF probe" --ttl-hours 24
atrei oast list <engagement-id>

atrei report export <engagement-id> --format sarif --output atrei.sarif
atrei report export <engagement-id> --format markdown
```

`atrei policy check` exits `0` for ALLOW, `2` for ASK (and usage errors), `1` for DENY. Add
`--json` for machine-readable output. Active checks need `--active-checks`, otherwise they return
ASK.

## Sandboxed recon (M1)

A recon run is created for an **active** engagement (API `POST /api/v1/runs`, CLI
`atrei runs start`, or **Recon runs** in the console). ATREI validates the requested tools and
targets, plans one task per `(tool, target)`, evaluates every task with the policy engine, and
executes the tasks in throw-away Docker containers.

Tools in the M1 baseline pack (all read-only / safe-active, never brute-force or fuzzing):

| Tool | What it does | Target | Default class |
| --- | --- | --- | --- |
| `curl` | GET with up to 5 redirects, captures headers + body | URL | read-only probe |
| `dig` | A lookup through the gateway resolver | hostname | read-only probe |
| `nmap` | TCP connect scan of the engagement's allowed ports only | IP address | active check (needs `allow_active_checks`) |
| `httpx` | single-thread status/title/redirect fingerprint | URL | read-only probe |
| `katana` | bounded crawl, depth 1, no raw bodies | URL | active check (needs `allow_active_checks`) |
| `nuclei` | bundled non-destructive GET templates (`.env`, `.git/config`, directory listing, `phpinfo.php`) through the gateway proxy | URL | active check (needs `allow_active_checks`) |
| `subfinder` | passive subdomain lookup (only if `ATREI_PASSIVE_SOURCE_HOSTS` is configured) | hostname | passive |

Network isolation is enforced in layers, independent of the tools:

- every run gets its own `--internal` Docker network; workers have no route off it,
- the only way out is the per-run **egress gateway** container, which is the worker's DNS server
  and HTTP proxy, and the only container attached to the shared `atrei-egress` bridge,
- the gateway re-checks every DNS query, HTTP request and CONNECT tunnel in code: active
  engagement and validity window, domain/port scope, exclusions, DNS resolution and resolved-IP
  validation (metadata, link-local and loopback always blocked; private IPs only when covered by
  an in-scope CIDR), then pins the connection to the validated IP,
- only read-only HTTP methods (no request bodies) and byte/time-capped CONNECT tunnels are
  forwarded; redirects are validated hop by hop,
- a shared token bucket enforces the engagement's `rate_limit_rps`,
- every allow/deny decision is logged and shown per run (`GET /api/v1/runs/{id}/egress`, console
  egress table).

Containers run as non-root with a read-only root filesystem, all capabilities dropped,
`no-new-privileges`, memory/CPU/PID limits and a small `noexec` scratch tmpfs. Task stdout/stderr
and parsed summaries are stored under `<data_dir>/runs/<run_id>/` and exposed by the API and the
console. Runs can be cancelled at any time; interrupted runs are finalized and cleaned up at the
next start.

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), [docs/SECURITY.md](docs/SECURITY.md) and
[ADR 0004](docs/adr/0004-sandbox-egress-gateway.md) for details.

## Evidence, findings and reports (M2)

Completed sandbox tasks are analyzed automatically into **evidence** and **findings**:

- **Evidence store** — every artefact is redacted first (authorization/cookie/API-key headers,
  bearer/basic tokens, JWTs, private keys, secret query/JSON/`.env` values), then stored
  content-addressed under `<data_dir>/evidence/sha256/...` with mode `0600`. The SHA-256 of the
  stored blob can be re-verified at any time to detect tampering or deletion.
- **Findings** — title, description, remediation, severity, category, asset/parameter, CWE,
  CVSS v3.1 vector with computed base score (or explicit score), CVSS v4.0 vector, confidence,
  proof requirement, source tool and timestamps. Findings deduplicate by engagement/category/
  asset/parameter/key; a re-observation updates `last_seen_at`, attaches new evidence and never
  overrides an operator's triage (`false_positive`, `accepted_risk`, `fixed`).
- **Proof-gated verification** — a finding becomes `verified` only when linked `proof` evidence
  has the kind its `proof_requirement` demands:

  | Source | Evidence kind | Automatic finding | Proof requirement |
  | --- | --- | --- | --- |
  | `curl` | `http_exchange` | missing CSP/HSTS/X-Frame-Options/X-Content-Type-Options/Referrer-Policy/Permissions-Policy, server banner, cookie flags (CWE + CVSS) | `http_exchange` → verified |
  | `nuclei` | `nuclei_match` | bundled template matches with template severity/CWE/CVSS/remediation | `nuclei_match` → verified |
  | `nmap` | `port_scan` | open TCP port (informational) | `port_scan` → verified |
  | `katana` | `crawl_result` | sensitive path (`.env`, VCS metadata, `.DS_Store`, `phpinfo.php`) | `http_exchange` → stays `needs_manual_verification` unless a same-run `curl` exchange for that URL exists |
  | `httpx`, `dig`, `subfinder` | `tool_output` | archived only | — |

  Supporting-only evidence yields `needs_manual_verification`; no evidence yields `open`. The API
  rejects marking a finding `verified` without proof evidence (`409`), and every change is
  recorded in the finding history (`created`, `evidence_linked`, `verified`, `status_changed`,
  `reobserved`) and in the hash-chained audit log.
- **Safe nuclei pack** — the worker image bundles three small read-only templates authored in this
  repository; nuclei runs with `-pt http -ni -duc -c 1 -retries 0` through the gateway proxy. No
  community templates, fuzzing, headless mode or OAST are used.
- **Reports** — immutable snapshots in Czech or English, stored as printable self-contained HTML
  (auto-escaped, inline CSS, no scripts or external assets) and `atrei.report.v1` JSON under
  `<data_dir>/reports/<engagement_id>/` with SHA-256 of both. The download endpoint serves HTML
  with a sandbox CSP and `nosniff`; `?download=true` switches `Content-Disposition` to attachment.
- **Console** — **Findings** page (engagement/status/severity filters, detail with CWE/CVSS,
  verification reason, triage with note, evidence redacted-content viewer with integrity check,
  history, report generation and download links). Run detail shows evidence/new-finding counts and
  links to the findings page.

See [ADR 0005](docs/adr/0005-evidence-findings-reports.md) for design details and limitations
(redaction is best effort, reports are snapshots; `sqlmap`/TLS checks are deferred beyond 1.0).

## Coverage ledger, OAST and retest (M4)

- **Coverage ledger** — import an OpenAPI 3.x document (JSON/YAML) via the console, API
  (`POST /api/v1/engagements/{id}/api-spec`) or `atrei coverage import <engagement> --file spec.yaml`.
  ATREI parses it offline and merges its operations with paths observed in captured evidence
  (`http_exchange`, `crawl_result`, `nuclei_match`), matching `/users/{id}` templates against real
  paths. `GET /api/v1/engagements/{id}/coverage` / `atrei coverage show` / the **Coverage** panel on
  the Findings page show each endpoint as `tested` or `gap` with evidence count, findings, max
  severity and overall coverage percentage. Crawl-only discoveries are listed as observed gaps
  until an HTTP exchange, nuclei match or finding covers them.
- **Safe OAST correlation** — create per-engagement tokens (`atrei oast create` or
  `POST /api/v1/engagements/{id}/oast-tokens`), plant them in payloads, and forward callbacks to the
  public relay endpoint `/api/v1/oast/callback/<token>` (GET or POST). Callbacks are bounded
  (fixed header subset, 32 KB body cap), redacted and stored as content-addressed
  `oast_callback` evidence with SHA-256 verification; unknown tokens get `404`, expired tokens
  `410`. An `oast_callback` finding is `verified` only when that evidence is linked as proof.
  ATREI never sends callbacks itself; the API stays loopback-only (use your own relay/tunnel if a
  target needs an internet-reachable listener).
- **Retest workflow** — `POST /api/v1/findings/{id}/retest` (or **Run retest** in the console)
  schedules a scoped sandbox run with the finding's source tool on its asset through the normal
  policy path (`created_by=retest:<actor>`, audited). Findings without an automatic adapter are
  refused (`409`/`422`) and must be retested manually. When a retest re-observes a finding marked
  `fixed`, it reopens automatically and its status is re-derived from the merged evidence;
  `false_positive` and `accepted_risk` are never overridden by automation.

See [ADR 0007](docs/adr/0007-coverage-oast-retest.md) for details and limitations.

## Agent runtime (M3)

The agent turns a goal into an executed, evidence-backed assessment while keeping every
security decision deterministic:

```
goal ──► planner LLM ──► JSON steps ──► policy engine (ALLOW / ASK / DENY)
                                              │
                 ┌────────────────────────────┼──────────────────────────┐
                 ▼                            ▼                          ▼
            ALLOW: queued              ASK: approval queue          DENY: recorded,
                 │                     (run waits for operator)     never executed
                 └──────────────► sandboxed step (M1 runtime + M2 analyzers)
                                              │
                                              ▼
                                 reporter LLM ──► summary + statistics
```

- **LLM proposes, code decides.** The planner can only propose steps from the fixed sandbox tool
  catalog; targets are normalized with the same builders the runner uses and every step is
  evaluated by the deterministic policy engine. `DENY` steps are stored in the plan and never
  executed. `ASK` steps (e.g. active checks when the engagement does not allow them) pause the run
  in `awaiting_approval` before anything runs until an operator approves or denies each one; the
  decision is audited and recorded in the timeline. Approved tasks pass the runtime policy check
  only for that exact `ASK` verdict — never for `DENY`.
- **Sandboxed execution.** Allowed and approved steps execute one by one in the existing M1
  sandbox (per-run internal network, hardened worker, egress gateway) as short internal recon
  runs, so network isolation, rate limits, evidence, findings and audit apply unchanged. The step
  table links the planned step to its executed sandbox run (`agent_steps.run_id`).
- **Budgets on by default, fail closed.** Tokens, cost (USD from profile pricing), wall-clock time,
  tool calls and plan size are checked before and after every LLM call and before every step.
  Exhaustion ends the run as `budget_exhausted` with the reason. Defaults: 12 000 tokens, $1.00,
  600 s, 8 tool calls, 8 steps.
- **LLM profiles with failover and rotation.** Providers: OpenAI, Anthropic, Ollama,
  OpenAI-compatible endpoints (`base_url`) and a deterministic offline **mock** provider. Profile
  API keys are encrypted at rest (Fernet, local key at `<data_dir>/llm.key`, mode `0600`) and never
  returned by the API, logs or audit. The router tries the named profile first and fails over
  through the other enabled profiles by priority; without a named profile the start profile
  rotates round-robin. Every attempt is recorded in the run timeline without secrets.
- **Reporter and timeline.** The reporter LLM receives statistics and step results; tool output is
  wrapped as explicitly untrusted data. If the reporter call fails, a deterministic fallback
  summary is produced. The run timeline (`agent_events`) records plan creation, LLM calls/failures,
  step lifecycle, approval decisions, budget exhaustion, cancellation and completion.
- **Console and CLI.** The **Agent** page manages LLM profiles, starts runs with budgets, shows
  usage vs. budget, pending approval cards with approve/deny and note, step table, reporter summary
  and timeline, and supports cancel. CLI: `atrei llm list|add|remove`, `atrei agent
  start|list|show|cancel`, `atrei approvals list|approve|deny` (API keys via `--api-key-env`,
  never as command-line arguments). `POST /api/v1/agent-runs`, `GET /api/v1/agent-runs/{id}`,
  `POST /api/v1/agent-runs/{id}/cancel`, `GET /api/v1/approvals`,
  `POST /api/v1/approvals/{id}/decision`, `/api/v1/llm/profiles` back the UI and CLI.

See [ADR 0006](docs/adr/0006-agent-runtime-goals-plan-policy-approvals.md) for the full workflow
and trade-offs. The mock provider makes the loop runnable offline; in the Docker E2E suite it
plans a `curl` probe and a safe `nmap` step against the local lab, waits for operator approval
when active checks are not allowed by the engagement, and produces verified findings.

## Skills, memory, notifications and exports (M5)

- **Skills pack** — versioned methodology notes shipped with ATREI (`GET /api/v1/skills`:
  `web-recon`, `api-review`). Select up to five skills when starting an agent run
  (`"skills": ["web-recon"]`); they are rendered into the planner prompt as hints, never as
  permissions.
- **Engagement memory** — operator notes per engagement
  (`GET/POST /api/v1/engagements/{id}/memories`, `DELETE /api/v1/memories/{id}`; title, content,
  `pinned`). Pinned/recent notes are included in planner prompts as data, never in reporter
  prompts; writes are audited.
- **Webhook notifications** — configure channels with `POST /api/v1/notifications/channels`
  (`name`, http/https `url` without credentials, `events` from `approval.requested` /
  `agent_run.finished`, `enabled`). When an agent run pauses for approval or finishes, ATREI POSTs
  a fixed safe envelope `{source, event, ts, data}` (identifiers, statuses and counters only — no
  prompts, tool output or secrets) with a 5 s timeout and best-effort delivery.
- **Exports** — `GET /api/v1/engagements/{id}/export?format=sarif|markdown|json` or
  `atrei report export <engagement-id> --format sarif --output atrei.sarif`: SARIF 2.1.0 for
  CI/code scanning (CWE rules, severity levels, asset locations, fingerprints, verification
  properties), Markdown summary with per-finding sections and evidence metadata, and structured
  `atrei.export.v1` JSON. Exports are generated on demand and audited.

See [ADR 0008](docs/adr/0008-skills-memory-notifications-exports.md). Read-only MCP integrations
are intentionally not part of 1.0; the API/CLI, exports and webhooks cover integration needs.

### Docker end-to-end tests

```bash
uv run atrei runtime build
ATREI_E2E_DOCKER=1 uv run pytest tests/e2e -o addopts="" -q
```

They start a local lab container (`atrei-e2e-lab-*`) on `atrei-egress`, run curl/httpx/katana/dig/
nmap/nuclei against it, prove that redirects to metadata, loopback and out-of-scope hosts are
blocked before reaching the destination, that a running run can be cancelled, that a container on
the run's internal network has no direct route to the lab or the internet, and that a nuclei
match becomes a verified CWE/CVSS finding with redacted evidence, triaged and exported into
Czech/English HTML + JSON reports.

## Security self-test and release (M6)

- **Self-test**: `uv run pytest tests/test_security_selftest.py -q` runs the threat-model-derived
  regression suite (scope/metadata bypass, gateway loopback blocking, prompt-injected planner
  steps, untrusted-output handling, report escaping, evidence and audit tamper detection, OAST
  redaction, bind guard, CSRF). The mapping of controls to tests is in
  [docs/SECURITY_SELF_TEST.md](docs/SECURITY_SELF_TEST.md).
- **Release build**: `./scripts/release.sh` runs all gates (ruff, mypy, pytest, security self-test,
  web tests + build) and writes `dist/atrei-1.0.0-py3-none-any.whl`, `dist/atrei-1.0.0.tar.gz`,
  `dist/atrei-web-1.0.0.tar.gz` and `dist/SHA256SUMS`.
- **Version 1.0.0.** Artifacts are unsigned and checksummed; verify `SHA256SUMS` after download.
  SBOM generation and dependency scanning are recommended in your own CI before redistribution.

## Safety boundaries (non-negotiable)

ATREI intentionally does **not** implement autonomous credential attacks (brute-force, password
spraying, reset-flow abuse), account creation or modification, persistence, lateral movement,
EDR evasion, cloud role manipulation, or destructive actions. Vulnerabilities whose proof would
require an invasive action stay in *needs manual verification* and are never marked `verified`
automatically.

Use ATREI only against systems you own or are explicitly authorized in writing to test.

## Documentation

- [Architecture](docs/ARCHITECTURE.md)
- [Threat model](docs/THREAT_MODEL.md)
- [Security model](docs/SECURITY.md)
- [Roadmap](docs/ROADMAP.md)
- [Progress log](docs/PROGRESS.md)
- [ADRs](docs/adr/)
- [Changelog](CHANGELOG.md) · [Contributing](CONTRIBUTING.md) · [Security policy](SECURITY.md)

## License

MIT — see [LICENSE](LICENSE).
