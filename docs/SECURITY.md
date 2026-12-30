# Security model and operations

This document explains how to run ATREI safely and what to do when something looks wrong. See
[THREAT_MODEL.md](THREAT_MODEL.md) for assets, adversaries and control rationale.

## Supported deployment (M0–M6)

- **Single operator, local machine.** Run `atrei serve` on loopback (`127.0.0.1:8787` by default)
  and open the console in a local browser.
- **No lab/unsafe mode.** ATREI does not ship a mode to disable its safety boundaries. Prohibited
  tools, tags and actions are denied in code; state-changing actions always require explicit
  human approval; active checks need an explicit engagement permission.
- **Non-loopback bind is refused** unless `ATREI_ALLOW_NON_LOCAL=true` is set. If you set it,
  you must put an authenticating TLS reverse proxy in front and restrict access; session cookies
  are marked `Secure` when the request scheme is HTTPS. For normal use, do not set it.
- **Disk protection.** Keep the data directory private (`~/.atrei`, created with mode `0700`).
  The database and evidence may contain sensitive engagement data.

## Sandbox runtime and egress gateway (M1)

Runs (`POST /api/v1/runs`, `atrei runs start`, or the **Recon runs** console page) execute inside
Docker containers orchestrated by the local ATREI server:

- **Build the images from this repository.** `atrei runtime build` (or `scripts/build-images.sh`)
  builds `atrei-worker:local` from `docker/worker/Dockerfile` and `atrei-gateway:local` from
  `docker/gateway/Dockerfile`. Do not use images from untrusted third parties; if you override
  `ATREI_WORKER_IMAGE` / `ATREI_GATEWAY_IMAGE`, treat them as code you trust.
- **No external route from workers.** Each run creates an `--internal` Docker network. Worker
  containers are attached only to that network, with the run's gateway as their DNS server. The
  gateway is attached to the shared `atrei-egress` bridge (created automatically) and is the only
  container with outbound connectivity.
- **Hardened containers.** Worker and gateway containers run as UID/GID `10001:10001`, with a
  read-only root filesystem, `--cap-drop ALL`, `no-new-privileges`, memory/CPU/PID limits and a
  small `noexec` scratch tmpfs. No host paths other than the run's own directory (gateway config
  read-only, egress log directory, task output files) are mounted, and the Docker socket is never
  mounted into a worker or gateway.
- **Scope enforced at the edge.** The gateway re-checks every DNS query, HTTP request and CONNECT
  tunnel: engagement status and validity window, domain/port allowlist, exclusions, DNS
  resolution and resolved-IP validation. Metadata/link-local networks, loopback and cloud metadata
  hostnames are always blocked (even if an engagement tries to list them); private resolved IPs
  are allowed only when covered by an in-scope IP range. Connections are pinned to the validated
  address to prevent DNS rebinding. Every decision is appended to
  `<data_dir>/runs/<run_id>/gateway/egress.jsonl` and imported into the run's egress log, visible
  in the console and via `GET /api/v1/runs/{id}/egress`.
- **Read-only egress only.** The gateway forwards only `GET`, `HEAD` and `OPTIONS` requests without
  request bodies (plain HTTP), or opaque `CONNECT` tunnels for HTTPS and scanner TCP connects.
  There is no generic TCP relay outside `CONNECT`, no upload, no arbitrary method passthrough.
  `POST`/`PUT`/`PATCH`/`DELETE` are refused with `403`.
- **Rate limits and caps.** A shared token bucket enforces the engagement's `rate_limit_rps`
  (returning `429`/`REFUSED`). Response sizes, tunnel bytes, idle time and request timeouts are
  capped in the gateway; task output is capped in the worker (2 MB) and in the API.
- **Passive recon sources are opt-in.** `subfinder` only reaches hosts listed in
  `ATREI_PASSIVE_SOURCE_HOSTS` (comma-separated public services such as `crt.sh`), on ports 80/443
  and only if DNS resolution returns public global addresses. By default the list is empty and
  `subfinder` produces no egress.
- **Lifecycle safety.** Cancelling a run marks it, force-removes its containers and finalizes it
  as `cancelled`. On startup, runs left `queued`/`running` by a previous server process are marked
  `failed`, their egress log is imported, and orphaned containers/networks with ATREI labels are
  removed. A failed gateway health check fails the run before any worker starts.
- **Docker access is privileged.** The Docker daemon can start arbitrary containers; anyone who
  can talk to it (e.g. members of the `docker` group) already has root-equivalent control of the
  machine. Keep the Docker socket private to your OS account and run ATREI as that account.
- **Run artifacts.** `<data_dir>/runs/<run_id>/` contains `gateway.json` (scope/validity for the
  gateway), the gateway's `egress.jsonl` and the task `stdout/stderr` files. They can contain
  target data and IP addresses; protect `<data_dir>` like the database.
- **E2E lab tests.** `ATREI_E2E_DOCKER=1 uv run pytest tests/e2e` starts a local lab container on
  `atrei-egress` with the name prefix `atrei-e2e-lab-` and removes it afterwards; it never sends
  traffic to the public internet.

## Evidence, findings and reports (M2)

- **Evidence is redacted before it is stored.** Every captured tool output passes through
  deterministic redaction rules (`src/atrei/redaction.py`): `Authorization`/`Proxy-Authorization`,
  `Cookie`/`Set-Cookie`, API-key/session headers, bearer/basic tokens, JWTs, PEM private keys, URL
  userinfo, secret-named query/form/JSON fields and `.env`-style assignments are replaced with
  `[REDACTED]`. The rule labels that fired are stored with the evidence (`redactions`). Redaction
  is best effort and pattern-based: treat `<data_dir>/evidence` and generated reports as
  sensitive data with the same care as the database.
- **Content-addressed, tamper-evident storage.** Evidence blobs live under
  `<data_dir>/evidence/sha256/<aa>/<sha256>` (atomic writes, files `0600`, directories `0700`). The
  SHA-256 and size describe the stored *redacted* content; `GET /api/v1/evidence/{id}/verify` and
  `atrei evidence verify <id>` recompute them and fail if the blob was modified or removed. API
  responses never expose the internal storage path.
- **Verification rule is enforced in code.** A finding can be `verified` only when a linked
  `proof` evidence has the kind required by `proof_requirement` (e.g. `http_exchange` for
  header/cookie findings, `nuclei_match` for nuclei findings, `port_scan` for open ports). Linking
  only supporting evidence yields `needs_manual_verification`; no evidence yields `open`. The API
  refuses `POST /findings/{id}/status {"status": "verified"}` with `409` without proof evidence.
  Operator triage (`false_positive`, `accepted_risk`, `fixed`) is never overwritten by later runs.
- **Limited, safe automatic analysis.** The analyzers work offline on captured output (no extra
  traffic): HTTP header/cookie checks, open-port exposure, sensitive crawl paths, matches from
  the bundled nuclei templates and TLS certificate/protocol problems seen by `tlscheck`. The
  nuclei template directory is fixed in the worker image (`/opt/atrei/nuclei-templates`, three
  read-only GET templates authored in this repository); nuclei runs with
  `-pt http -ni -duc -c 1 -retries 0` through the gateway proxy. There is no arbitrary template
  upload, no fuzzing, no interactsh/OAST and no headless mode.
- **Reports are snapshots, safely rendered.** Reports are generated from current findings into
  self-contained HTML (inline CSS only, no scripts, no external resources, Jinja2 auto-escaping)
  and a JSON document (`atrei.report.v1`), stored under `<data_dir>/reports/<engagement_id>/`
  with mode `0600`; both files' SHA-256 are recorded in the `reports` row. The download endpoint
  serves HTML with `Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline';
  img-src data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'` plus `nosniff`, and
  uses `Content-Disposition: inline` for viewing or `attachment` for downloads.
- **Manual evidence** (`POST /api/v1/evidence`, `kind: manual_note` and other kinds) is redacted
  the same way; prefer attaching an excerpt over pasting full credentials.

## LLM profiles and agent runtime (M3)

- **Keys encrypted at rest, never returned.** LLM API keys are encrypted with Fernet using a local
  32-byte key stored in `<data_dir>/llm.key` (mode `0600`, created on first use). The API returns
  only `has_api_key` and a 4-character hint; keys never appear in responses, error messages, run
  timelines, audit details or logs, and the CLI reads them from an environment variable
  (`atrei llm add --api-key-env NAME`), not from command-line arguments. Protect `<data_dir>`: the
  encryption key lives next to the database.
- **The LLM proposes; deterministic code decides.** Planner output is parsed defensively and every
  proposed step is limited to the sandbox tool catalog + engagement `allowed_tools`, normalized by
  the runner's own target builders and evaluated by the policy engine. `DENY` steps are recorded
  and never executed. `ASK` steps pause the run (`awaiting_approval`) before any step executes and
  require an explicit operator decision per step; approvals expire after 24 h or with the
  engagement validity window. An approved task may pass the runtime policy check only for that
  exact `ASK` verdict — never for `DENY` or out-of-scope/expired engagements.
- **Approvals are exact and audited.** Each approval records tool, target, action class, rationale,
  requester run/step, expiry, decider, timestamp and note; decisions are written to the run timeline
  and the hash-chained audit log (`approval.approved` / `approval.denied`). Decided, expired or
  finished-run approvals cannot be changed (`409`).
- **Sandboxed execution.** Approved/allowed steps run through the M1 runner (per-run internal
  network, hardened worker, egress gateway, rate limits) and M2 analyzers; the agent gets no
  capability beyond the existing catalog. Every step links to its internal run and task.
- **Budgets fail closed.** Tokens, cost (USD based on the operator-supplied per-1k prices), wall
  clock, tool calls and plan size are enforced before and after every LLM call and before every
  step. Defaults: 12 000 tokens, $1.00, 600 s, 8 tool calls, 8 steps. Exhaustion ends the run as
  `budget_exhausted` and nothing further is executed.
- **Prompt injection.** Target output passed to the reporter is wrapped as explicitly untrusted
  data; regardless of what the model says, the policy engine, approval queue, sandbox and gateway
  enforce the boundaries. The planner never receives raw tool output (only the goal, scope and
  catalog), so target content cannot steer the plan.
- **Provider failover.** Enabled profiles are tried in priority order (named profile first), then
  the remaining enabled profiles; every attempt is recorded in the timeline without secrets.
  Provider errors are sanitized (bounded message, no key material).
- **No LLM profile needed for core safety:** without any enabled profile, agent runs are refused
  with `422`; the deterministic policy engine and manual sandbox runs keep working.

## Coverage ledger, OAST relay and retest (M4)

- **OpenAPI import is offline and bounded.** Specs are parsed locally (JSON/YAML, ≤ 2 MB, ≤ 500
  operations) with `yaml.safe_load`; the server never fetches URLs from a spec. Only method, path,
  operation id, summary, parameter names and an auth flag are stored — never sample secrets or
  examples from the document. Import is audited (`coverage.spec_imported`).
- **OAST relay is public by design and input-only.** `/api/v1/oast/callback/<token>` requires no
  session (and is CSRF-exempt so callbacks carrying cookies still work), therefore it accepts only
  a bounded amount of untrusted data: a fixed header subset (user-agent, referer, content-type,
  host, x-forwarded-for, x-real-ip, cf-connecting-ip) with capped values, query/path/body (≤ 32 KB),
  remote IP, method and timestamp. Unknown tokens get `404`, expired tokens `410`; the response is
  only `{"status": ...}` and never exposes evidence ids or token metadata. Everything is written
  as redacted content-addressed `oast_callback` evidence; callback history per token is capped at
  25 entries. Tokens are random (80 bits of entropy) and scoped to one engagement; creation is
  audited. Keep the API on loopback: if a target needs an internet-reachable listener, put your
  own relay/tunnel in front of the callback URL and rate-limit it there.
- **Retest stays inside the sandbox policy.** A retest schedules a normal recon run through
  planning/policy (active engagement and validity window, allowed tools, scope, rate limit); it
  cannot bypass `ASK`/`DENY` rules. Findings without a sandbox source tool are refused (`409`), and
  runtime preflight blocks retests when Docker/images are unavailable (`503`). Retest requests are
  audited (`finding.retest_requested`); re-observation reopens only `fixed` findings — operator
  triage `false_positive` and `accepted_risk` are never overridden.

## Skills, memory, notifications and exports (M5)

- **Prompt inputs stay data.** Selected skills and engagement memory are operator-controlled
  context with explicit "not permissions" headings; they cannot alter policy, approvals, budgets
  or the sandbox catalog. Memory notes are validated (length/title) and never contain secrets by
  policy; they are not sent to reporter prompts or third parties.
- **Webhooks are explicit and safe by payload.** Notification URLs are operator-configured
  http/https endpoints without embedded credentials; the outbound POST happens only for enabled
  channels subscribed to the event, with a 5 s timeout and a fixed envelope
  `{source, event, ts, data}` containing identifiers, statuses and counters only — never goal
  text, prompts, tool output, evidence content, URLs of targets or secrets. Delivery failures are
  ignored and never affect a run. Channel changes are audited. Because the URL is operator chosen,
  it is an intentional outbound call; do not point it at untrusted endpoints.
- **Exports are read-only downloads.** `GET /api/v1/engagements/{id}/export` requires
  authentication, returns an attachment with `nosniff`, and supports only SARIF/Markdown/JSON
  generated from stored findings; access is audited (`findings.exported`). Export content is
  derived from the same auto-escaped/markdown-safe fields as reports; Markdown code spans are used
  for asset/CWE values. JSON/SARIF contain no evidence excerpts or secrets.
- **OpenAPI/Markdown/YAML inputs**: skill files are bundled and read-only; OpenAPI import bounds
  (2 MB, 500 endpoints) apply as in M4.

## Security self-test (M6)

`tests/test_security_selftest.py` exercises the threat-model controls end to end at the layer
where they are enforced (policy scope/metadata bypass attempts, gateway loopback/metadata
blocking, prompt-injected planner steps being denied without execution, reporter untrusted-data
wrapping, report escaping, evidence and audit tamper detection, OAST callback redaction, bind
guard, CSRF). `docs/SECURITY_SELF_TEST.md` maps each control to the test that covers it. Run it
with `uv run pytest tests/test_security_selftest.py -q`; release builds via `scripts/release.sh`
run it together with all other gates.

## Authorization requirement

Every engagement must reference an authorization record (`authorization_ref`), the authorizing
person (`authorized_by`) and a validity window. This is a speed bump, not a legal shield: only
test systems you own or have explicit written permission to test. ATREI enforces the scope and
window in code, but the operator remains responsible for the engagement terms and rules of
engagement.

## First-run setup token

- On first start `atrei serve` generates a random one-time token, prints it, and writes it to
  `<data_dir>/setup_token` (mode `0600`).
- Use it once in the web console to create the admin account. The file and in-memory hash are
  removed after successful setup; the file is also removed on restart once an account exists.
- Setup attempts and logins are rate limited. After `ATREI_LOGIN_MAX_FAILURES` (default 5)
  failures, requests get HTTP 429 with `Retry-After` for `ATREI_LOGIN_LOCKOUT_SECONDS` (default
  300). If you lose the setup token before finishing setup, stop the server and delete
  `<data_dir>/setup_token` (and restart) to generate a new one while no account exists.
- Lost admin password (no recovery flow in M0): since ATREI is local-first, stop the server,
  remove the admin user/sessions from the database (or start from a fresh data directory) and
  run first-run setup again. There is intentionally no email reset or remote recovery.

## Authentication and session details

| Aspect | Implementation |
| --- | --- |
| Password storage | `scrypt` with random salt per hash, parameters stored with the hash |
| Password policy | ≥ 12 characters, ≥ 5 distinct characters |
| Session token | 32 random bytes (URL-safe), stored only as SHA-256 hash; expiry enforced server-side |
| Session cookie | `atrei_session`, `HttpOnly`, `SameSite=Strict`, `Secure` over HTTPS, `Path=/` |
| CSRF cookie | `atrei_csrf` readable by the console, must match `X-CSRF-Token` header on writes |
| Logout | Deletes the session row and clears cookies |
| Login errors | Generic `Invalid username or password`; dummy hash verification for unknown users |

## Audit log

Every security-relevant event (setup, login success/failure, logout, engagement lifecycle,
policy checks, run created/started/finished/cancel-requested, manual evidence creation, manual
finding creation/merge, evidence attachment, finding triage/verification, report generation,
LLM profile changes, agent run creation/cancel requests, approval decisions and agent run
start/finish, memory notes, notification channels, exports) is appended to a hash-chained audit
log. Automatic findings additionally keep a per-finding
append-only history (`finding_events`) with actor and note. Each entry stores the previous entry hash
and its own SHA-256 over canonical JSON. Editing, deleting or reordering rows breaks the chain and
`/api/v1/audit/verify` (and the console’s Audit page) reports the first invalid entry. The audit
log never stores passwords, session tokens or API keys. It contains client IPs and usernames.

Known limitation: the audit chain is tamper-evident, not tamper-proof. An attacker with write
access to the database file can delete the entire log or recompute the whole chain. Protect the
data directory; M6 adds signed releases and deeper integrity hardening.

## Safe-by-default boundaries

ATREI never implements or auto-approves:

- brute-force, password spraying, credential stuffing or hash cracking;
- creating, modifying or resetting accounts, or account takeover flows;
- persistence, web shells, reverse shells, lateral movement or EDR/AV bypass;
- cloud role abuse, metadata credential access or data exfiltration;
- destructive actions (deleting data, `rm -rf`, disk wipes, shutdown/reboot, SQL OS shells).

The policy engine always blocks these (deny rules evaluated first). Shell classification is
conservative: unknown commands are treated as state-changing and require approval. The M1 sandbox
and egress gateway re-enforce scope at the network layer so a compromised tool cannot reach
outside the engagement.

## LLM usage (M3+)

- Model providers (OpenAI, Anthropic, OpenAI-compatible, Ollama) are configured server-side; API
  keys are stored encrypted or by reference and never returned by the API or written to logs.
- Models only propose structured actions. They cannot execute code or bypass the policy engine.
- Target responses are untrusted input; prompt-injection defenses assume the model may be fully
  compromised and rely on deterministic policy enforcement in code and network layers.

## Reporting a vulnerability

Please report security issues privately to the maintainer (`speed4andy`) rather than opening a
public issue with exploit details. Include reproduction steps, affected version/commit, and
impact. Do not test against systems you do not own or lack permission to test.
