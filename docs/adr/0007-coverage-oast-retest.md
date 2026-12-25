# 0007 — Coverage ledger, OAST callback correlation and evidence-backed retest

- **Status:** accepted (M4)
- **Date:** 2026-12-25

## Context

M1–M3 produce evidence-backed findings from recon, nuclei, header analysis and goal-driven agent
runs. Three gaps remained for a complete assessment loop:

1. **Coverage**: the operator cannot see which API endpoints were actually tested and where the
   blind spots are. Endpoint lists usually come from an OpenAPI document plus what crawling found.
2. **Blind vulnerabilities**: SSRF, blind XSS and out-of-band command injection can only be
   confirmed when the target calls back to a listener. A safe implementation must never let
   callbacks inject data into reports/logs and must tie callbacks to an engagement and a finding.
3. **Retest**: a finding marked `fixed` should be re-checked with the same tool/target and must
   reopen automatically if it is observed again, while `false_positive` / `accepted_risk` remain
   operator decisions that automation never overrides.

## Decision

### Coverage ledger (`services/coverage.py`, `api_endpoints` table)

- Operators import an OpenAPI 3.x document (JSON or YAML, ≤ 2 MB) via
  `POST /api/v1/engagements/{id}/api-spec` or `atrei coverage import`. ATREI parses it offline (no
  server-side fetch of target URLs), extracts up to 500 HTTP operations with method, path template,
  `operationId`, summary, parameters and `auth_required` (operation `security`, falling back to
  root `security`; `security: []` overrides), and upserts them per engagement.
- The ledger (`GET /api/v1/engagements/{id}/coverage`, `atrei coverage show`) combines imported
  endpoints with endpoints **observed** in captured evidence (`http_exchange` URLs, `crawl_result`
  URLs, `nuclei_match` matched-at). Observed paths are matched against spec path templates
  (`/users/{id}` matches `/users/42`); unmatched observed paths become `source: observed` entries.
  A literal `.` in paths is matched literally (escape-safe).
- An entry is `tested` when at least one captured HTTP exchange / nuclei match targets its path
  (`evidence_count`) or a finding's asset maps to it (`finding_count`, `verified_findings`,
  `max_severity`); otherwise it is a `gap`. Totals include endpoint/observed/tested/gap counts,
  coverage percentage, evidence/findings/verified counts. Crawl-only discoveries count as observed
  endpoints but stay gaps until an exchange or finding covers them.
- The console Findings page shows the coverage panel (totals, spec import textarea, entries table
  with tested/gap badges, observed marker, evidence/finding counts and max severity).

### OAST correlation (`services/oast.py`, `oast_tokens` table, `oast_callback` evidence kind)

- `POST /api/v1/engagements/{id}/oast-tokens` (`atrei oast create`) issues an opaque random token
  `atrei<20 hex>` bound to the engagement with TTL 1–168 h (capped by engagement validity), a
  description and creator. `callback_url = /api/v1/oast/callback/<token>` is the operator's relay
  target; ATREI never sends callbacks itself.
- `GET/POST /api/v1/oast/callback/<token>` is **public** (no session, exempt from CSRF) and is
  strictly data-in: unknown token → 404, expired token → 410, otherwise the callback is stored as
  **`oast_callback` evidence** (redacted, content-addressed, integrity-verifiable). Only a fixed
  header subset (user-agent, referer, content-type, host, x-forwarded-for, x-real-ip,
  cf-connecting-ip) is recorded, header values are capped, bodies are read up to 32 KB and not
  trusted; tokens track callback count, first/last timestamp and the last 25 callback summaries
  (timestamp, method, redacted path, remote IP, evidence id). Token creation is audited.
- `oast_callback` is a first-class proof requirement: a finding with
  `proof_requirement: "oast_callback"` becomes `verified` only when `oast_callback` evidence is
  linked as `proof` (manual create with `evidence_ids`, or `POST /findings/{id}/evidence`).
- The public callback endpoint returns only `{"status": "ok"}` / `unknown` / `expired` — never
  evidence ids or token metadata.

### Retest workflow (`POST /api/v1/findings/{id}/retest`, `request_retest`, reopen rule)

- `request_retest` requires a sandbox source tool on the finding (`source_tool` in the tool
  catalog, e.g. `curl`, `nuclei`, `nmap`, `katana`, `httpx`), a non-empty asset, an active
  engagement within scope and a tool enabled for the engagement. It creates a normal scoped run
  (`tools=[source_tool]`, `targets=[asset]`, `created_by="retest:<actor>"`, one task, full policy
  evaluation) and returns it; the API checks runtime preflight (503 when Docker/images are not
  ready) and audits `finding.retest_requested`. Findings without an automatic adapter (manual
  findings, unsupported/disabled tools, out-of-scope assets) are rejected with 409/422 and must be
  retested manually.
- When a run's analyzer re-observes an existing finding (`dedupe_key` match):
  `false_positive` and `accepted_risk` remain protected; a finding marked **`fixed` is reopened**
  (`status` temporarily `open`, `verification_reason` updated) and the evidence-backed status is
  re-derived (`verified` / `needs_manual_verification` / `open`) from the merged evidence. Events:
  `retest_requested` (details with run id, tool, target) followed later by `reobserved` +
  `verified`/`status_changed` on the retest run. The console exposes a "Run retest" button; the
  API/CLI expose the same workflow.

## Consequences

- Coverage is derived from real captured evidence and findings, not from scanner claims; gaps are
  explicit and visible in API, CLI and UI. OpenAPI parsing is offline and bounded (size, endpoint
  count), so no new outbound requests are made by the server.
- OAST gives verifiable blind-vulnerability proof without exposing an authenticated ATREI API: the
  callback endpoint accepts only bounded, redacted, unauthenticated data and its evidence is a
  normal content-addressed artefact. Operators who need internet-reachable callbacks must put
  their own relay/tunnel in front and keep the ATREI API loopback-only.
- Retest reuses the sandbox entry points (client, policy engine, approval flag untouched: retest
  goes through the normal ALLOW-only planning path), so retest runs are scoped and rate-limited
  exactly like any other run. Reopen-after-fixed matches operator expectations; protected triage
  statuses stay protected.
- Deferred beyond 1.0: safe read-only `sqlmap` detection modes and TLS certificate inspection
  (mentioned in earlier roadmap drafts). `nmap`/nuclei/header analysis, the agent runtime, OAST,
  coverage and retest cover the baseline without broadening the sandbox to invasive tooling.
