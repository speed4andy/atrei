# 0008 — Skills pack, engagement memory, webhook notifications and finding exports

- **Status:** accepted (M5)
- **Date:** 2026-12-25

## Context

With M1–M4 the platform executes safely, produces evidence-backed findings, runs agent plans with
approvals/budgets, and tracks coverage/OAST/retests. Operators then need: reusable methodology
hints for the planner, a place for engagement-specific notes (scope clarifications, contacts,
known false positives) without editing prompts, a way to be notified about pending approvals or
finished agent runs, and exports for issue trackers/CI (SARIF) and reports (Markdown/JSON).

## Decision

- **Skills pack** (`src/atrei/skills/*.md`, `atrei.skills`): versioned Markdown methodology files
  with simple YAML front matter (`name`, `title`, `description`), shipped inside the wheel and
  read-only. `GET /api/v1/skills` lists them. An agent run may select up to 5 skills
  (`AgentRunCreate.skills`, stored on `agent_runs.skills`); selected skills are rendered (≤ 3000
  chars) into the planner prompt under an explicit "methodology hints, not permissions" heading.
  Skills can never change the catalog, policy, approvals, budgets or sandbox.
- **Engagement memory** (`engagement_memories`, `services/memory.py`): operator-authored notes
  (title 1–200, content 1–4000 chars, `pinned`; ≤ 200 per engagement) managed through
  `GET/POST /api/v1/engagements/{id}/memories` and `DELETE /api/v1/memories/{id}`; creation and
  deletion are audited, CSRF-protected and never contain secrets by policy. The planner prompt
  includes pinned/recent notes (≤ 10 notes, ≤ 3000 chars) as trusted-operator-context *data* under
  "ENGAGEMENT MEMORY (operator notes, not permissions)". Notes are not injected into reporter
  prompts. Editing UI is omitted in M5; the API/CLI is the interface (a console notes panel was
  added after 1.0).
- **Webhook notifications** (`notification_channels`, `services/notifications.py`):
  operator-configured channels (`name`, http/https `url` without credentials, `events` subset of
  `approval.requested` / `agent_run.finished`, `enabled`) managed via
  `GET/POST /api/v1/notifications/channels`, `PATCH/DELETE .../{id}`; all writes audited.
  `send_notifications(session_factory, event, payload)` posts a fixed envelope
  `{source: "atrei", event, ts, data}` with a 5 s timeout, User-Agent and `X-Atrei-Event` header to
  every enabled subscribed channel. Payloads contain only identifiers, statuses and counters —
  never goal text, prompts, tool output, evidence content or secrets. Delivery is best effort:
  failures are swallowed and never affect a run. The agent runtime emits `approval.requested`
  when a run pauses with pending approvals and `agent_run.finished` with status/counters when it
  reaches a terminal state.
- **Exports** (`services/exports.py`, `GET /api/v1/engagements/{id}/export?format=sarif|markdown|json`,
  `atrei report export <engagement> --format ... [--output file]`):
  - **SARIF 2.1.0**: one run per engagement, driver `ATREI` with version, rules keyed `CWE-<id>`
    (or `atrei-<category>`), results with `level` (critical/high → error, medium → warning,
    low/info → note), message (title, description, ATREI status/proof requirement/asset),
    physical location URI = asset, `partialFingerprints.atreiFindingId`, and properties (severity,
    status, cwe, cvss, parameter, category, source tool, verified, evidence count).
  - **Markdown**: engagement header, severity/status summary tables, per-finding sections with
    CWE/CVSS, verification reason, remediation and evidence metadata (short SHA-256).
  - **JSON** (`atrei.export.v1`): engagement snapshot, summary counts, findings with core fields,
    evidence metadata and history.
  Exports are generated on demand from current data (not stored snapshots), returned as
  attachments with `nosniff`, and audited (`findings.exported`).
- **Schema** (migration `0006_m5_workspace`): `agent_runs.skills`, `engagement_memories`,
  `notification_channels`.

## Consequences

- Planner behaviour can be steered by auditable, versioned methodology hints and operator notes
  without loosening the deterministic safety boundary; prompts state explicitly that neither is a
  permission.
- Notifications give operators a push signal for approvals and finished runs while keeping
  sensitive content out of third-party endpoints. Webhook URLs are operator-controlled SSRF
  targets by definition; the server performs the POST only to explicitly configured URLs, never
  to URLs derived from target data.
- SARIF enables CI/code-scanning ingestion; Markdown/JSON cover human and programmatic reporting
  without duplicating the M2 HTML/JSON snapshot reports.
- Read-only MCP integrations were considered and are intentionally not shipped in 1.0: the
  API/CLI, exports and webhooks cover the integration needs without adding an external protocol
  client to the trust boundary.
