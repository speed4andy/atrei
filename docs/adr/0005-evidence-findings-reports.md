# 0005 — Evidence-first findings, proof-gated verification and snapshot reports

- **Status:** accepted (M2)
- **Date:** 2026-12-25

## Context

M1 made tools run safely inside a sandbox with a scope-enforcing egress gateway. The output of
those tools was only raw stdout/stderr files plus parsed summaries. A pentest platform is only
useful if what it reports is trustworthy: findings need stable identifiers (CWE, CVSS), a
deduplication strategy, and an auditable link to proof. Most agentic tools mark a model's claim as
a finding without storing any evidence, and reports copy untrusted target content into HTML.

We also need a hard rule from the product brief: **a finding is `verified` only when stored
evidence of the required kind is linked**. Invasive proof stays manual.

## Decision

1. **Content-addressed evidence store** under `<data_dir>/evidence/sha256/<aa>/<sha256>`.
   - Every piece of evidence is redacted *before* hashing and writing: `Authorization`/`Cookie`
     headers, API-key headers, bearer/basic tokens, JWTs, PEM private keys, URL userinfo,
     secret-named query/form/JSON fields and `.env`-style secret assignments are replaced with
     `[REDACTED]`. The rules that fired are recorded in `evidence.redactions`.
   - Blobs are written atomically (`0600`, directories `0700`); the database stores the SHA-256 and
     size of the stored (redacted) bytes, so `GET /evidence/{id}/verify` (and
     `atrei evidence verify`) can detect later modification or deletion. This is tamper-evident,
     not tamper-proof — the evidence directory is sensitive data like the database.
   - Evidence kinds: `http_exchange`, `nuclei_match`, `port_scan`, `crawl_result`, `tool_output`,
     `manual_note`.
2. **Automatic analysis of completed run tasks** (`services/analyzers.py`, called from
   `RunManager._finalize_run` and stale-run recovery, never blocking finalization):
   - `curl` responses become `http_exchange` evidence; deterministic checks derive security-header
     and cookie findings (CSP, HSTS on HTTPS, X-Frame-Options/frame-ancestors,
     X-Content-Type-Options, Referrer-Policy, Permissions-Policy, server banner, cookie
     HttpOnly/Secure/SameSite) with CWE ids and CVSS v3.1 vectors. Gateway-blocked redirect
     responses are recognised and never analyzed as target responses.
   - `nuclei` matches become `nuclei_match` evidence (template id, matched-at, request/response
     excerpt, redacted) and findings with the template's severity, CWE, CVSS and remediation.
   - `nmap` scans become `port_scan` evidence; each open port becomes an informational finding.
   - `katana` crawls become `crawl_result` evidence; discovered sensitive paths (`.env`, VCS
     metadata, `.DS_Store`, `phpinfo.php`) create findings whose proof requirement is an
     `http_exchange`. They stay `needs_manual_verification` unless a `curl` exchange for the same
     URL was captured in the same run.
   - `httpx`, `dig` and `subfinder` outputs are archived as `tool_output` evidence only.
3. **Safe nuclei pack**: the worker image bundles three small read-only templates authored in this
   repository (`atrei-exposed-env`, `atrei-exposed-git-config`, `atrei-directory-listing`). Nuclei
   runs with `-t /opt/atrei/nuclei-templates -pt http -ni -duc -c 1 -retries 0` through the
   gateway proxy, so only fixed GET probes are sent and interactsh/OAST is disabled. Arbitrary
   community templates, fuzzing, brute force and headless mode are not used.
4. **Findings model** (`findings` + `finding_evidence` + `finding_events`):
   - title, description, remediation, severity (`critical|high|medium|low|info`), category,
     asset/parameter, CWE id, CVSS v3.1 vector + computed base score (pure-Python calculator) or
     explicit score, structurally validated CVSS v4.0 vector, confidence, proof requirement,
     source tool, first/last seen.
   - Deduplication by `dedupe_key = sha256(engagement|category|asset|parameter|key)[:40]`, unique
     per engagement. Re-observing a finding updates `last_seen_at`, links new evidence,
     re-evaluates verification and appends a `reobserved` event; an operator's triage status
     (`false_positive`, `accepted_risk`, `fixed`) is never overwritten by automation.
   - Verification rule (`findings/rules.py`): `verified` requires a linked `proof` evidence whose
     kind equals `proof_requirement`; any evidence that does not satisfy the requirement yields
     `needs_manual_verification`; no evidence yields `open`. The API refuses
     `POST /findings/{id}/status {"status": "verified"}` (409) unless proof evidence is linked;
     `open` is only allowed from a triage status and then re-derives the evidence-backed status.
   - `finding_events` stores an append-only history (`created`, `evidence_linked`, `verified`,
     `status_changed`, `reobserved`) with actor and note. API writes are also recorded in the
     hash-chained audit log (`finding.created`, `finding.reobserved`, `finding.evidence_linked`,
     `finding.status_changed`, `finding.verified`, `evidence.created`, `report.generated`).
5. **Reports** (`reports` table + files under `<data_dir>/reports/<engagement>/<report_id>.{html,json}`):
   - A report is an immutable snapshot of the engagement and its findings at generation time, in
     Czech (`cs`) or English (`en`), stored as printable self-contained HTML (inline CSS only, no
     scripts, no external resources) and as an `atrei.report.v1` JSON document. SHA-256 of both
     files is recorded.
   - All finding/evidence/engagement strings are rendered through Jinja2 with auto-escaping; HTML
     responses from the API are served with a strict sandbox CSP (`default-src 'none'`),
     `nosniff` and `Content-Disposition` (`inline` for viewing, `attachment` for download).
   - Evidence excerpts are capped, redacted content from the evidence store. JSON contains
     evidence metadata and history, not full excerpts.
6. **API, CLI and console**:
   - `/api/v1/evidence` (create manual evidence, list, metadata, redacted content, integrity
     verification), `/api/v1/findings` (list with severity/status counts and filters, manual
     create/merge, detail, attach evidence, triage status), `/api/v1/reports` (generate, list,
     metadata, download html/json).
   - CLI: `atrei findings list|show|status`, `atrei evidence list|show|verify`,
     `atrei report generate|list|download`.
   - Console: **Findings** page (engagement/status/severity filters, list, detail with CWE/CVSS,
     verification reason, triage note and actions, evidence content viewer, per-evidence integrity
     check, history table, report generation and download links); run detail shows evidence and
     new-finding counts and links to the findings page; engagement cards link to findings.

## Consequences

- Reported findings can be traced to a stored, hash-verifiable artefact; the UI/API/CLI never
  claim "verified" without proof.
- Tagging a finding as `needs_manual_verification` is meaningful: the platform tells the operator
  which proof kind is missing instead of pretending the finding is confirmed.
- Automatic findings describe HTTP hardening issues and exposure indicators; they are not a full
  pentest. Tests that demonstrate exploitation stay manual in M2. `sqlmap` safe modes and TLS
  certificate checks mentioned in the original roadmap are deferred (M4) to keep the M2 sandbox
  strictly limited to read-only probes and fixed templates.
- Redaction is best effort and pattern-based; new secret formats need new patterns. The evidence
  directory and reports remain sensitive and must be protected like the database.
- Reports are snapshots; regenerating after triage or new runs produces a new report record.
