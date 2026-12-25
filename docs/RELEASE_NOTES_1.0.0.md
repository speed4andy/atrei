# ATREI 1.0.0

**Safe-by-default autonomous security assessment. It keeps its receipts.**

ATREI is a local-first platform (FastAPI + React + CLI) that plans authorized security
assessments, executes tools only inside a hardened sandbox behind a scope-enforcing egress
gateway, turns captured output into redacted evidence and proof-gated findings, and produces
Czech/English reports and exports.

## Highlights

- **Deterministic policy engine** (`ALLOW` / `ASK` / `DENY`) for scope, exclusions, metadata and
  loopback blocking, prohibited actions and approval gating — the LLM proposes, code decides.
- **Sandbox runtime + egress gateway**: per-run internal Docker networks, non-root read-only
  workers, scope-aware DNS resolver and HTTP proxy with DNS pinning, rate limits and JSONL
  decision logs.
- **Baseline recon tools**: `curl`, `dig`, `nmap` (safe TCP connect of allowed ports), `httpx`,
  `katana` (bounded depth), bundled non-destructive `nuclei` templates and passive `subfinder`.
- **Evidence store**: content-addressed, redacted before hashing, SHA-256 integrity verification.
- **Findings** with CWE, CVSS v3.1/v4.0, dedupe, history and proof-gated `verified` status.
- **Reports** in Czech and English (printable self-contained HTML + `atrei.report.v1` JSON).
- **Agent runtime**: planner LLM → policy/approval queue → sandboxed steps → reporter LLM;
  OpenAI/Anthropic/Ollama/OpenAI-compatible/mock profiles, encrypted API keys, failover/rotation,
  fail-closed budgets (tokens, cost, wall time, tool calls, steps).
- **Coverage ledger, safe OAST correlation and retest workflow**.
- **Skills pack, engagement memory, webhook notifications and SARIF/Markdown/JSON exports**.
- **Local-first console** (cs/en): dashboard, engagements, Recon runs, Findings, Coverage,
  Agent, Policy Tester, Audit log with hash-chain verification.

## Install

```bash
git clone https://github.com/speed4andy/atrei.git && cd atrei
uv sync --dev
(cd web && npm install && npm run build)
uv run atrei runtime build
uv run atrei doctor
uv run atrei serve            # http://127.0.0.1:8787, prints the one-time setup token
```

## Verify artifacts

```bash
sha256sum -c SHA256SUMS    # or: shasum -a 256 -c SHA256SUMS (macOS)
```

## Security boundaries

ATREI never implements or auto-approves brute force, credential attacks, account creation or
modification, persistence, lateral movement, EDR bypass, cloud role abuse or destructive actions.
Use it only against systems you own or are explicitly authorized in writing to test.

See `README.md`, `docs/SECURITY.md`, `docs/SECURITY_SELF_TEST.md`, `docs/THREAT_MODEL.md` and
`docs/ROADMAP.md` for details, limitations and verification steps.
