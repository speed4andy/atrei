# ATREI

**Safe-by-default autonomous security assessment.** Evidence-first findings, scope enforced in
code and network, sandboxed tooling, and a local-first web console + CLI.

> ATREI is a work in progress. This README grows with every milestone (M0 → M6). The full
> publication README is finalized in M7.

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
| M1 | Engagements, scope, sandbox, egress gateway, baseline recon | 🚧 next |
| M2 | Evidence store, findings, verification, reports | ⏳ |
| M3 | Agent runtime (planner/workers), LLM profiles, budgets, approvals | ⏳ |
| M4 | Web/API test coverage, OAST, session capture, coverage ledger | ⏳ |
| M5 | MCP, skills pack, memory, notifications, exports, docs | ⏳ |
| M6 | Hardening, security self-test, signed release 1.0 | ⏳ |
| M7 | GitHub publication, full README, release assets | ⏳ |

Details: [docs/ROADMAP.md](docs/ROADMAP.md) · [docs/PROGRESS.md](docs/PROGRESS.md)

## Quick start (development)

Requirements: Python 3.12+ with [uv](https://docs.astral.sh/uv/), Node.js 20+, Docker (for
sandboxed scans, M1+).

```bash
git clone <repo> && cd atrei
uv sync --dev
(cd web && npm install && npm run build)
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
```

`atrei policy check` exits `0` for ALLOW, `2` for ASK (and usage errors), `1` for DENY. Add
`--json` for machine-readable output. Active checks need `--active-checks`, otherwise they return
ASK.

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
