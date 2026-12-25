# Changelog

All notable changes to ATREI are documented in this file. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); the project uses semantic versioning.

## [Unreleased] — M1

### Added

- Sandbox runtime: per-run internal Docker network, hardened single-use worker containers
  (non-root, read-only root FS, `--cap-drop ALL`, `no-new-privileges`, resource limits), gateway
  lifecycle with health check, worker hard timeouts, run directories under `<data_dir>/runs`.
- Egress gateway: per-run scope policy, DNS resolver (UDP + TCP), HTTP proxy (`GET`/`HEAD`/
  `OPTIONS` only, capped `CONNECT` tunnels), resolved-IP validation, DNS pinning, metadata and
  loopback always blocked, shared rate limiter, JSONL decision log, `blocked_by_atrei_gateway`
  JSON denials.
- Tool catalog and adapters: `curl`, `dig`, `nmap` (TCP connect of allowed ports via
  proxychains-ng), `httpx`, `katana` (depth 1), `subfinder` (passive, opt-in sources) with strict
  argv builders and defensive output parsers.
- Database: `runs`, `run_tasks`, `egress_decisions` (migration `0002_m1_runtime`).
- API: `GET /api/v1/tools`, `POST/GET /api/v1/runs`, `GET /api/v1/runs/{id}`,
  `POST /api/v1/runs/{id}/cancel`, task output, egress decisions with allow/deny filter and
  counts; audit events `run.created`, `run.started`, `run.cancel_requested`, `run.finished`.
- CLI: `atrei runtime status|build|prepare`, `atrei runs list|show|start|cancel`.
- Console: **Recon runs** page (engagement/tool/target form, run list with live polling, run detail
  with summary, task table, per-task output + parsed result, cancel, egress decisions table with
  filters), "Start recon" on active engagements, Czech + English strings.
- Docker images `atrei-worker:local` / `atrei-gateway:local`, `scripts/build-images.sh`, Docker E2E
  test suite (`tests/e2e/`) and CI job `e2e-docker`.
- Documentation: runtime and gateway sections in architecture, security and threat model, ADR
  0004.

### Changed

- `dig` is accepted in engagement `allowed_tools` alongside the existing scanners.
- A run with any failed task is finalized as `failed` (per-task details remain available).

## [0.1.0] — 2026-12-25 (M0)

### Added

- Deterministic policy engine (`ALLOW` / `ASK` / `DENY`) with scope matcher (domains, wildcards,
  IPv4/IPv6, CIDR, ports, exclusions), IDN and IPv4-mapped IPv6 normalization, always-blocked
  metadata endpoints, shell/HTTP classifier and 15 ordered fail-closed rules.
- Local-first authentication: one-time setup token (`0600` file + CLI print), scrypt passwords,
  hashed session tokens, CSRF protection, login/setup throttling, loopback bind guard.
- Engagement management with mandatory authorization record, normalized scope validation and
  lifecycle (`draft → active → paused → completed → archived`).
- Hash-chained audit log with verification endpoint and concurrent-append safety.
- FastAPI `/api/v1` API (auth, engagements, policy, audit, dashboard, health) with security
  headers and strict CSP.
- CLI: `serve`, `doctor`, `policy check`, `policy rules`, `db upgrade`, `db info`.
- React 19 + TypeScript console (Czech/English): setup, login, dashboard, engagements, Policy
  Tester, audit log with chain verification.
- Documentation: architecture, threat model, security model, roadmap, progress log, ADRs,
  contributing guide; GitHub Actions CI for backend and frontend.

[0.1.0]: https://github.com/speed4andy/atrei/releases/tag/v0.1.0
