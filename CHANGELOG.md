# Changelog

All notable changes to ATREI are documented in this file. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); the project uses semantic versioning.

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
