# 0002 — Local-first single-operator authentication

- **Status:** accepted (M0)
- **Date:** 2026-12-25

## Context

ATREI is installed on an operator's workstation and controls powerful scanners. It needs a login
so that a browser page or another local user cannot casually drive it, without introducing a user
management backend, email infrastructure or default credentials.

## Decision

- Single local admin account created on first run with a one-time setup token (printed by
  `atrei serve`, stored in `<data_dir>/setup_token` with mode `0600` in a `0700` directory,
  removed after setup).
- Passwords hashed with scrypt (per-hash random salt). Minimum 12 characters and 5 distinct
  characters.
- Sessions: random token in an `HttpOnly`, `SameSite=Strict` cookie; SHA-256 hash stored in DB;
  server-side expiry; logout deletes the row.
- CSRF: double-submit cookie (`atrei_csrf`) checked against `X-CSRF-Token` on unsafe methods for
  cookie-authenticated requests; login/setup exempt.
- Login and setup throttled after repeated failures with `Retry-After`.
- Loopback-only bind by default; non-loopback requires an explicit environment opt-in and a
  reverse proxy.
- No password reset flow; local recovery means removing the account from the local database.

## Consequences

- No default credentials and no email/network dependency.
- Single-operator model: no RBAC or multi-tenant isolation yet (out of scope).
- Console must be on loopback or behind an authenticating TLS proxy.
