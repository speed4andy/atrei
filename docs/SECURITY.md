# Security model and operations

This document explains how to run ATREI safely and what to do when something looks wrong. See
[THREAT_MODEL.md](THREAT_MODEL.md) for assets, adversaries and control rationale.

## Supported deployment (M0)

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
policy checks) is appended to a hash-chained audit log. Each entry stores the previous entry hash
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
conservative: unknown commands are treated as state-changing and require approval. In M1+ the
sandbox and egress gateway re-enforce scope at the network layer so a compromised tool cannot
reach outside the engagement.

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
