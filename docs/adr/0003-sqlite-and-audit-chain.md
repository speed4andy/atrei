# 0003 — SQLite by default, SQLAlchemy + Alembic, hash-chained audit

- **Status:** accepted (M0)
- **Date:** 2026-12-25

## Context

The platform must run from a single checkout on a laptop with zero external services while keeping
a path to PostgreSQL and tamper-evident audit records.

## Decision

- SQLAlchemy 2 ORM with Alembic migrations. The default database is SQLite at
  `<data_dir>/atrei.db` in WAL mode with foreign keys and a busy timeout. Any SQLAlchemy URL can
  be supplied through `ATREI_DATABASE_URL`.
- Audit entries are appended under a process lock and hash-chained over canonical JSON
  (`prev_hash`, `ts`, `actor`, `event`, `subject`, `details`). A verification endpoint recomputes
  the chain and reports the first invalid entry. Audit records contain no secrets.
- Policy decisions, engagement lifecycle changes, auth events and (later) approvals/evidence
  events are all recorded in the same linked log.

## Consequences

- Zero-dependency local install; PostgreSQL remains optional.
- The append lock is in-process; multi-worker deployment hardening and signed audit checkpoints
  are planned (M6).
- The chain is tamper-evident, not tamper-proof against an attacker who rewrites the entire chain
  in the local database file.
