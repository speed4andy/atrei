# Contributing to ATREI

Thanks for your interest. ATREI is an early-stage, safety-focused project; contributions that
improve correctness, tests, documentation and the safety model are welcome.

## Ground rules

- **No unsafe features.** Do not add autonomous brute-force, credential stuffing, password
  spraying, account creation/modification, persistence, lateral movement, EDR bypass, cloud role
  abuse or destructive actions. PRs that weaken the policy engine or add an override switch to
  safety boundaries will not be accepted.
- **Tests with changes.** Bug fixes and features need tests. Policy changes need tests for both
  allowed and denied cases.
- **Small, focused commits.** Explain the “why” in commit messages and PR descriptions.

## Development setup

Requirements: Python 3.12+ with [uv](https://docs.astral.sh/uv/), Node.js 20+.

```bash
uv sync --dev
cd web && npm install && npm run build && cd ..
uv run atrei doctor
```

Run the checks before opening a PR:

```bash
uv run ruff format --check src tests
uv run ruff check src tests
uv run mypy
uv run pytest
cd web && npm run build && npm test
```

## Project layout

- `src/atrei/policy/` — deterministic policy engine, scope matcher, classifiers (pure functions).
- `src/atrei/api/` — FastAPI app, routes, schemas, dependencies.
- `src/atrei/services/` — domain services (engagements, later findings/runs/reports).
- `src/atrei/audit.py`, `src/atrei/security.py`, `src/atrei/setup_token.py` — audit chain and auth.
- `src/atrei/db/` — SQLAlchemy models, session helpers, Alembic migrations.
- `src/atrei/cli/` — Typer CLI.
- `web/` — React + TypeScript console (Czech/English via i18next).
- `tests/` — pytest suite. `docs/` — architecture, threat model, security, roadmap, ADRs.

## Database changes

Add a new Alembic revision in `src/atrei/db/migrations/versions/`; never edit a released
migration. Verify both `uv run atrei db upgrade` and the test suite.

## Security issues

Please report vulnerabilities privately to the maintainer rather than opening a public issue with
exploit details. See [docs/SECURITY.md](docs/SECURITY.md).
