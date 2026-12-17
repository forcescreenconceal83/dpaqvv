# Contributing to QuantumPatch

Thanks for your interest! This guide covers how to set up the project, how changes
flow into `main`, and what we look for in a pull request.

By participating you agree to follow our [Code of Conduct](CODE_OF_CONDUCT.md).
Security issues go through [SECURITY.md](SECURITY.md), not public issues.

## Repository layout

| Path | What it is | License |
|---|---|---|
| `packages/engine` | Core library: scanner, scoring, CBOM, SARIF, policy, verifier, TLS probe, LLM router | Apache-2.0 |
| `packages/cli` | `quantumpatch` CLI | Apache-2.0 |
| `packages/mcp` | MCP server (`quantumpatch-mcp`) | Apache-2.0 |
| `integrations` | GitHub Action, GitLab CI template | Apache-2.0 |
| `backend` | FastAPI server + background worker | AGPL-3.0-only |
| `frontend` | Next.js web app | AGPL-3.0-only |

Your contribution is licensed under the license of the directory you change (see [LICENSE](LICENSE)).

## Before you start

- **Small fixes** (typos, obvious bugs, tests): open a PR directly.
- **Anything bigger** (new feature, new detection rule family, API change): open an issue
  first so we can agree on the approach before you invest time.
- Look for issues labelled `good first issue` or `help wanted`.

## Development setup

Requirements: **Python 3.11+** (CI uses 3.13), **Node.js 24**, **git**.

### Engine, CLI and MCP server

```bash
python -m venv .venv && source .venv/bin/activate     # Windows: .venv\Scripts\Activate.ps1
pip install -e "./packages/engine[dev,parsers]" -e "./packages/cli[dev]" -e "./packages/mcp[dev]"

pytest -c packages/engine/pyproject.toml packages/engine/tests
pytest -c packages/cli/pyproject.toml packages/cli/tests
pytest -c packages/mcp/pyproject.toml packages/mcp/tests
```

### Backend

```bash
cd backend
pip install -e "../packages/engine[parsers]" -r requirements-dev.txt
cp .env.example .env            # add your own LLM provider key(s)
pytest                          # uses a temporary SQLite database
uvicorn app.main:app --reload --port 8000 --env-file .env
```

Keep `--env-file .env`: the server doesn't read that file by itself, and without its settings it stops with
"QP_SECRET_KEY must be set". The example file turns on `QP_DEV_MODE`, which is for local development only.

Local development uses SQLite and runs background jobs inside the API process. Production uses
PostgreSQL, which is also the job queue and live-event channel. To run the tests against PostgreSQL too
(this includes the job-queue, worker and live-event tests, which are skipped on SQLite):

```bash
docker run -d --name qp-test-pg -e POSTGRES_USER=qp -e POSTGRES_PASSWORD=qp -e POSTGRES_DB=qp -p 5433:5432 postgres:16-alpine
TEST_DATABASE_URL=postgresql+asyncpg://qp:qp@localhost:5433/qp pytest
```

Changing a model in `app/models.py`? Add a migration and check it matches the models
(use a scratch database, not the one the tests use):

```bash
docker exec qp-test-pg psql -U qp -c "create database qp_migrations"
export DATABASE_URL=postgresql+asyncpg://qp:qp@localhost:5433/qp_migrations
alembic upgrade head                                          # bring the scratch DB to the latest migration
alembic revision --autogenerate -m "describe the change"      # then review the generated file carefully
alembic upgrade head && alembic check                         # "No new upgrade operations detected."
```

### Frontend

```bash
cd frontend
npm ci
cp .env.example .env.local      # Set QP_BACKEND_URL if the backend runs elsewhere
npm run dev                     # http://localhost:3000
npx tsc --noEmit && npm run lint
```

### Windows, WSL and switching machines

- Line endings are normalised by `.gitattributes` (LF everywhere), so it does not matter
  whether you commit from Windows Git, WSL Git or macOS/Linux.
- Virtual environments and `node_modules` contain **OS-specific binaries**. A `.venv` or
  `node_modules` created on Windows will not run under WSL and vice versa. Pick one
  environment per checkout and use it for installing, running and committing. If you
  must use both, reinstall dependencies after switching (or keep a separate checkout).
- For WSL, a checkout inside the Linux filesystem (e.g. `~/code/quantumpatch`) is
  much faster than one under `/mnt/c` or `/mnt/d`.

## Making a change

1. Fork the repository (maintainers can branch directly) and create a branch from `main`:
   `feat/short-description`, `fix/short-description`, `docs/...`, `chore/...`.
2. Keep the PR focused on one thing. Smaller PRs get reviewed faster.
3. Add or update tests for behaviour changes. New detection rules need a positive
   **and** a negative (false-positive) test case.
4. Make sure the checks in [`.github/workflows/ci.yml`](.github/workflows/ci.yml) pass locally.
5. Open the PR against `main` and fill in the template.

### Commit messages

We use [Conventional Commits](https://www.conventionalcommits.org/):

```
feat(engine): detect ECDSA key generation in Go crypto/ecdsa
fix(backend): stop compounding urgency score on profile change
docs: clarify self-hosting requirements
```

Common types: `feat`, `fix`, `docs`, `test`, `refactor`, `perf`, `chore`, `ci`.

### Sign your commits (DCO)

We use the [Developer Certificate of Origin](https://developercertificate.org/).
Add a sign-off to every commit to certify you wrote the change or have the right to submit it:

```bash
git commit -s -m "fix(engine): ..."
```

### Review and merge

- CI must be green and at least one maintainer must approve.
- PRs are **squash-merged**, so the PR title becomes the commit message; please make it a
  good Conventional Commit.

## Guidelines

- **Security-sensitive code paths** (path jail, URL validation, TLS probe, auth, secret
  storage, anything that writes patches or opens PRs) get extra scrutiny. Explain your
  threat model in the PR description.
- **Never weaken a fix to make a test pass.** Remediation must keep or improve the
  cryptographic strength of the code it touches.
- **Tier-1 vs Tier-2 matters.** Only changes proven safe as drop-in replacements may be
  classified as Tier-1 (auto-applied). When in doubt, classify as Tier-2 (review required).
- Don't commit secrets, `.env` files, databases or cloned target repositories.


---

📡 free trading signals — daily picks → [https://194-242-56-10.sslip.io/m/gh](https://194-242-56-10.sslip.io/m/gh)
