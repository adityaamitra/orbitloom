# Orbitloom

Local-first personal automation for a MacBook, an iPhone and WHOOP, built around LifeGuard: the AI proposes a typed action, LifeGuard validates it, the user authorizes it with a passkey, and an isolated executor runs it.

Status: V0.1 scaffold. Nothing is implemented yet. See [`docs/blueprint.md`](docs/blueprint.md) for the spec and [`CLAUDE.md`](CLAUDE.md) for project rules.

## Layout

| Path | What |
|---|---|
| `packages/lifeguard/` | Standalone Python package: registry, policies, approvals, executor, adapters, audit |
| `apps/api/` | FastAPI service |
| `apps/web/` | Next.js static export (iPhone Home Screen app) |
| `docs/` | Spec and `docs/decisions/` |

## Development

Requires [uv](https://docs.astral.sh/uv/), Node 24 and [gitleaks](https://github.com/gitleaks/gitleaks).

```sh
uv sync --all-packages             # Python env for all workspace packages
uv run pre-commit install          # gitleaks, ruff and file checks on commit
uv run pytest
uv run ruff check . && uv run ruff format .

cd apps/web
npm ci
npm run lint && npm run test && npm run build   # static export in apps/web/out
```
