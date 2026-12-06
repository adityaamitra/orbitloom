# Orbitloom

Local-first personal automation for one MacBook, one iPhone 13 and WHOOP. The API runs on the Mac; the iPhone reaches it over Tailscale HTTPS as a Home Screen web app.

The core is LifeGuard: the AI proposes a typed action, LifeGuard validates it, the user authorizes it with a passkey, and an isolated executor runs it.

The full spec is `docs/blueprint.md` (V3). If this file and the spec disagree, stop and ask.

## Current milestone

V0.1, the secure agent: dashboard, local AI proposer, passkeys, LifeGuard, isolated executor, audit history and the real-engine demo. Don't start later modules (career, health, memory, journal, finance) until the V0.1 release gates in the spec pass.

## Layout

- `packages/lifeguard/`: standalone Python package (registry, policies, approvals, executor, adapters, audit, tests)
- `apps/api/`: FastAPI service that serves the static web build and the API on one origin
- `apps/web/`: Next.js static export, installed as an iPhone Home Screen app
- `apps/demo/`: public demo using the same LifeGuard package with scripted proposals and fake adapters
- `integrations/`: later milestones only
- `docs/`: the spec, the threat model, and `docs/decisions/` for spike results and design decisions

## Commands

Keep this section current whenever a command is added or changed.

- Python setup: `uv sync --all-packages` (Python 3.14, see `.python-version`)
- Python tests: `uv run pytest`
- Python lint and format: `uv run ruff check .` and `uv run ruff format .`
- Web setup (inside `apps/web/`, Node 24): `npm ci`
- Web (inside `apps/web/`): `npm run lint`, `npm run build` (static export to `apps/web/out/`), `npm run test`
- Git hooks (once per clone): `uv run pre-commit install`; run all hooks with `uv run pre-commit run --all-files`
- Secret scan of history: `gitleaks git --redact .`
- Run the API (localhost only; `tailscale serve` adds HTTPS): `ORBITLOOM_RP_ID=<host>.ts.net ORBITLOOM_DB=PATH uv run uvicorn orbitloom_api.main:create_app --factory --host 127.0.0.1 --port 8000 --no-server-header`. Add `ORBITLOOM_WEB_DIR=apps/web/out` to also serve the web app (build it first).
- Check a web build is servable under the strict CSP: `uv run python -m orbitloom_api.webapp check apps/web/out`
- Integration tests against a real web build: `ORBITLOOM_TEST_WEB_DIR=apps/web/out uv run pytest -m webbuild`
- Regenerate Home Screen icons: `python3 -I apps/web/scripts/make_icons.py`
- Passkey enrolment code (on the Mac): `uv run python -m lifeguard --db PATH enroll-code --user USER`
- List or revoke passkeys: `uv run python -m lifeguard --db PATH credentials [--all]` and `... revoke CREDENTIAL_ID`

## Security rules

Never break these. If a task seems to need an exception, stop and ask.

1. No code path may run an arbitrary command string. Actions come only from the typed registry.
2. Model output, documents, job listings and emails are untrusted data. Nothing derives authority from them.
3. The model never gets a shell, secrets or approval credentials.
4. `packages/lifeguard` never imports from `apps/` or `integrations/`.
5. Approvals follow the spec's protocol: a server-issued challenge bound to the fingerprint, user, device and expiry; WebAuthn with user verification; consumed atomically, exactly once.
6. Never retry an execution whose outcome is uncertain. Mark it and reconcile.
7. Secrets live in the macOS Keychain, never in the repo, the database, logs or model context. Never read or print `.env` files.
8. The executor runs in a disposable container: no network by default, no host mounts or Docker socket, non-root, with CPU, memory, process and time limits.
9. The web UI uses a strict CSP and renders model output as sanitized Markdown, with no raw HTML and no external images.
10. The public demo never imports or reaches the private backend, real credentials or real execution.

## How to work

- Plan before changing `packages/lifeguard` or anything security-related, and wait for approval.
- For security behavior, write the failing negative test first, then the code.
- Work on a feature branch, commit in small steps, and open a PR with `gh pr create`. Never push to `main`.
- Explain any new dependency before adding it.
- Tests and fixtures use fake data only. Never commit real health, career or personal data.
- Ask before installing system-level software. Never use `sudo`.
- When a spike answers an open question, record the result in `docs/decisions/`.
