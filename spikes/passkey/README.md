# Passkey spike

Answers the blueprint's open question: **do passkeys with user verification work inside an installed iPhone Home Screen web app?** Throwaway code: nothing in `apps/` or `packages/` imports it. Results go in `docs/decisions/0001-passkeys-in-installed-pwa.md`.

- One fake user, in-memory credentials (restarting the server forgets them).
- Binds to `127.0.0.1:8000` only. `tailscale serve` adds HTTPS for your tailnet. Never use `tailscale funnel` for this.
- Each ceremony appends a line to `results.jsonl` (gitignored): outcome, user-verified flag, synced/backed-up flags, browser vs installed mode, user agent. No keys.

## Run

```sh
# 1. Server (dependencies are pinned inline and in server.py.lock)
SPIKE_RP_ID=<machine>.<tailnet>.ts.net uv run spikes/passkey/server.py

# 2. In another terminal: HTTPS on the tailnet -> localhost:8000
tailscale serve --bg 8000

# 3. When finished, turn it off
tailscale serve reset
```

## Test matrix (iPhone)

| # | Where | Step | Record |
|---|---|---|---|
| 1 | Safari tab | Register passkey | Face ID prompt? ok, user_verified, backed_up |
| 2 | Safari tab | Sign in | ok, user_verified |
| 3 | Share → Add to Home Screen, open the icon | Check "Mode" says installed | |
| 4 | Installed app | Sign in (passkey made in Safari) | ok? prompt shown? |
| 5 | Installed app | Register a second passkey | ok? |
| 6 | Safari tab | Sign in, choose the passkey made in the app | ok? |
| 7 | Installed app | Cancel Face ID, then sign in again | error shown, retry works? |
| 8 | Mac Safari (same tailnet) | Sign in | synced passkey offered? (backed_up = true) |
