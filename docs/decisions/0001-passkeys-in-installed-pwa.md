# 0001: Passkeys in the installed iPhone Home Screen app

- **Status**: accepted
- **Date**: 2026-12-05
- **Spike**: `spikes/passkey/` (commits `53e4625`, `243825d`)

## Context

`docs/blueprint.md` §03 requires WebAuthn with user verification for every sensitive approval, and §07 lists "passkey support in installed PWA" as an open question. If passkeys didn't work inside the installed Home Screen app, the approval UX would have to change before any of stage 5 (Verify) was built.

## Setup

- iPhone 13, **iOS 27.2.1** (Safari user agent reports `Version/27.2`, OS token frozen at `18_7`)
- Mac serving the spike at `https://orbit-mac.tailc8aaf6.ts.net` via `tailscale serve` (tailnet only)
- Server: FastAPI + `webauthn` 3.0.1. Registration with `residentKey: required`, `userVerification: required`, `attestation: none`. Authentication with `userVerification: required`. One fake user.
- Evidence: server log `spikes/passkey/results.jsonl` (not committed) plus what the page showed on the phone.

## Results

| # | Where | Action | Result | Evidence |
|---|---|---|---|---|
| 1 | Safari tab | Register | ✅ ok, `user_verified: true`, `multi_device`, `backed_up: true`, `fmt: none` | log |
| 2 | Safari tab | Sign in (5 times) | ✅ ok, `user_verified: true` each time | log |
| 3 | Add to Home Screen | Page reports standalone mode | ✅ | page |
| 4 | **Installed app** | **Sign in with the passkey made in Safari** | ✅ **ok, `user_verified: true`** | log |
| 5 | Installed app | Register a passkey while one already exists (on `excludeCredentials`) | ❌ `NotAllowedError` at `navigator.credentials.create` | page |
| 6 | Safari tab | Sign in with an app-made passkey | — skipped (step 5 made none) | — |
| 7 | Installed app | Cancel Face ID, then retry | not reported | — |
| 8 | Safari on the Mac | Sign in | iPhone's passkey **was offered** (iCloud Keychain sync); sign-in not completed | user |
| 9 | **Installed app**, fresh server (empty exclude list) | **Register** | ✅ **ok, `user_verified: true`, `multi_device`, `backed_up: true`** | log |

- Face ID appeared on every ceremony.
- `sign_count` was `0` on every assertion.

## Decision

1. **The installed Home Screen app is a viable approval surface.** Assertions (`navigator.credentials.get`) work there with Face ID and `user_verified: true`. Approvals only need assertions, so blueprint §05 stands as designed.
2. **Passkeys can be enrolled from the installed app or a Safari tab.** Registration works in the installed app (step 9). Step 5 failed only because a passkey for that user already existed: iOS reports the `excludeCredentials` duplicate check as `NotAllowedError` in the installed app, versus `InvalidStateError` in a Safari tab. `NotAllowedError` also means "user cancelled", so the UI must not tell the user they cancelled when enrolment fails; it should say a passkey may already exist and offer sign-in.
3. **Require user verification on every approval and fail closed without it.** Matches `ApprovalStore.claim`, which already rejects `user_verified is not True`.
4. **Treat passkeys as synced, not device-bound.** iCloud Keychain passkeys report `multi_device` / `backed_up: true`, and the Mac was offered the iPhone's passkey. This confirms the blueprint invariant that a credential is not proof of a specific phone. The store's `device_id` means "this credential", not "this iPhone". If approvals must be restricted to the phone, that needs another signal; it isn't something passkeys provide.
5. **Don't use the signature counter for clone detection.** It stays `0`. The real verifier must accept a counter of `0` and must not treat it as a replay signal; replay protection comes from the single-use, server-issued challenge.
6. **Read `webauthn` result fields defensively.** In 3.0.1, `VerifiedRegistration.fmt` comes back as a plain `str` for `none` attestation despite its enum type hint. This crashed the spike after a successful registration. The production verifier needs a test that runs real-shaped `none` attestations (the software authenticator built for the spike works for this).

## Follow-up

- Resolved: the step 5 failure was the duplicate check, confirmed by step 9 (fresh server, registration from the installed app succeeded).
- Step 7 (cancel and retry in the installed app) and a completed Mac sign-in were not observed. Neither affects the decisions above; the Mac case matters only for decision 4's follow-on question of restricting approvals to the phone.

## Consequences

- Stage 5 can be built: a real `AssertionVerifier` on `webauthn`, with UV required, counter `0` accepted, defensive field handling, and tests driven by a software authenticator.
- The approval UX in the installed app needs no fallback to a Safari tab for approving.
- Leftover test passkeys for `orbit-mac.tailc8aaf6.ts.net` can be deleted in the Passwords app.
