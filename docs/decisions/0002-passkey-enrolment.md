# 0002: Passkey enrolment requires a single-use code from the Mac

- **Status**: accepted
- **Date**: 2026-12-05

## Context

LifeGuard authorizes sensitive actions with a passkey (blueprint §03). Before any passkey exists, nothing authenticates the user, so enrolment itself must be guarded: whoever can enrol a passkey can approve actions. The app is reachable from every device on the tailnet, not only the iPhone.

Options considered:

- **A.** A single-use, short-lived code issued locally on the Mac is required to enrol.
- **B.** Enrolment only from the Mac itself (localhost). Doesn't fit enrolling on the iPhone.
- **C.** First passkey wins, then enrolment closes. Whoever reaches the page first takes control.

## Decision

**Option A.** `python -m lifeguard --db PATH enroll-code --user USER` prints a code like `B8NR-J01W-YW4F`:

- 12 Crockford base32 characters (60 bits) from `secrets`, valid 10 minutes by default and at most 60
- stored only as a domain-separated SHA-256 hash
- consumed atomically when registration starts, bound to one user; wrong user, reuse and expiry all fail with the same `invalid_code` reason
- registration then requires WebAuthn with user verification; its challenge is consumed before the response is verified, so a failed attempt needs a new code

For now **every** enrolment needs a fresh code, including second and later passkeys. Physical access to the Mac's terminal is the root of trust.

## Consequences

- An attacker on the tailnet cannot enrol a passkey without a code from the Mac's terminal.
- Revocation is local too: `python -m lifeguard --db PATH revoke CREDENTIAL_ID`. A revoked passkey fails verification before any signature check.
- **Follow-up:** once the API exists, adding a passkey when one already exists should also require approval with an existing passkey, so a leaked code alone is not enough. Until then the code-only rule is the stricter of the two paths.
