# Orbitloom — V3 Engineering Blueprint

> Derived from `docs/Orbitloom_V3_Engineering_Blueprint.pdf` (7 pages). The PDF is the source; this Markdown copy exists so it can be read, searched and diffed in the repo.

---

## 01 — Orbitloom

### Your devices. Your context. Your control.

A local-first personal intelligence and automation platform connecting a MacBook, iPhone 13 and WHOOP. Its defining mechanism is LifeGuard: an independent security layer that separates AI proposals from authorized execution.

*The name Orbitloom combines orbit (your personal device ecosystem) and loom (weaving context and workflows together). It is a proposed working name; trademark, domain and repository availability have not been verified.*

### Product principles

- Useful without AI: manual actions and dashboard remain functional.
- Private by default: personal data stays local where practical.
- AI proposes typed actions; a human authorizes sensitive execution.
- Start with a narrow working release, then add modules based on actual usage.

### Release strategy

| Release | Scope |
|---|---|
| V0.1 / Secure agent | Dashboard, local AI proposer, passkeys, LifeGuard, isolated executor, audit history and real-engine demo. |
| V0.2 / Career | Job scanner, persistent scheduler, missed-run handling, notifications and application tracking. |
| V0.3 / Intelligence | WHOOP, activity tracking, personal search, briefing and journal. |
| V1.0 / Ecosystem | Learning, finance, food, price monitoring and workflow integrations. |

*Planning baseline: December 2026. All capabilities are proposed, not implemented.*

---

## 02 — Scope and system design

| Module | Purpose |
|---|---|
| LifeAI / LifeRemote | Natural language proposals and approved Mac actions. |
| LifeCareer | Job discovery, matching and application tracking. |
| LifeHealth / LifeFocus | WHOOP metrics and Mac activity insights. |
| LifeMemory / LifeJournal | Search permitted content and summarize daily activity. |
| LifeLearn / LifeFlow | ByteScroll learning and SomethingAI workflows. |
| LifeFinance / LifeFood / LifeWatch | Spending, groceries, meals and price monitoring. |

### Architecture

| Layer | Design |
|---|---|
| iPhone | Home Screen PWA; passkeys; approval and notification interface. |
| MacBook | FastAPI serves static Next.js export and API over private Tailscale HTTPS; launchd manages service. |
| AI proposer | Ollama structured output validated by Pydantic; no shell or approval credentials. |
| LifeGuard | Registry, policy, approval verification, executor adapters and audit. |
| Storage | SQLite WAL; FTS5 for initial search; scoped local files. |
| WHOOP / integrations | Explicitly authorized APIs and adapters; no direct model access to secrets. |

*Non-goals for V0.1: unrestricted shell, autonomous external actions, full iOS monitoring, always-on hosting, all twelve modules, or a general-purpose RAG platform.*

---

## 03 — LifeGuard: approval protocol

The AI proposes. LifeGuard validates. The human authorizes. An isolated executor performs the action.

| Stage | Required behavior |
|---|---|
| 1. Propose | Model returns a registered action ID and typed arguments; reject unknown actions and invalid schemas. |
| 2. Bind | Canonicalize action, arguments, target, policy version and repository snapshot digest; compute SHA-256 fingerprint. |
| 3. Challenge | Generate random nonce and server-issued challenge bound to fingerprint, user, device and expiry. |
| 4. Authorize | Display exact action and risk. Require WebAuthn user verification (Face ID or device-supported alternative). |
| 5. Verify | Verify signature, challenge, origin, RP ID, credential ownership and user verification; recheck policy. |
| 6. Claim | Atomically consume approval and create execution record; reject replay, expiry and changed inputs. |
| 7. Execute | Use only registered adapter and approved snapshot; enforce isolation and resource limits. |
| 8. Record | Store sanitized outcome, timestamps and audit metadata; reconcile uncertain runs after crash. |

### Security invariants

A hash is not authorization. WebAuthn signs authenticator data and client data containing the challenge, not arbitrary action arguments directly. The server must enforce the binding. Passkeys may sync across devices; a credential is not necessarily proof of a specific physical phone.

Emergency stop prevents new execution claims and attempts cancellation of active tasks. Never automatically retry an action with an uncertain side effect.

---

## 04 — Execution and threat model

### Disposable test runner

An allowlisted npm test command can still run arbitrary repository code. Prepare a sanitized immutable snapshot and approved dependency image separately; bind their digests to the approval. Execute in a disposable container with no network by default, no host mounts or Docker socket, no inherited credentials, non-root user, dropped capabilities and CPU, memory, process and time limits. Cap output and clean up containers.

Use an explicit file allowlist and secret scanning; excluding .env alone is insufficient. Containers reduce risk but are not an absolute boundary. Keep the executor separate from the API and model.

### Threats and controls

| Threat | Control |
|---|---|
| Prompt injection | Treat documents, emails, listings and model output as untrusted; policy never derives authority from content. |
| Stolen session | Fresh passkey verification for sensitive actions; secure cookies and CSRF protection. |
| Replay / tampering | Single-use expiring challenge, canonical fingerprint and atomic claim. |
| Credential theft | Sanitized snapshot, no host credentials, restricted runtime. |
| Data exfiltration | Sanitized Markdown; no raw HTML or automatic external images/navigation; enforce backend egress and read scopes. |
| Crash / concurrency | Durable execution state; reconcile uncertain outcomes; no blind retries. |

### Browser policy

Start with a restrictive CSP: default-src, script-src, connect-src and img-src restricted to self; object-src, frame-src, base-uri and frame-ancestors set to none; form-action self. Validate static build requirements and use hashes for required inline scripts. External links require deliberate user action; CSP alone does not stop all navigation or backend leakage.

---

## 05 — Interface and approval UX

Mobile-first dark interface, with four primary tabs: Home, Assistant, Devices and Flows. Add an approval inbox and audit history as first-class views.

The PDF shows two concept wireframes (concept only; all values fictional; the approval is not a live biometric prompt):

**ORBITLOOM / HOME**, a stack of cards:
- Mac connected
- Today
- Recovery 86% | Sleep 7h 42m
- Focus 3h 24m
- Pending approvals: 1
- Tasks and daily briefing
- Tab bar: Home · AI · Devices · Flows

**LIFEGUARD / APPROVAL**, a stack of cards:
- Run project tests
- Repository: SomethingAI
- Snapshot: 8f2a...
- Network: disabled
- Host credentials: unavailable
- Timeout: 60s | Expires: 5m
- **Approve with passkey** (primary, highlighted)
- Reject action

### Interaction states

Pending, denied, expired, authorized, running, succeeded, failed and outcome unknown. Show the exact approved parameters and snapshot; never show success until the executor reports it. Device offline states must clearly indicate that execution is unavailable.

---

## 06 — Implementation roadmap

### V0.1 / Secure agent (initial two-week target)

- Create monorepo and independent LifeGuard Python package; establish tests and demo fixtures.
- Spike private HTTPS, iPhone Home Screen passkeys, Ollama typed output and container runtime.
- Build FastAPI, SQLite migrations, static Next.js dashboard and manual registered actions.
- Implement registry, policy, challenge issuance, WebAuthn verification and atomic approval consumption.
- Add local AI proposer, isolated test adapter, approval inbox, audit history and emergency stop.
- Run security tests; deploy private app and publish isolated real-engine demo.

### V0.2 / Career intelligence

- Integrate public Greenhouse, Lever and Ashby job boards; normalize, deduplicate and match against resume. Flag only disclosed sponsorship restrictions; unknown remains unknown.
- Persist schedule and run state; on wake, consolidate missed scans and generate a fresh briefing when applicable. Test Web Push; use ntfy only if needed.
- Track applications and follow-ups; user reviews external submissions.

### V0.3 / Personal intelligence

Integrate WHOOP API, ActivityWatch, daily briefing, scoped FTS5 search and journal. Expand assistant tools only after policy tests pass.

### V1.0 / Full ecosystem

Integrate ByteScroll and SomethingAI, then finance, grocery and price modules. Reuse LifeGuard for sensitive workflow actions.

*The two-week initial target is ambitious. Release gates take precedence over dates. Mac sleep delays local tasks; always-on hardware is optional later.*

---

## 07 — Engineering contracts and demo

### Repository structure

```
apps/web, apps/api, apps/demo
packages/lifeguard/{registry, policies, approvals,
executor, adapters, audit, tests}
integrations/{whoop, macos, career, bytescroll, somethingai}
infrastructure, docs, README.md
```

### Minimal data and API contracts

| Record / endpoint | Purpose |
|---|---|
| actions / approvals | Canonical payload, fingerprint, nonce, credential, expiry, status and consumed timestamp. |
| executions / audit | Unique approval reference, state, adapter, result digest, sanitized output and timestamps. |
| `POST /proposals` | Validate typed model proposal; return reviewable action. |
| `POST /approvals/challenge` | Issue bound WebAuthn challenge for authenticated user. |
| `POST /approvals/verify` | Verify assertion and atomically claim approved action. |
| `GET /executions/{id}` | Return scoped status and sanitized result. |

### Public demo

Use the same LifeGuard package with scripted proposals and fake adapters, isolated from private data and credentials. Provide a guided security playground and two-minute video. Browser CSP and real container isolation are tested separately; fake adapters do not prove host isolation.

### Release gates

Reject unknown actions, modified arguments, expired or replayed approvals, concurrent claims and unauthorized reads. Test malicious content, external image blocking, credential isolation, timeout cleanup, crash recovery and emergency stop. Use Pytest, Hypothesis, Playwright and GitHub Actions.

*Open questions: passkey support in installed PWA, local model reliability, container performance, Web Push delivery and WHOOP access. Target zero additional subscription fees, excluding existing subscriptions, hardware and electricity.*
