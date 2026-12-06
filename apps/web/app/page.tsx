"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";
import { type FormEvent, useCallback, useEffect, useState } from "react";
import type { ReviewData } from "../components/Review";
import { api } from "../lib/api";
import { describeError } from "../lib/messages";
import { type SessionInfo, useSession } from "../lib/session";
import { getPasskey } from "../lib/webauthn";

export default function Home() {
  const state = useSession();
  return (
    <>
      <h1>Orbitloom</h1>
      {state.status === "loading" && <p className="muted">Connecting to your Mac…</p>}
      {state.status === "error" && (
        <p className="error">{describeError(state.error, "login")}</p>
      )}
      {state.status === "signed_out" && (
        <section className="card">
          <p>Sign in with your passkey to review and approve actions.</p>
          <Link className="button primary" href="/login">
            Sign in
          </Link>
          <Link className="button" href="/enroll">
            Set up a passkey
          </Link>
        </section>
      )}
      {state.status === "signed_in" && <SignedIn session={state.session} />}
    </>
  );
}

function SignedIn({ session }: { session: SessionInfo }) {
  const router = useRouter();
  const [proposals, setProposals] = useState<ReviewData[] | null>(null);
  const [stopActive, setStopActive] = useState<boolean | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [repository, setRepository] = useState("");
  const [timeout, setTimeoutSeconds] = useState("60");

  const refresh = useCallback(async () => {
    try {
      const [inbox, stop] = await Promise.all([
        api<{ proposals: ReviewData[] }>("/proposals?status=open"),
        api<{ active: boolean }>("/emergency-stop"),
      ]);
      setProposals(inbox.proposals);
      setStopActive(stop.active);
    } catch (err) {
      setError(describeError(err, "approve"));
    }
  }, []);

  useEffect(() => {
    // Load the inbox and stop state once this view mounts.
    // eslint-disable-next-line react-hooks/set-state-in-effect
    void refresh();
  }, [refresh]);

  async function run(action: () => Promise<void>, context: "approve" | "step_up") {
    setBusy(true);
    setError(null);
    try {
      await action();
    } catch (err) {
      setError(describeError(err, context));
    } finally {
      setBusy(false);
    }
  }

  const propose = (event: FormEvent) => {
    event.preventDefault();
    void run(async () => {
      const review = await api<ReviewData>("/proposals", {
        method: "POST",
        body: {
          proposal: {
            action: "repo.run_tests",
            arguments: { repository, timeout_seconds: Number(timeout) },
          },
        },
      });
      router.push(`/approve?id=${encodeURIComponent(review.proposal_id)}`);
    }, "approve");
  };

  const stop = () =>
    run(async () => {
      await api("/emergency-stop", { method: "POST" });
      await refresh();
    }, "approve");

  const clearStop = () =>
    run(async () => {
      const start = await api<{ challenge_id: string; publicKey: Record<string, unknown> }>(
        "/emergency-stop/clear/options",
        { method: "POST" },
      );
      const credential = await getPasskey(start.publicKey);
      await api("/emergency-stop/clear", {
        method: "POST",
        body: { challenge_id: start.challenge_id, credential },
      });
      await refresh();
    }, "step_up");

  const signOut = () =>
    run(async () => {
      await api("/auth/logout", { method: "POST" });
      window.location.reload(); // full reload: no signed-in state survives
    }, "approve");

  return (
    <>
      <p className="muted small">Signed in as {session.user_id}</p>
      {error && <p className="error">{error}</p>}

      <section className="card" aria-label="Emergency stop">
        {stopActive ? (
          <>
            <p className="notice">Emergency stop is ON. Nothing can be approved.</p>
            <button type="button" className="primary" disabled={busy} onClick={clearStop}>
              Clear stop with passkey
            </button>
          </>
        ) : (
          <button type="button" className="danger" disabled={busy || stopActive === null} onClick={stop}>
            Emergency stop
          </button>
        )}
      </section>

      <section className="card" aria-label="Pending approvals">
        <h2>Pending approvals: {proposals?.length ?? "…"}</h2>
        <ul className="inbox">
          {proposals?.map((p) => (
            <li key={p.proposal_id}>
              <Link href={`/approve?id=${encodeURIComponent(p.proposal_id)}`}>
                <span className="mono">{p.action}</span>{" "}
                <span className="muted small">{String(p.arguments.repository ?? "")}</span>
              </Link>
            </li>
          ))}
        </ul>
      </section>

      <form className="card" aria-label="Run project tests" onSubmit={propose}>
        <h2>Run project tests</h2>
        <label htmlFor="repository">Repository</label>
        <input
          id="repository"
          required
          pattern="[a-z0-9][a-z0-9._\-]{0,63}"
          autoCapitalize="none"
          autoCorrect="off"
          value={repository}
          onChange={(e) => setRepository(e.target.value)}
        />
        <label htmlFor="timeout">Timeout (seconds)</label>
        <input
          id="timeout"
          type="number"
          inputMode="numeric"
          min={1}
          max={600}
          required
          value={timeout}
          onChange={(e) => setTimeoutSeconds(e.target.value)}
        />
        <button type="submit" className="primary" disabled={busy || stopActive === true}>
          Review and approve
        </button>
      </form>

      <button type="button" disabled={busy} onClick={signOut}>
        Sign out
      </button>
    </>
  );
}
