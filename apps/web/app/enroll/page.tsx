"use client";

import Link from "next/link";
import { type FormEvent, useState } from "react";
import { api } from "../../lib/api";
import { describeError } from "../../lib/messages";
import { createPasskey } from "../../lib/webauthn";

export default function Enroll() {
  const [userId, setUserId] = useState("");
  const [code, setCode] = useState("");
  const [label, setLabel] = useState("iPhone");
  const [error, setError] = useState<string | null>(null);
  const [done, setDone] = useState(false);
  const [busy, setBusy] = useState(false);

  async function enrol(event: FormEvent) {
    event.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const start = await api<{ challenge_id: string; publicKey: Record<string, unknown> }>(
        "/auth/enroll/options",
        { method: "POST", body: { user_id: userId, code: code.trim() } },
      );
      const credential = await createPasskey(start.publicKey);
      await api("/auth/enroll/verify", {
        method: "POST",
        body: { challenge_id: start.challenge_id, credential, label },
      });
      setDone(true);
    } catch (err) {
      setError(describeError(err, "enrol"));
    } finally {
      setBusy(false);
    }
  }

  if (done) {
    return (
      <>
        <h1>Passkey created</h1>
        <section className="card">
          <p>Now sign in with it.</p>
          <Link className="button primary" href="/login">
            Sign in
          </Link>
        </section>
      </>
    );
  }

  return (
    <>
      <h1>Set up a passkey</h1>
      <form className="card" onSubmit={enrol}>
        <p className="muted small">
          On the Mac, run <span className="mono">python -m lifeguard enroll-code</span> and enter the
          code here. It works once and expires in 10 minutes.
        </p>
        <label htmlFor="user">User</label>
        <input
          id="user"
          required
          pattern="[a-z0-9][a-z0-9._\-]{0,63}"
          autoCapitalize="none"
          autoCorrect="off"
          value={userId}
          onChange={(e) => setUserId(e.target.value)}
        />
        <label htmlFor="code">Enrolment code</label>
        <input
          id="code"
          required
          autoCapitalize="characters"
          autoCorrect="off"
          autoComplete="one-time-code"
          value={code}
          onChange={(e) => setCode(e.target.value)}
        />
        <label htmlFor="label">Name this passkey</label>
        <input id="label" required maxLength={64} value={label} onChange={(e) => setLabel(e.target.value)} />
        {error && <p className="error">{error}</p>}
        <button type="submit" className="primary" disabled={busy}>
          Create passkey
        </button>
      </form>
    </>
  );
}
