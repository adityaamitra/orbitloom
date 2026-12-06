"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";
import { useState } from "react";
import { api } from "../../lib/api";
import { describeError } from "../../lib/messages";
import { getPasskey } from "../../lib/webauthn";

export default function Login() {
  const router = useRouter();
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function signIn() {
    setBusy(true);
    setError(null);
    try {
      const start = await api<{ challenge_id: string; publicKey: Record<string, unknown> }>(
        "/auth/login/options",
        { method: "POST" },
      );
      const credential = await getPasskey(start.publicKey);
      await api("/auth/login/verify", {
        method: "POST",
        body: { challenge_id: start.challenge_id, credential },
      });
      router.replace("/");
    } catch (err) {
      setError(describeError(err, "login"));
    } finally {
      setBusy(false);
    }
  }

  return (
    <>
      <h1>Sign in</h1>
      <section className="card">
        <p>Use the passkey you set up for Orbitloom. Face ID will confirm it&apos;s you.</p>
        {error && <p className="error">{error}</p>}
        <button type="button" className="primary" disabled={busy} onClick={signIn}>
          Sign in with passkey
        </button>
        <Link className="button" href="/enroll">
          Set up a passkey instead
        </Link>
      </section>
    </>
  );
}
