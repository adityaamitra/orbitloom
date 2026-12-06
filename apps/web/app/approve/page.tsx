"use client";

import { useRouter, useSearchParams } from "next/navigation";
import { Suspense, useEffect, useState } from "react";
import { Review, type ReviewData } from "../../components/Review";
import { api } from "../../lib/api";
import { describeError } from "../../lib/messages";
import { getPasskey } from "../../lib/webauthn";

export default function ApprovePage() {
  return (
    <Suspense fallback={<p className="muted">Loading…</p>}>
      <Approve />
    </Suspense>
  );
}

function Approve() {
  const router = useRouter();
  const id = useSearchParams().get("id") ?? "";
  const [review, setReview] = useState<ReviewData | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    let live = true;
    api<ReviewData>(`/proposals/${encodeURIComponent(id)}`)
      .then((data) => live && setReview(data))
      .catch((err) => live && setError(describeError(err, "approve")));
    return () => {
      live = false;
    };
  }, [id]);

  async function approve() {
    setBusy(true);
    setError(null);
    try {
      const start = await api<{ approval_id: string; publicKey: Record<string, unknown> }>(
        "/approvals/challenge",
        { method: "POST", body: { proposal_id: id } },
      );
      const credential = await getPasskey(start.publicKey);
      const done = await api<{ execution_id: string }>("/approvals/verify", {
        method: "POST",
        body: { approval_id: start.approval_id, credential },
      });
      router.replace(`/execution?id=${encodeURIComponent(done.execution_id)}`);
    } catch (err) {
      setError(describeError(err, "approve"));
    } finally {
      setBusy(false);
    }
  }

  async function reject() {
    setBusy(true);
    setError(null);
    try {
      await api(`/proposals/${encodeURIComponent(id)}/deny`, { method: "POST" });
      router.replace("/");
    } catch (err) {
      setError(describeError(err, "approve"));
    } finally {
      setBusy(false);
    }
  }

  return (
    <>
      <h1>LifeGuard approval</h1>
      {review && <Review review={review} />}
      {error && <p className="error">{error}</p>}
      {review && (
        <>
          <button type="button" className="primary" disabled={busy} onClick={approve}>
            Approve with passkey
          </button>
          <button type="button" disabled={busy} onClick={reject}>
            Reject action
          </button>
        </>
      )}
    </>
  );
}
