"use client";

import Link from "next/link";
import { useSearchParams } from "next/navigation";
import { Suspense, useEffect, useState } from "react";
import { api } from "../../lib/api";
import { describeError } from "../../lib/messages";

type ExecutionView = {
  execution_id: string;
  action: string;
  state: string;
  created_at: string;
};

// Blueprint 05: never show success until the executor reports it.
const STATES: Record<string, string> = {
  authorized: "Authorized. Not executed: the executor isn't built yet, so nothing ran.",
  running: "Running…",
  succeeded: "Succeeded (reported by the executor).",
  failed: "Failed (reported by the executor).",
  outcome_unknown: "Outcome unknown. It will not be retried automatically.",
};

export default function ExecutionPage() {
  return (
    <Suspense fallback={<p className="muted">Loading…</p>}>
      <Execution />
    </Suspense>
  );
}

function Execution() {
  const id = useSearchParams().get("id") ?? "";
  const [view, setView] = useState<ExecutionView | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let live = true;
    api<ExecutionView>(`/executions/${encodeURIComponent(id)}`)
      .then((data) => live && setView(data))
      .catch((err) => live && setError(describeError(err, "approve")));
    return () => {
      live = false;
    };
  }, [id]);

  return (
    <>
      <h1>Execution</h1>
      {error && <p className="error">{error}</p>}
      {view && (
        <section className="card">
          <h2 className="mono">{view.action}</h2>
          <p>{STATES[view.state] ?? `State: ${view.state}`}</p>
          <p className="muted small">{new Date(view.created_at).toLocaleString()}</p>
        </section>
      )}
      <Link className="button" href="/">
        Back to Home
      </Link>
    </>
  );
}
