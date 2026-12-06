/** The exact action being approved (blueprint 05). All values render as text. */

export type ReviewData = {
  proposal_id: string;
  action: string;
  description: string;
  arguments: Record<string, unknown>;
  target: string;
  risk: string;
  policy_version: string;
  fingerprint: string;
  expires_at: string;
};

function show(value: unknown): string {
  return typeof value === "string" ? value : JSON.stringify(value);
}

export function Review({ review }: { review: ReviewData }) {
  const fingerprint = review.fingerprint.match(/.{1,8}/g)?.join(" ") ?? review.fingerprint;
  return (
    <section className="card review" aria-label="Action to approve">
      <h2 className="mono">{review.action}</h2>
      <p className="muted">{review.description}</p>
      <dl>
        {Object.entries(review.arguments).map(([key, value]) => (
          <div className="row" key={key}>
            <dt className="mono">{key}</dt>
            <dd className="mono">{show(value)}</dd>
          </div>
        ))}
        <div className="row">
          <dt>Target</dt>
          <dd className="mono">{review.target}</dd>
        </div>
        <div className="row">
          <dt>Risk</dt>
          <dd className={review.risk === "high" ? "risk-high" : undefined}>{review.risk}</dd>
        </div>
        <div className="row">
          <dt>Expires</dt>
          <dd>{new Date(review.expires_at).toLocaleTimeString()}</dd>
        </div>
        <div className="row">
          <dt>Fingerprint</dt>
          <dd className="mono small">{fingerprint}</dd>
        </div>
      </dl>
    </section>
  );
}
