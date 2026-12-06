import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";
import { Review } from "../components/Review";

afterEach(cleanup);

const review = {
  proposal_id: "p1",
  action: "repo.run_tests",
  description: "Run a repository's test suite in a disposable container (no network).",
  arguments: { repository: '<img src=x onerror="alert(1)">', timeout_seconds: 60 },
  target: "orbit-mac.example.ts.net",
  risk: "high",
  policy_version: "2026-12-05.1",
  fingerprint: "ab".repeat(32),
  expires_at: "2026-12-05T12:30:00+00:00",
};

describe("Review (blueprint 05: show the exact action and risk)", () => {
  it("shows every argument, the target, risk and fingerprint", () => {
    render(<Review review={review} />);
    expect(screen.getByText("repo.run_tests")).toBeTruthy();
    expect(screen.getByText("timeout_seconds")).toBeTruthy();
    expect(screen.getByText("60")).toBeTruthy();
    expect(screen.getByText("orbit-mac.example.ts.net")).toBeTruthy();
    expect(screen.getByText(/high/i)).toBeTruthy();
    expect(screen.getByText(/abab/)).toBeTruthy();
  });

  it("renders untrusted values as text, never HTML", () => {
    const { container } = render(<Review review={review} />);
    expect(container.querySelector("img")).toBeNull();
    expect(screen.getByText('<img src=x onerror="alert(1)">')).toBeTruthy();
  });
});
