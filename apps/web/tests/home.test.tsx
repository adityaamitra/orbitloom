import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

vi.mock("next/navigation", () => ({
  useRouter: () => ({ push: vi.fn(), replace: vi.fn() }),
  useSearchParams: () => new URLSearchParams(),
  usePathname: () => "/",
}));

import Home from "../app/page";
import { Nav } from "../components/Nav";

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe("Home", () => {
  it("offers sign-in and enrolment when signed out", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => new Response('{"error":"not_signed_in"}', { status: 401 })),
    );
    render(<Home />);
    expect(await screen.findByRole("link", { name: /sign in/i })).toBeTruthy();
    expect(screen.getByRole("link", { name: /set up a passkey/i })).toBeTruthy();
  });

  it("nav has the four primary tabs", () => {
    render(<Nav />);
    for (const tab of ["Home", "Assistant", "Devices", "Flows"]) {
      expect(screen.getByRole("link", { name: tab })).toBeTruthy();
    }
  });
});
