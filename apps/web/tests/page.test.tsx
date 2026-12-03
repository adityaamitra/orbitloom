import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";
import Home, { TABS } from "../app/page";

afterEach(cleanup);

describe("Home", () => {
  it("renders the four primary tabs", () => {
    render(<Home />);
    for (const tab of TABS) {
      expect(screen.getByText(tab)).toBeTruthy();
    }
  });

  it("states that execution is unavailable", () => {
    render(<Home />);
    expect(screen.getByText(/nothing can be executed/i)).toBeTruthy();
  });
});
