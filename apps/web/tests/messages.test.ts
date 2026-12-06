import { describe, expect, it } from "vitest";
import { ApiError } from "../lib/api";
import { describeError } from "../lib/messages";

const dom = (name: string) => new DOMException("x", name);

describe("describeError", () => {
  it("does not call NotAllowedError a cancellation during enrolment (decision 0001)", () => {
    const text = describeError(dom("NotAllowedError"), "enrol");
    expect(text).toMatch(/already have/i);
    expect(text).not.toMatch(/cancel/i);
  });

  it("calls NotAllowedError a cancel or timeout elsewhere", () => {
    expect(describeError(dom("NotAllowedError"), "approve")).toMatch(/cancel|timed out/i);
  });

  it("explains duplicate passkeys", () => {
    expect(describeError(dom("InvalidStateError"), "enrol")).toMatch(/already/i);
  });

  it("explains an address mismatch", () => {
    expect(describeError(dom("SecurityError"), "login")).toMatch(/address/i);
  });

  it.each([
    ["device_mismatch", /signed in with/i],
    ["emergency_stop", /emergency stop/i],
    ["already_approved", /already approved/i],
    ["expired", /expired/i],
    ["invalid_code", /code/i],
    ["rate_limited", /too many/i],
    ["not_signed_in", /sign in/i],
  ])("maps %s", (code, pattern) => {
    expect(describeError(new ApiError(code, 400), "approve")).toMatch(pattern);
  });

  it("falls back for unknown codes and errors", () => {
    expect(describeError(new ApiError("weird_code", 500), "approve")).toMatch(/weird_code/);
    expect(describeError(new Error("boom"), "approve")).toMatch(/something went wrong/i);
  });
});
