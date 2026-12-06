import { afterEach, describe, expect, it, vi } from "vitest";
import { ApiError, api } from "../lib/api";

function respond(status: number, body: string | null, contentType = "application/json") {
  return vi.fn(async () => new Response(body, { status, headers: { "content-type": contentType } }));
}

afterEach(() => vi.unstubAllGlobals());

describe("api()", () => {
  it("sends JSON with the CSRF header, same-origin credentials and no caching", async () => {
    const fetchMock = respond(200, '{"ok":true}');
    vi.stubGlobal("fetch", fetchMock);
    await expect(api("/proposals", { method: "POST", body: { a: 1 } })).resolves.toEqual({ ok: true });
    const [path, init] = fetchMock.mock.calls[0] as unknown as [string, RequestInit];
    expect(path).toBe("/proposals");
    const headers = new Headers(init.headers);
    expect(headers.get("X-Orbitloom-Request")).toBe("1");
    expect(headers.get("Content-Type")).toBe("application/json");
    expect(init.credentials).toBe("same-origin");
    expect(init.cache).toBe("no-store");
    expect(init.redirect).toBe("error");
    expect(init.body).toBe('{"a":1}');
  });

  it("sends an empty JSON object for bodyless POSTs", async () => {
    const fetchMock = respond(204, null);
    vi.stubGlobal("fetch", fetchMock);
    await expect(api("/auth/logout", { method: "POST" })).resolves.toBeUndefined();
    const init = (fetchMock.mock.calls[0] as unknown as [string, RequestInit])[1];
    expect(init.body).toBe("{}");
  });

  it.each(["https://evil.example/x", "//evil.example/x", "proposals", "/\\evil.example"])(
    "refuses non-same-origin path %s",
    async (path) => {
      vi.stubGlobal("fetch", respond(200, "{}"));
      await expect(api(path)).rejects.toThrow(/same-origin/);
    },
  );

  it("turns {error} responses into ApiError with code and status", async () => {
    vi.stubGlobal("fetch", respond(409, '{"error":"already_approved"}'));
    const err = (await api("/approvals/challenge", { method: "POST", body: {} }).catch((e) => e)) as ApiError;
    expect(err).toBeInstanceOf(ApiError);
    expect(err.code).toBe("already_approved");
    expect(err.status).toBe(409);
  });

  it("treats non-JSON responses as an error", async () => {
    vi.stubGlobal("fetch", respond(502, "<html>Bad Gateway</html>", "text/html"));
    const err = (await api("/healthz").catch((e) => e)) as ApiError;
    expect(err).toBeInstanceOf(ApiError);
    expect(err.code).toBe("bad_response");
  });
});
