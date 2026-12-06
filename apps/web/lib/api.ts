/**
 * Same-origin JSON client for the Orbitloom API. Every request carries the custom
 * header the server requires on state-changing requests (CSRF protection), sends
 * cookies only to this origin, never follows redirects and never caches.
 */

export class ApiError extends Error {
  constructor(
    public readonly code: string,
    public readonly status: number,
  ) {
    super(code);
    this.name = "ApiError";
  }
}

type Options = { method?: "GET" | "POST"; body?: unknown };

export async function api<T = unknown>(path: string, { method = "GET", body }: Options = {}): Promise<T> {
  if (!path.startsWith("/") || path.startsWith("//") || path.startsWith("/\\")) {
    throw new Error(`api(): only same-origin paths are allowed, got ${path}`);
  }
  const response = await fetch(path, {
    method,
    headers: {
      Accept: "application/json",
      "Content-Type": "application/json",
      "X-Orbitloom-Request": "1",
    },
    body: method === "POST" ? JSON.stringify(body ?? {}) : undefined,
    credentials: "same-origin",
    cache: "no-store",
    redirect: "error",
  });
  if (response.status === 204) return undefined as T;
  let data: unknown;
  try {
    data = await response.json();
  } catch {
    throw new ApiError("bad_response", response.status);
  }
  if (!response.ok) {
    const code = (data as { error?: unknown })?.error;
    throw new ApiError(typeof code === "string" ? code : "http_error", response.status);
  }
  return data as T;
}
