import { afterEach, describe, expect, it, vi } from "vitest";
import {
  b64urlToBytes,
  bytesToB64url,
  credentialToJSON,
  toCreationOptions,
  toRequestOptions,
} from "../lib/webauthn";

const bytes = (...n: number[]) => new Uint8Array(n);

afterEach(() => {
  vi.unstubAllGlobals();
});

describe("base64url", () => {
  it("round-trips arbitrary bytes without padding or +/", () => {
    const data = bytes(0, 251, 255, 62, 63, 1);
    const text = bytesToB64url(data);
    expect(text).not.toMatch(/[+/=]/);
    expect(Array.from(b64urlToBytes(text))).toEqual(Array.from(data));
  });

  it("rejects invalid characters", () => {
    expect(() => b64urlToBytes("ab$c")).toThrow();
    expect(() => b64urlToBytes("ab+c")).toThrow();
  });
});

describe("option conversion (fallback when the browser has no JSON parser)", () => {
  it("converts creation options binary fields", () => {
    const options = toCreationOptions({
      rp: { id: "orbit-mac.example.ts.net", name: "Orbitloom" },
      user: { id: bytesToB64url(bytes(1, 2)), name: "owner", displayName: "owner" },
      challenge: bytesToB64url(bytes(9, 9, 9)),
      pubKeyCredParams: [{ type: "public-key", alg: -7 }],
      excludeCredentials: [{ id: bytesToB64url(bytes(7)), type: "public-key" }],
      authenticatorSelection: { residentKey: "required", userVerification: "required" },
    });
    expect(Array.from(new Uint8Array(options.challenge as ArrayBuffer))).toEqual([9, 9, 9]);
    expect(Array.from(new Uint8Array(options.user.id as ArrayBuffer))).toEqual([1, 2]);
    const excluded = options.excludeCredentials![0].id as ArrayBuffer;
    expect(Array.from(new Uint8Array(excluded))).toEqual([7]);
    expect(options.authenticatorSelection?.userVerification).toBe("required");
  });

  it("converts request options binary fields", () => {
    const options = toRequestOptions({
      rpId: "orbit-mac.example.ts.net",
      challenge: bytesToB64url(bytes(4, 5)),
      allowCredentials: [{ id: bytesToB64url(bytes(6)), type: "public-key" }],
      userVerification: "required",
    });
    expect(Array.from(new Uint8Array(options.challenge as ArrayBuffer))).toEqual([4, 5]);
    expect(options.allowCredentials![0].id).toBeInstanceOf(ArrayBuffer);
    expect(options.userVerification).toBe("required");
  });

  it("uses the browser's own JSON parser when available", () => {
    const parsed = { challenge: new ArrayBuffer(1) };
    const parse = vi.fn(() => parsed);
    vi.stubGlobal("PublicKeyCredential", { parseRequestOptionsFromJSON: parse });
    const json = { challenge: "AA", rpId: "x.y" };
    expect(toRequestOptions(json)).toBe(parsed);
    expect(parse).toHaveBeenCalledWith(json);
  });
});

describe("credentialToJSON", () => {
  it("encodes an assertion", () => {
    const cred = {
      id: bytesToB64url(bytes(1)),
      rawId: bytes(1).buffer,
      type: "public-key",
      authenticatorAttachment: "platform",
      getClientExtensionResults: () => ({}),
      response: {
        clientDataJSON: bytes(2).buffer,
        authenticatorData: bytes(3).buffer,
        signature: bytes(4).buffer,
        userHandle: bytes(5).buffer,
      },
    } as unknown as PublicKeyCredential;
    expect(credentialToJSON(cred)).toEqual({
      id: "AQ",
      rawId: "AQ",
      type: "public-key",
      authenticatorAttachment: "platform",
      clientExtensionResults: {},
      response: { clientDataJSON: "Ag", authenticatorData: "Aw", signature: "BA", userHandle: "BQ" },
    });
  });

  it("encodes an attestation", () => {
    const cred = {
      id: "AQ",
      rawId: bytes(1).buffer,
      type: "public-key",
      authenticatorAttachment: null,
      getClientExtensionResults: () => ({}),
      response: {
        clientDataJSON: bytes(2).buffer,
        attestationObject: bytes(3).buffer,
        getTransports: () => ["internal", "hybrid"],
      },
    } as unknown as PublicKeyCredential;
    const json = credentialToJSON(cred) as { response: Record<string, unknown> };
    expect(json.response).toEqual({
      clientDataJSON: "Ag",
      attestationObject: "Aw",
      transports: ["internal", "hybrid"],
    });
  });
});
