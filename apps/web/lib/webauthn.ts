/**
 * Browser side of the passkey ceremonies. Converts the server's JSON options to the
 * binary form navigator.credentials needs, and the resulting credential back to JSON.
 * Uses the browser's own PublicKeyCredential JSON helpers when present (Safari 18+),
 * falling back to manual conversion.
 */

type Json = Record<string, unknown>;
type Descriptor = { id: string; type: string; transports?: string[] };

const B64URL = /^[A-Za-z0-9_-]*$/;

export function b64urlToBytes(text: string): Uint8Array {
  if (!B64URL.test(text)) throw new Error("invalid base64url");
  const padded = text.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (text.length % 4)) % 4);
  const binary = atob(padded);
  return Uint8Array.from(binary, (c) => c.charCodeAt(0));
}

export function bytesToB64url(data: ArrayBuffer | Uint8Array): string {
  const view = data instanceof Uint8Array ? data : new Uint8Array(data);
  let binary = "";
  for (const byte of view) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function buffer(text: string): ArrayBuffer {
  const bytes = b64urlToBytes(text);
  return bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength) as ArrayBuffer;
}

function descriptors(list: unknown): PublicKeyCredentialDescriptor[] {
  return ((list as Descriptor[] | undefined) ?? []).map((d) => ({
    ...d,
    type: "public-key",
    id: buffer(d.id),
    transports: d.transports as AuthenticatorTransport[] | undefined,
  }));
}

type PKCStatic = {
  parseCreationOptionsFromJSON?: (json: Json) => PublicKeyCredentialCreationOptions;
  parseRequestOptionsFromJSON?: (json: Json) => PublicKeyCredentialRequestOptions;
};

function nativeHelpers(): PKCStatic | undefined {
  return (globalThis as unknown as { PublicKeyCredential?: PKCStatic }).PublicKeyCredential;
}

export function toCreationOptions(json: Json): PublicKeyCredentialCreationOptions {
  const native = nativeHelpers()?.parseCreationOptionsFromJSON;
  if (native) return native(json);
  const user = json.user as { id: string; name: string; displayName: string };
  return {
    ...(json as unknown as PublicKeyCredentialCreationOptions),
    challenge: buffer(json.challenge as string),
    user: { ...user, id: buffer(user.id) },
    excludeCredentials: descriptors(json.excludeCredentials),
  };
}

export function toRequestOptions(json: Json): PublicKeyCredentialRequestOptions {
  const native = nativeHelpers()?.parseRequestOptionsFromJSON;
  if (native) return native(json);
  return {
    ...(json as unknown as PublicKeyCredentialRequestOptions),
    challenge: buffer(json.challenge as string),
    allowCredentials: descriptors(json.allowCredentials),
  };
}

export function credentialToJSON(cred: PublicKeyCredential): Json {
  const r = cred.response as AuthenticatorResponse & {
    attestationObject?: ArrayBuffer;
    getTransports?: () => string[];
    authenticatorData?: ArrayBuffer;
    signature?: ArrayBuffer;
    userHandle?: ArrayBuffer | null;
  };
  const response: Json = { clientDataJSON: bytesToB64url(r.clientDataJSON) };
  if (r.attestationObject) {
    response.attestationObject = bytesToB64url(r.attestationObject);
    if (r.getTransports) response.transports = r.getTransports();
  } else {
    response.authenticatorData = bytesToB64url(r.authenticatorData!);
    response.signature = bytesToB64url(r.signature!);
    if (r.userHandle) response.userHandle = bytesToB64url(r.userHandle);
  }
  const json: Json = {
    id: cred.id,
    rawId: bytesToB64url(cred.rawId),
    type: cred.type,
    response,
    clientExtensionResults: cred.getClientExtensionResults(),
  };
  if (cred.authenticatorAttachment) json.authenticatorAttachment = cred.authenticatorAttachment;
  return json;
}

export async function createPasskey(options: Json): Promise<Json> {
  const cred = await navigator.credentials.create({ publicKey: toCreationOptions(options) });
  if (!cred) throw new DOMException("No credential returned", "NotAllowedError");
  return credentialToJSON(cred as PublicKeyCredential);
}

export async function getPasskey(options: Json): Promise<Json> {
  const cred = await navigator.credentials.get({ publicKey: toRequestOptions(options) });
  if (!cred) throw new DOMException("No credential returned", "NotAllowedError");
  return credentialToJSON(cred as PublicKeyCredential);
}
