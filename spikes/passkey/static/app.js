"use strict";

const logEl = document.getElementById("log");
const standalone =
  window.matchMedia("(display-mode: standalone)").matches || window.navigator.standalone === true;
document.getElementById("mode").textContent = standalone
  ? "installed Home Screen app (standalone)"
  : "browser tab";

function log(label, value) {
  const text = typeof value === "string" ? value : JSON.stringify(value, null, 2);
  logEl.textContent = `[${new Date().toLocaleTimeString()}] ${label}\n${text}\n\n` + logEl.textContent;
}

const b64urlToBuf = (s) => {
  const pad = "=".repeat((4 - (s.length % 4)) % 4);
  const bin = atob((s + pad).replace(/-/g, "+").replace(/_/g, "/"));
  return Uint8Array.from(bin, (c) => c.charCodeAt(0)).buffer;
};
const bufToB64url = (buf) =>
  btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");

async function post(path, body) {
  const res = await fetch(path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body ?? {}),
  });
  const text = await res.text();
  let data;
  try {
    data = JSON.parse(text);
  } catch {
    throw Object.assign(new Error(`non-JSON response from ${path}`), {
      data: { status: res.status, contentType: res.headers.get("content-type"), body: text.slice(0, 300) },
    });
  }
  if (!res.ok) throw Object.assign(new Error(data.error || data.detail || res.statusText), { data });
  return data;
}

async function step(name, fn) {
  try {
    return await fn();
  } catch (err) {
    err.step = name;
    throw err;
  }
}

function creationOptions(json) {
  return {
    ...json,
    challenge: b64urlToBuf(json.challenge),
    user: { ...json.user, id: b64urlToBuf(json.user.id) },
    excludeCredentials: (json.excludeCredentials || []).map((c) => ({ ...c, id: b64urlToBuf(c.id) })),
  };
}

function requestOptions(json) {
  return {
    ...json,
    challenge: b64urlToBuf(json.challenge),
    allowCredentials: (json.allowCredentials || []).map((c) => ({ ...c, id: b64urlToBuf(c.id) })),
  };
}

function credentialToJSON(cred) {
  const r = cred.response;
  const response = { clientDataJSON: bufToB64url(r.clientDataJSON) };
  if (r.attestationObject) {
    response.attestationObject = bufToB64url(r.attestationObject);
    if (r.getTransports) response.transports = r.getTransports();
  } else {
    response.authenticatorData = bufToB64url(r.authenticatorData);
    response.signature = bufToB64url(r.signature);
    if (r.userHandle) response.userHandle = bufToB64url(r.userHandle);
  }
  return {
    id: cred.id,
    rawId: bufToB64url(cred.rawId),
    type: cred.type,
    response,
    clientExtensionResults: cred.getClientExtensionResults(),
    authenticatorAttachment: cred.authenticatorAttachment ?? undefined,
  };
}

async function run(label, fn) {
  try {
    log(`${label}: result`, await fn());
  } catch (err) {
    log(`${label}: FAILED at "${err.step || "unknown step"}"`, {
      error: `${err.name}: ${err.message}`,
      ...(err.data ? { details: err.data } : {}),
    });
  }
}

document.getElementById("register").addEventListener("click", () =>
  run("Register", async () => {
    const options = await step("1 fetch options", () => post("/register/options"));
    const publicKey = await step("2 decode options", () => creationOptions(options));
    const cred = await step("3 passkey prompt", () => navigator.credentials.create({ publicKey }));
    const credential = await step("4 encode credential", () => credentialToJSON(cred));
    return step("5 server verify", () => post("/register/verify", { credential, standalone }));
  }),
);

document.getElementById("login").addEventListener("click", () =>
  run("Sign in", async () => {
    const options = await step("1 fetch options", () => post("/login/options"));
    const publicKey = await step("2 decode options", () => requestOptions(options));
    const cred = await step("3 passkey prompt", () => navigator.credentials.get({ publicKey }));
    const credential = await step("4 encode credential", () => credentialToJSON(cred));
    return step("5 server verify", () => post("/login/verify", { credential, standalone }));
  }),
);

document.getElementById("clear").addEventListener("click", () => {
  logEl.textContent = "";
});

if (!window.PublicKeyCredential) log("Unsupported", "WebAuthn is not available in this context.");
