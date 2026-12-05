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
  const data = await res.json();
  if (!res.ok) throw Object.assign(new Error(data.error || data.detail || res.statusText), { data });
  return data;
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
    log(`${label}: FAILED`, err.data || `${err.name}: ${err.message}`);
  }
}

document.getElementById("register").addEventListener("click", () =>
  run("Register", async () => {
    const options = await post("/register/options");
    const cred = await navigator.credentials.create({ publicKey: creationOptions(options) });
    return post("/register/verify", { credential: credentialToJSON(cred), standalone });
  }),
);

document.getElementById("login").addEventListener("click", () =>
  run("Sign in", async () => {
    const options = await post("/login/options");
    const cred = await navigator.credentials.get({ publicKey: requestOptions(options) });
    return post("/login/verify", { credential: credentialToJSON(cred), standalone });
  }),
);

document.getElementById("clear").addEventListener("click", () => {
  logEl.textContent = "";
});

if (!window.PublicKeyCredential) log("Unsupported", "WebAuthn is not available in this context.");
