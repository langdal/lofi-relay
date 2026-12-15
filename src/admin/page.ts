import { randomToken } from "../crypto";

const STYLE = `
:root{color-scheme:light dark;font-family:system-ui,sans-serif;line-height:1.4}
body{margin:0 auto;max-width:42rem;padding:1rem}
h1{font-size:1.4rem}h2{font-size:1.1rem;margin-top:2rem;border-bottom:1px solid #8884;padding-bottom:.3rem}
button,input{font:inherit;padding:.5rem .7rem;margin:.2rem .2rem .2rem 0;max-width:100%;box-sizing:border-box}
input{border:1px solid #8888;border-radius:6px;min-width:12rem}
button{border:1px solid #8888;border-radius:6px;background:#8881;cursor:pointer}
.card{border:1px solid #8884;border-radius:8px;padding:.7rem;margin:.6rem 0}
.row{display:flex;flex-wrap:wrap;gap:.3rem;align-items:center;justify-content:space-between}
.muted{opacity:.7;font-size:.9rem}.err{color:#c0392b}code{word-break:break-all}
.danger{border-color:#c0392b;color:#c0392b}
`;

const SCRIPT = String.raw`
"use strict";
const $ = (id) => document.getElementById(id);
const app = $("app");
const b2a = (buf) => { let s = ""; for (const b of new Uint8Array(buf)) s += String.fromCharCode(b); return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, ""); };
const a2b = (s) => { s = s.replace(/-/g, "+").replace(/_/g, "/"); s += "=".repeat((4 - (s.length % 4)) % 4); const bin = atob(s); const u = new Uint8Array(bin.length); for (let i = 0; i < bin.length; i++) u[i] = bin.charCodeAt(i); return u.buffer; };

function el(tag, props, ...kids) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (k === "onclick") e.addEventListener("click", guard(v)); else if (k === "class") e.className = v; else e.setAttribute(k, v);
  }
  for (const kid of kids) e.append(kid);
  return e;
}
async function api(method, path, body, headers) {
  const res = await fetch("/admin/api/" + path, {
    method, credentials: "same-origin",
    headers: Object.assign({ "X-Admin": "1" }, body === undefined ? {} : { "Content-Type": "application/json" }, headers || {}),
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  if (!res.ok) { const e = new Error("HTTP " + res.status); e.status = res.status; throw e; }
  return res.status === 204 ? null : res.json();
}
// Wraps an action: failures are shown, a 401 sends the user back to sign-in.
function guard(fn) {
  return async (...a) => {
    try { await fn(...a); }
    catch (e) { if (e && e.status === 401) return start(); fail("Failed: " + (e && e.message)); }
  };
}
function fail(msg) { const n = $("msg"); if (n) n.textContent = msg; }
function fmtBytes(n) { return n < 1024 ? n + " B" : n < 1048576 ? (n / 1024).toFixed(1) + " KiB" : (n / 1048576).toFixed(1) + " MiB"; }

function creationOptions(o) {
  o.challenge = a2b(o.challenge); o.user.id = a2b(o.user.id);
  (o.excludeCredentials || []).forEach((c) => { c.id = a2b(c.id); });
  return o;
}
function requestOptions(o) {
  o.challenge = a2b(o.challenge);
  (o.allowCredentials || []).forEach((c) => { c.id = a2b(c.id); });
  return o;
}
async function registerPasskey(setupCode, name) {
  const opts = await api("POST", "passkeys/register/options", undefined, { "X-Setup-Code": setupCode });
  const cred = await navigator.credentials.create({ publicKey: creationOptions(opts) });
  const r = cred.response;
  await api("POST", "passkeys/register/verify", {
    setupCode, name,
    response: {
      id: cred.id, rawId: b2a(cred.rawId), type: cred.type, clientExtensionResults: cred.getClientExtensionResults(),
      authenticatorAttachment: cred.authenticatorAttachment || undefined,
      response: { clientDataJSON: b2a(r.clientDataJSON), attestationObject: b2a(r.attestationObject), transports: r.getTransports ? r.getTransports() : [] },
    },
  });
}
async function signIn() {
  const opts = await api("POST", "login/options");
  const cred = await navigator.credentials.get({ publicKey: requestOptions(opts) });
  const r = cred.response;
  await api("POST", "login/verify", {
    response: {
      id: cred.id, rawId: b2a(cred.rawId), type: cred.type, clientExtensionResults: cred.getClientExtensionResults(),
      authenticatorAttachment: cred.authenticatorAttachment || undefined,
      response: { clientDataJSON: b2a(r.clientDataJSON), authenticatorData: b2a(r.authenticatorData), signature: b2a(r.signature), userHandle: r.userHandle ? b2a(r.userHandle) : undefined },
    },
  });
}

function showSignIn(hasPasskeys) {
  app.replaceChildren();
  const code = el("input", { id: "setup-code", type: "password", placeholder: "Setup code", autocomplete: "off" });
  const name = el("input", { id: "passkey-name", placeholder: "Name this device", value: "This device" });
  const register = el("button", { id: "register", onclick: async () => {
    try { await registerPasskey(code.value, name.value); await signIn(); await showAdmin(); }
    catch (e) { fail(e.status === 401 ? "Wrong setup code." : "Could not register: " + e.message); }
  } }, "Register this device");
  if (hasPasskeys) {
    app.append(el("button", { id: "sign-in", onclick: async () => {
      try { await signIn(); await showAdmin(); } catch (e) { fail("Sign-in failed: " + e.message); }
    } }, "Sign in with passkey"));
    app.append(el("h2", {}, "Add a passkey"));
  } else {
    app.append(el("p", {}, "No passkey is registered yet. Enter the setup code you chose when you deployed to register this device."));
  }
  app.append(code, name, register, el("p", { id: "msg", class: "err" }));
}

async function showAdmin() {
  let households, usage, passkeys;
  try {
    [households, usage, passkeys] = await Promise.all([api("GET", "households"), api("GET", "usage"), api("GET", "passkeys")]);
  } catch (e) { if (e.status === 401) return start(); throw e; }
  app.replaceChildren();
  app.append(el("button", { id: "sign-out", onclick: async () => { await api("POST", "logout"); start(); } }, "Sign out"));

  app.append(el("h2", {}, "Households"));
  if (!households.households.length) app.append(el("p", { class: "muted" }, "None yet."));
  for (const h of households.households) {
    const total = h.bytes.records + h.bytes.blobs + h.bytes.shares;
    const card = el("div", { class: "card", "data-household": h.id },
      el("div", {}, el("strong", {}, h.app || "unknown app"), " ", el("code", {}, h.id.slice(0, 8))),
      el("div", { class: "muted" }, "Storage " + fmtBytes(total) + " (records " + fmtBytes(h.bytes.records) + ", blobs " + fmtBytes(h.bytes.blobs) + ", shares " + fmtBytes(h.bytes.shares) + ")"),
      el("div", { class: "muted" }, "Last activity " + (h.lastActivityAt || "never") + " - created " + h.createdAt),
    );
    for (const d of h.devices || []) {
      card.append(el("div", { class: "row" }, el("span", {}, d.label + " (" + d.shortId + ")"),
        el("button", { onclick: async () => { if (confirm("Remove device " + d.label + "?")) { await api("DELETE", "households/" + encodeURIComponent(h.id) + "/devices/" + encodeURIComponent(d.id)); showAdmin(); } } }, "Remove")));
    }
    const confirmBox = el("input", { placeholder: "Type " + h.id.slice(0, 8) + " to delete" });
    card.append(
      el("div", {}, el("a", { href: "/admin/api/households/" + encodeURIComponent(h.id) + "/export", download: "" }, "Export"), " ",
        el("button", { onclick: async () => { if (confirm("Reset the recovery code of this household?")) { await api("DELETE", "households/" + encodeURIComponent(h.id) + "/recovery-verifier"); showAdmin(); } } }, "Reset recovery")),
      el("div", {}, confirmBox, el("button", { class: "danger", onclick: async () => {
        if (confirmBox.value !== h.id.slice(0, 8)) return fail("Type the first 8 characters of the household id to delete it.");
        await api("DELETE", "households/" + encodeURIComponent(h.id)); showAdmin();
      } }, "Delete household")),
    );
    app.append(card);
  }

  app.append(el("h2", {}, "New household code"));
  const out = el("div", { id: "code-out" });
  app.append(el("button", { id: "new-code", onclick: async () => {
    const r = await api("POST", "household-codes");
    // The app asks for both; the server address is this page's own origin.
    const copyRow = (label, id, value) => el("div", {}, label + " ", el("code", { id }, value), " ",
      el("button", { onclick: () => navigator.clipboard.writeText(value) }, "Copy"));
    out.replaceChildren(copyRow("Server address:", "server-address", location.origin),
      copyRow("Code:", "household-code", r.code),
      el("div", { class: "muted" }, "Paste both into the app's server setup. The code is one time, valid for 7 days."));
  } }, "Make a household code"), out);

  app.append(el("h2", {}, "Usage"), el("p", { class: "muted" }, "Estimate, counted by this relay. For exact figures see the ",
    el("a", { href: "https://dash.cloudflare.com/", rel: "noreferrer noopener" }, "Cloudflare dashboard"), "."));
  app.append(el("div", {}, "Requests today: " + usage.requests + " of " + usage.limits.requests),
    el("div", {}, "Rows written today: " + usage.rowsWritten + " of " + usage.limits.rowsWritten),
    el("div", {}, "Stored: " + fmtBytes(usage.storageBytes)));

  app.append(el("h2", {}, "Passkeys"));
  for (const p of passkeys.passkeys) {
    app.append(el("div", { class: "row" }, el("span", {}, p.name),
      el("button", { onclick: async () => { if (confirm("Remove passkey " + p.name + "?")) { await api("DELETE", "passkeys/" + encodeURIComponent(p.id)); showAdmin(); } } }, "Remove")));
  }
  const code = el("input", { id: "add-setup-code", type: "password", placeholder: "Setup code", autocomplete: "off" });
  const name = el("input", { id: "add-passkey-name", placeholder: "Name this device" });
  app.append(code, name, el("button", { id: "add-passkey", onclick: async () => {
    try { await registerPasskey(code.value, name.value); showAdmin(); } catch (e) { fail(e.status === 401 ? "Wrong setup code." : "Could not register: " + e.message); }
  } }, "Add a passkey"), el("p", { id: "msg", class: "err" }));
}

async function start() {
  try { await api("GET", "households"); await showAdmin(); return; } catch (e) { if (e.status !== 401) { app.textContent = "Error: " + e.message; return; } }
  // Not signed in: which door depends on whether any passkey exists. That is not secret, so /login/options carries it.
  const probe = await api("POST", "login/options");
  showSignIn(!!probe.hasPasskeys);
}
start();
`;

/** The admin page: plain HTML and one inline script, allowed by a per-response CSP nonce. */
export function adminPage(): Response {
  const nonce = randomToken();
  const html = `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex"><title>lofi-relay admin</title>
<style nonce="${nonce}">${STYLE}</style></head>
<body><h1>lofi-relay</h1><div id="app">Loading...</div>
<script nonce="${nonce}">${SCRIPT}</script></body></html>`;
  return new Response(html, {
    headers: {
      "Content-Type": "text/html; charset=utf-8",
      "Cache-Control": "no-store",
      "Content-Security-Policy": `default-src 'none'; script-src 'nonce-${nonce}'; style-src 'nonce-${nonce}'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'`,
      "X-Content-Type-Options": "nosniff",
      "Referrer-Policy": "no-referrer",
    },
  });
}
