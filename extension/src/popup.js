// The extension's popup: sign in, unlock, logins for the open site,
// search, generator, save offers and settings. The master password is used
// only here, to derive keys; it is never stored or sent.
import { generate, entropy, loadOptions, saveOptions } from "./pz/generator.js";
import { api, settings, saveSettings, loadTexts, t, normServer, deviceName, sameServer, consoleOrigin, hostPattern } from "./ext.js";
import { bg, signIn, secondFactor, unlock } from "./client.js";
import { readQR, authenticatorKeys } from "./pz/qr.js";
import { parse as totpParse } from "./pz/totp.js";
import { FEW } from "./pz/creds.js";
import { ART, SYMBOLS, tileArt, kindIcon, picture } from "./pz/art.js";
const app = document.getElementById("app");
let tab = ["site", "all", "gen"].includes(location.hash.slice(1)) ? location.hash.slice(1) : "site";

// ---- helpers

function el(tag, attrs, ...kids) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === undefined || v === null || v === false) continue;
    if (k === "class") e.className = v;
    else if (k === "text") e.textContent = v;
    else if (k.startsWith("on")) e.addEventListener(k.slice(2), v);
    else e.setAttribute(k, v === true ? "" : v);
  }
  for (const c of kids.flat()) if (c !== null && c !== undefined && c !== false) e.append(c instanceof Node ? c : document.createTextNode(String(c)));
  return e;
}

const PATHS = {
  ...SYMBOLS,
  lock: ["M6 11h12a2 2 0 0 1 2 2v6a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2v-6a2 2 0 0 1 2-2Z", "M8 11V7a4 4 0 0 1 8 0v4"],
  menu: ["M4 6h16M4 12h16M4 18h16"],
  copy: ["M11 9h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2h-8a2 2 0 0 1-2-2v-8a2 2 0 0 1 2-2Z", "M5 15H4a1 1 0 0 1-1-1V4a1 1 0 0 1 1-1h10a1 1 0 0 1 1 1v1"],
  refresh: ["M21 12a9 9 0 1 1-3-6.7L21 8", "M21 3v5h-5"],
  qr: ["M4 4h6v6H4zM14 4h6v6h-6zM4 14h6v6H4z", "M14 14h2v2h-2zM18 14h2M14 18v2M18 18h2v2h-2"],
  clock: ["M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18Z", "M12 7v5l3 2"],
  external: ["M14 3h7v7M21 3l-9 9", "M19 14v5a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V7a2 2 0 0 1 2-2h5"],
  alert: ["M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18Z", "M12 8v5M12 16.5v.01"],
};

// icon draws the thin icons above, and the coloured pictures of the web vault
// ("a-…" and "tile:kind:symbol", art.js).
function icon(name) {
  if (Object.hasOwn(ART, name)) return picture(ART[name]);
  const [what, kind, symbol] = String(name).split(":");
  if (what === "tile") return picture(tileArt(kind, Object.hasOwn(SYMBOLS, symbol) ? SYMBOLS[symbol] : []));
  const NS = "http://www.w3.org/2000/svg";
  const s = document.createElementNS(NS, "svg");
  for (const [k, v] of Object.entries({ class: "ic", viewBox: "0 0 24 24", fill: "none", stroke: "currentColor", "stroke-width": "1.8", "stroke-linecap": "round", "stroke-linejoin": "round", "aria-hidden": "true" })) s.setAttribute(k, v);
  for (const d of PATHS[name] || []) { const p = document.createElementNS(NS, "path"); p.setAttribute("d", d); s.append(p); }
  return s;
}

function toast(msg) {
  const n = el("div", { class: "toast", role: "status", text: msg });
  document.body.append(n);
  setTimeout(() => n.remove(), 2500);
}

function errBox() { return el("div", { class: "err", role: "alert", hidden: true }); }
function showErr(box, e) { box.textContent = e && e.message ? e.message : String(e || ""); box.hidden = !box.textContent; }

// weakAsk shows the question about weaker key derivation in the error box;
// go runs the sign-in or unlock again with what was agreed to.
function weakAsk(box, e, go) {
  showErr(box, e);
  box.append(el("button", { type: "button", class: "secondary weakgo", onclick: () => go(e.weak) }, t("Use the weaker settings")));
}

// staleNote says that the list may be old, since when, and why.
function staleNote(s) {
  const d = new Date(s.at);
  const time = d.toDateString() === new Date().toDateString() ? d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }) : d.toLocaleString([], { dateStyle: "short", timeStyle: "short" });
  return el("div", { class: "warn stale", role: "alert" }, el("b", { text: s.at ? t("Not refreshed. The list is from %s.", time) : t("Not refreshed.") }), el("div", { text: s.error }),
    s.network ? el("div", { text: t("If your server uses its own certificate, open the web vault, accept the certificate in the browser, and reload here.") }) : null);
}

function nextFrame() { return new Promise((r) => setTimeout(r, 30)); }

// ---- screens

async function start() {
  await loadTexts();
  const st = await bg("status");
  const lockBtn = document.getElementById("b-lock");
  const menuBtn = document.getElementById("b-menu");
  lockBtn.replaceChildren(icon("lock"));
  lockBtn.title = t("Lock");
  lockBtn.setAttribute("aria-label", t("Lock"));
  menuBtn.replaceChildren(icon("menu"));
  menuBtn.title = t("Settings");
  menuBtn.setAttribute("aria-label", t("Settings"));
  lockBtn.onclick = async () => { await bg("lock"); start(); };
  menuBtn.onclick = () => showMenu(st);
  lockBtn.hidden = !st.unlocked;
  menuBtn.hidden = !st.signedIn;
  if (askRequest) return showAsk(askRequest);
  if (!st.signedIn) return showSignIn(st);
  if (!st.unlocked) return showUnlock(st);
  if (passkeyRequest) return showPasskey(passkeyRequest);
  // the window that opened for "Open with" of a MaxZit console closes after
  // the unlock; PassZit then shows the login it would use and asks (unless
  // the user chose not to be asked for that device)
  if (openRequest) { await bg("openPending", { id: openId }).catch(() => {}); window.close(); return; }
  return showMain();
}

const openRequest = new URLSearchParams(location.search).get("unlock") === "open";
const openId = new URLSearchParams(location.search).get("open") || ""; // which "Open with" this window is for
const passkeyRequest = new URLSearchParams(location.search).get("passkey") || "";
const askRequest = new URLSearchParams(location.search).get("ask") || "";

// showAsk: a page asks for something only the user may allow (the
// background's askUser); the page cannot see or press these buttons.
async function showAsk(id) {
  const err = errBox();
  let q;
  try { q = await bg("askInfo", { id }); } catch (e) { app.replaceChildren(el("div", { class: "err", text: e.message })); return; }
  const answer = async (ok, remember, use) => {
    try { await bg("askAnswer", { id, ok, remember, use }); window.close(); } catch (e) { showErr(err, e); }
  };
  const i = q.info || {};
  const no = el("button", { type: "button", class: "ghost", onclick: () => answer(false) }, t("Cancel"));
  if (q.kind === "vaultKeys") {
    app.replaceChildren(el("div", { class: "menu" }, el("h1", { text: t("Unlock the web vault") }), err,
      el("p", { class: "small", text: t("The web vault asks to be unlocked with the keys of this unlocked extension (%s).", i.email) }),
      el("code", { class: "cmd", text: i.origin }),
      el("p", { class: "small muted", text: t("Allow it only if you clicked \"Unlock with the PassZit extension\" in that tab just now.") }),
      el("button", { type: "button", class: "primary", onclick: () => answer(true) }, icon("lock"), t("Unlock the web vault")), no));
    return;
  }
  if (q.kind === "link") {
    app.replaceChildren(el("div", { class: "menu" }, el("h1", { text: t("Connect the extension") }), err,
      el("p", { class: "small", text: i.current
        ? t("The web vault asks to connect this extension with %s. It is connected with %s now; that ends.", i.email, i.current)
        : t("The web vault asks to connect this extension with %s.", i.email) }),
      el("code", { class: "cmd", text: i.origin }),
      el("p", { class: "small muted", text: t("Allow it only if you started this yourself. Logins saved from now on go to that account.") }),
      el("button", { type: "button", class: "primary", onclick: () => answer(true) }, t("Connect")), no));
    return;
  }
  if (q.kind === "consoleOpen") {
    const dev = i.device && i.device !== i.host ? i.device + " (" + i.host + ")" : i.host;
    const remember = el("input", { type: "checkbox" });
    if (i.pick) {
      // the saved login holds no credentials: which ones, and only then
      const list = credPicker(i.pick);
      app.replaceChildren(el("div", { class: "menu" }, el("h1", { text: t("Sign in with which credentials?") }), err,
        el("p", { class: "small", text: t("The MaxZit console %s wants to open %s with %s, with the saved login %s.", i.origin, dev, TOOLS[i.tool] || i.tool, i.name || "?") }),
        where(i), credWhere(i.pick), list.node,
        el("label", { class: "check" }, remember, t("Remember for this item and address")),
        el("button", { type: "button", class: "primary", onclick: () => (list.ref() ? answer(true, remember.checked, list.ref()) : showErr(err, t("Choose the credentials."))) }, icon("terminal"), t("Open")), no));
      return;
    }
    app.replaceChildren(el("div", { class: "menu" }, el("h1", { text: t("Open a connection") }), err,
      el("p", { class: "small", text: t("The MaxZit console %s wants to open %s with %s, with the saved login %s.", i.origin, dev, TOOLS[i.tool] || i.tool, (i.name || "?") + (i.user ? " (" + i.user + ")" : "")) }),
      where(i),
      el("label", { class: "check" }, remember, t("Do not ask again for this device on this console")),
      el("button", { type: "button", class: "primary", onclick: () => answer(true, remember.checked) }, icon("terminal"), t("Open")), no));
    return;
  }
  if (q.kind === "pageConnect") {
    app.replaceChildren(el("div", { class: "menu" }, el("h1", { text: t("Open a connection") }), err,
      el("p", { class: "small", text: t("The web vault wants to open %s with %s, with the saved login %s.", i.host, TOOLS[i.tool] || i.tool, (i.name || "?") + (i.user ? " (" + i.user + ")" : "")) }),
      where(i),
      el("code", { class: "cmd", text: i.origin }),
      el("p", { class: "small muted", text: t("Allow it only if you opened this item in the web vault just now.") }),
      el("button", { type: "button", class: "primary", onclick: () => answer(true) }, icon("terminal"), t("Open")), no));
    return;
  }
  app.replaceChildren(el("div", { class: "err", text: t("This request is no longer open.") }));
}

// where names the vault and the port of a login before it is used: anybody
// with rights in a shared vault may have put it there.
function where(i) {
  return el("p", { class: "small muted" }, [i.vault ? t("Vault: %s", i.vault) : "", i.port ? t("port %d", i.port) : ""].filter(Boolean).join(" · "),
    i.creds ? el("br") : null, i.creds ? el("b", { text: t("Credentials: %s", i.creds) }) : null);
}

// ---- credentials from elsewhere: which ones to use

// credWhere is where they go; anybody with rights in a shared vault can
// change that.
function credWhere(p) {
  const c = p.places.connect;
  // every address the answer is good for
  return el("div", { class: "small" }, many(p) ? el("p", { class: "warn", text: t("They can go to %d addresses. Look at all of them.", p.places.sites.length + (c ? 1 : 0)) }) : null, el("ul", { class: "places" }, ...[c ? (TOOLS[c.tool] || c.tool) + " " + (c.host || "?") + (c.port ? ":" + c.port : "") : "", ...p.places.sites].filter(Boolean).map((x) => el("li", { text: x }))),
    p.shared ? el("span", { class: "muted", text: t("The credentials go to this address. Others can change it: look at it before you go on.") }) : null,
    p.gone ? el("br") : null, p.gone ? el("span", { class: "muted", text: t("The credentials this item names (%s) are not in a vault you can open. You can use others.", p.gone) }) : null);
}

// many: too many addresses to see at a glance; the answer is then not
// remembered by itself (creds.js, FEW).
const many = (p) => p.places.sites.length + (p.places.connect ? 1 : 0) > FEW;

function credPicker(p) {
  let ref = p.list.some((x) => x.ref === p.pre) ? p.pre : "";
  const q = el("input", { type: "search", placeholder: t("Search credentials"), "aria-label": t("Search credentials") });
  const ul = el("ul", { class: "list pick" });
  const draw = () => {
    const f = q.value.trim().toLowerCase();
    const some = p.list.filter((x) => (f ? [x.name, x.user, x.label, x.vault].join("\n").toLowerCase().includes(f) : x.first || x.ref === ref || x.ref === p.pre));
    ul.replaceChildren(...some.slice(0, 60).map((x) => { const r = el("input", { type: "radio", name: "cred", onchange: () => { ref = x.ref; } }); r.checked = x.ref === ref;
      return el("li", { class: "row" }, el("label", { class: "check" }, r, el("span", { class: "who" }, el("b", { text: x.name || "?" }), el("small", { text: [x.label, x.user, x.key ? t("SSH key") : "", x.vault].filter(Boolean).join(" · ") })))); }));
    if (!some.length) ul.append(el("li", { class: "empty", text: f || !p.list.length ? t("Nothing found.") : t("Search for any login of your vaults.") }));
  };
  q.addEventListener("input", draw);
  draw();
  return { node: el("div", null, q, ul), ref: () => ref };
}

// askCreds shows the choice for a login of the list: { use, target } (what
// was chosen, for which addresses); null when the user goes back.
async function askCreds(m) {
  const p = await bg("credList", { id: m.id });
  return new Promise((resolve) => {
    const err = errBox(), list = credPicker(p), keep = el("input", { type: "checkbox" });
    keep.checked = !many(p);
    app.replaceChildren(el("div", { class: "menu" }, el("h1", { text: t("Sign in with which credentials?") }), err,
      el("p", { class: "small", text: p.name }), credWhere(p), list.node, el("label", { class: "check" }, keep, t("Remember for this item and address")),
      el("button", { type: "button", class: "primary", onclick: async () => {
        if (!list.ref()) { showErr(err, t("Choose the credentials.")); return; }
        try { await bg("credChoose", { id: m.id, use: list.ref(), remember: keep.checked, target: p.target }); } catch (e) { showErr(err, e); return; }
        await showMain();
        resolve({ use: list.ref(), target: p.target });
      } }, t("Use")),
      el("button", { type: "button", class: "ghost", onclick: async () => { await showMain(); resolve(null); } }, t("Cancel"))));
  });
}

// withCreds runs run(pick) for a login of the list: at once, or after the
// choice of the credentials for one that holds none.
async function withCreds(m, run) {
  let pick = {};
  if (m.creds && m.creds.ask) {
    try { pick = await askCreds(m); } catch (e) { toast(e.message); return; }
    if (!pick) return;
  }
  await run(pick);
}

// showPasskey: a website asks for a passkey; the user decides here (the
// page cannot see or press these buttons).
async function showPasskey(id) {
  const err = errBox();
  let info;
  try { info = await bg("passkeyPending", { id }); } catch (e) { app.replaceChildren(el("div", { class: "err", text: e.message })); return; }
  if (info.locked) return start();
  if (info.none) { window.close(); return; } // no passkey of this site: the browser answers
  const decide = async (choice, itemId) => {
    try { await bg("passkeyDecide", { id, choice, itemId }); window.close(); } catch (e) { showErr(err, e); }
  };
  if (info.op === "exists") {
    // the site wants a new passkey, but PassZit has one of its account
    // already: the site is told only after this OK
    app.replaceChildren(el("div", { class: "menu" }, el("h1", { text: t("Save a passkey") }),
      el("p", { class: "small" }, el("b", { text: info.rpName }), " ", el("span", { class: "muted", text: info.origin })), err,
      el("p", { class: "small", text: t("PassZit already has a passkey for %s.", info.rpId) }),
      el("button", { type: "button", class: "primary", onclick: () => decide("ok") }, t("OK"))));
    return;
  }
  const other = el("button", { type: "button", class: "ghost", onclick: () => decide("other") }, t("Use another device or the browser"));
  const head = [el("h1", { text: info.op === "create" ? t("Save a passkey") : t("Sign in with a passkey") }),
    el("p", { class: "small" }, el("b", { text: info.rpName }), " ", el("span", { class: "muted", text: info.origin }))];
  if (info.op === "create") {
    app.replaceChildren(el("div", { class: "menu" }, ...head, err,
      el("p", { class: "small", text: t("PassZit keeps the passkey for %s in your vault, encrypted, and signs in with it in all your browsers.", info.userName || info.rpId) }),
      el("button", { type: "button", class: "primary", onclick: () => decide("save") }, icon("key"), t("Save in PassZit")), other));
    return;
  }
  app.replaceChildren(el("div", { class: "menu" }, ...head, err,
    ...info.list.map((p) => el("button", { type: "button", class: "primary", onclick: () => decide("use", p.id) }, icon("key"), t("Sign in as %s", (p.user || p.name) + (p.vault ? " · " + p.vault : "")))),
    other));
}

function showSignIn(st) {
  const err = errBox();
  const server = el("input", { type: "url", value: st.server || "", placeholder: "https://vault.example.com", required: true, autocomplete: "off" });
  const email = el("input", { type: "email", value: st.email || "", required: true, autocomplete: "username" });
  const pw = el("input", { type: "password", required: true, autocomplete: "current-password" });
  const go = el("button", { class: "secondary", type: "submit" }, t("Sign in and unlock"));
  // connect through the web vault: it is signed in already (or signs in
  // once there) and hands this extension its own device token
  const connect = el("button", { class: "primary", type: "button", onclick: async () => {
    showErr(err, "");
    const origin = normServer(server.value);
    if (!origin) { showErr(err, t("Enter the address of your PassZit server, e.g. https://vault.example.com.")); return; }
    let granted = false;
    try { granted = await api.permissions.request({ origins: sameServer(origin).map(hostPattern) }); } catch (e) { granted = false; }
    if (!granted) { showErr(err, t("Without this permission the extension cannot reach your server.")); return; }
    await saveSettings({ server: origin, token: "" });
    await bg("settingsChanged");
    await bg("connectStart"); // the vault page may link this extension now, without another question
    await api.tabs.create({ url: origin + "/vault?connect=extension" });
    window.close();
  } }, t("Connect with the web vault"));
  const byPassword = el("details", { class: "bypw" }, el("summary", { text: t("Sign in with e-mail and master password instead") }),
    el("label", {}, t("E-mail address"), email), el("label", {}, t("Master password"), pw), go);
  const form = el("form", {}, el("h1", { text: t("Sign in to PassZit") }), err,
    el("label", {}, t("Server address"), server), connect,
    el("p", { class: "small muted", text: t("Opens the web vault of your server: if you are signed in there, one click connects this extension, without the password again.") }),
    byPassword,
    el("p", { class: "small muted", style: "margin-top:10px" }, t("The browser asks once to allow PassZit to talk to your server.")));
  email.required = false; pw.required = false;
  const submit = async (accepted) => {
    showErr(err, "");
    if (!byPassword.open) { connect.click(); return; }
    const origin = normServer(server.value);
    if (!origin) { showErr(err, t("Enter the address of your PassZit server, e.g. https://vault.example.com.")); return; }
    if (!email.value.trim() || !pw.value) { showErr(err, t("Enter your e-mail address and master password.")); return; }
    // The permission request must be the first thing in the click.
    let granted = false;
    try { granted = await api.permissions.request({ origins: sameServer(origin).map(hostPattern) }); } catch (e) { granted = false; }
    if (!granted) { showErr(err, t("Without this permission the extension cannot reach your server.")); return; }
    go.disabled = true;
    go.textContent = t("Deriving the keys from the master password…");
    await nextFrame();
    try {
      const res = await signIn(origin, email.value.trim(), pw.value, deviceName(), accepted);
      pw.value = "";
      if (res.next === "2fa") return showCode(origin, res.pending, res.wrap);
      start();
    } catch (e) {
      if (e.weak) weakAsk(err, e, submit); else showErr(err, e);
      go.disabled = false;
      go.textContent = t("Sign in and unlock");
    }
  };
  form.addEventListener("submit", (ev) => { ev.preventDefault(); submit(); });
  app.replaceChildren(form);
  server.focus();
}

function showCode(origin, pending, wrap) {
  const err = errBox();
  const code = el("input", { inputmode: "numeric", autocomplete: "one-time-code", required: true });
  const go = el("button", { class: "primary", type: "submit" }, t("Continue"));
  const form = el("form", {}, el("h1", { text: t("Two-factor sign-in") }), err,
    el("label", {}, t("Code from the authenticator app"), code), el("p", { class: "small muted", text: t("Lost your phone? Enter one of your recovery codes instead.") }), go);
  form.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    go.disabled = true;
    try {
      await secondFactor(origin, pending, wrap, code.value.trim());
      start();
    } catch (e) {
      showErr(err, e);
      go.disabled = false;
    }
  });
  app.replaceChildren(form);
  code.focus();
}

function showUnlock(st) {
  const err = errBox();
  const pw = el("input", { type: "password", required: true, autocomplete: "current-password" });
  const go = el("button", { class: "primary", type: "submit" }, icon("lock"), t("Unlock"));
  // "Open with" of a MaxZit console: which console and which device
  const why = openRequest ? el("p", { class: "small", text: t("A MaxZit console wants to open a connection with a saved login. Unlock PassZit, then confirm the login it uses.") }) : "";
  if (why) {
    bg("openPendingInfo", { id: openId }).then((o) => {
      if (!o) return;
      const dev = o.device && o.device !== o.host ? o.device + " (" + o.host + ")" : o.host;
      why.textContent = t("The MaxZit console %s wants to open %s with a saved login. Unlock PassZit, then confirm the login it uses.", o.origin, dev);
    }).catch(() => {});
  }
  const form = el("form", {}, el("h1", { text: t("The vault is locked") }), why,
    el("p", { class: "small muted", text: t("Enter your master password to unlock %s.", st.email) }), err,
    el("label", {}, t("Master password"), pw), go,
    // the web vault can unlock with Windows Hello; one unlock opens this too
    el("button", { type: "button", class: "ghost", onclick: () => { openVault(); window.close(); } }, icon("external"), t("Unlock in the web vault (Windows Hello)")));
  const submit = async (accepted) => {
    showErr(err, "");
    go.disabled = true;
    await nextFrame();
    try {
      await unlock(pw.value, accepted);
      pw.value = "";
      start();
    } catch (e) {
      if (e.status === 401) { await saveSettings({ token: "" }); start(); return; }
      if (e.weak) weakAsk(err, e, submit); else { showErr(err, e); pw.select(); }
      go.disabled = false;
    }
  };
  form.addEventListener("submit", (ev) => { ev.preventDefault(); submit(); });
  app.replaceChildren(form);
  pw.focus();
}

// done: what the Reload button came back with.
async function showMain(done) {
  const tabs = el("div", { class: "tabs" },
    [["site", t("This site")], ["all", t("Search")], ["gen", t("Generator")]].map(([k, label]) => el("button", { type: "button", class: tab === k ? "on" : "", onclick: () => { tab = k; showMain(); } }, label)));
  const body = el("div");
  app.replaceChildren(tabs, body);
  if (tab === "gen") return body.append(generator());
  if (tab === "all") return body.append(searchPane());
  const p = await bg("page", { fresh: !done });
  if (p.locked) return start();
  const old = done ? done.stale : p.stale;
  if (old) body.append(staleNote(old));
  pageHost = p.host || "";
  pageTab = { tabId: p.tab, origin: p.origin };
  const key = await shortcut();
  for (const o of p.pending) body.append(offer(o));
  for (const v of p.older || []) body.append(olderVault(v));
  if (p.console && !p.console.active) body.append(consoleOffer(p.console.origin));
  body.append(el("div", { class: "site" }, icon("globe"), p.host || t("No website")));
  if (p.host && !p.secure) body.append(el("div", { class: "warn" }, t("This page is not encrypted (HTTP). Logins saved for HTTPS are not offered here.")));
  const logins = itemList(p.matches, true, t("No saved login for this website."), p.helper);
  body.append(logins);
  if (p.matches.length) body.append(shortcutHint(key));
  const best = logins.querySelector("button.fill");
  if (best && p.matches[0].exact && key) best.title = t("Fill") + " (" + key + ")";
  if (p.forms && p.forms.length) body.append(formList(p.forms));
  if (p.host) body.append(el("button", { type: "button", class: "ghost qrscan", onclick: () => scanPage(p) }, icon("qr"), t("Read an authenticator QR code on this page")));
  if (p.device) {
    body.append(el("div", { class: "site" }, icon("globe"), t("Device %s", p.device)),
      itemList(p.deviceMatches, false, t("No saved login for this device."), p.helper));
  }
  body.append(el("div", { class: "foot" },
    el("a", { href: "#", onclick: (e) => { e.preventDefault(); openVault(); } }, t("Open the web vault")),
    el("button", { type: "button", class: "iconbtn", title: t("Reload"), "aria-label": t("Reload"), onclick: async (ev) => {
      const b = ev.currentTarget;
      b.disabled = true;
      b.classList.add("busyic");
      const r = await bg("sync").catch((e) => ({ stale: { error: e.message, at: 0 } }));
      if (r.locked) return start();
      if (tab !== "site") return; // looking at something else meanwhile
      await showMain(r);
      if (r.ok) toast(t("The list is up to date."));
    } }, icon("refresh"))));
  // Enter fills the best one (with the question, if it needs one)
  if (best && !p.pending.length && !(p.older || []).length) { best.focus({ preventScroll: true }); focusedAt = performance.now(); }
}

// An Enter that is still held down or was meant for the page must not fill:
// the list just appeared under it.
let focusedAt = 0;
window.addEventListener("keydown", (ev) => {
  if ((ev.key !== "Enter" && ev.key !== " ") || !(ev.target instanceof Element) || !ev.target.matches("button.fill")) return;
  if (ev.repeat || performance.now() - focusedAt < 500) { ev.preventDefault(); ev.stopPropagation(); }
}, true);

// shortcut is the key that fills without this window ("": none is set).
async function shortcut() {
  try { return ((await api.commands.getAll()).find((c) => c.name === "fill-login") || {}).shortcut || ""; } catch (e) { return ""; }
}

// shortcutHint names it below the logins. Browsers let people change it,
// and leave it out when they or another extension use the same one (Chrome
// from about version 156 on has Ctrl+Shift+L for itself).
function shortcutHint(key) {
  if (key) return el("p", { class: "small muted keyhint", text: t("Tip: %s fills the first login without opening this window.", key) });
  const p = el("p", { class: "small muted keyhint" }, t("No keyboard shortcut is set for filling."), " ");
  const ua = navigator.userAgent;
  if (api.commands && api.commands.openShortcutSettings) {
    p.append(el("a", { href: "#", onclick: async (e) => { e.preventDefault(); await api.commands.openShortcutSettings(); window.close(); } }, t("Set one")));
  } else if (api.runtime.getURL("").startsWith("moz-extension:")) {
    p.append(t("Set one in Firefox under Add-ons and themes, with the gear wheel: Manage Extension Shortcuts."));
  } else {
    const url = (/ Edg\//.test(ua) ? "edge" : / OPR\//.test(ua) ? "opera" : "chrome") + "://extensions/shortcuts";
    p.append(el("a", { href: "#", onclick: async (e) => { e.preventDefault(); await api.tabs.create({ url }); window.close(); } }, t("Set one")));
  }
  return p;
}

// olderVault: a shared vault came back with an earlier key than this
// browser saw before; it stays closed until the user says that is right.
function olderVault(v) {
  const err = errBox();
  return el("div", { class: "offer" }, el("b", { text: v.name }),
    el("p", { class: "small", text: t("This vault came back with an earlier key than this browser saw before, so it stays closed.") }),
    el("p", { class: "small muted", text: t("Did your administrator restore a backup of PassZit? Only then an earlier key is right. Otherwise somebody who knows the old key could read what you save from now on.") }), err,
    el("button", { type: "button", class: "secondary", onclick: async () => {
      try { await bg("acceptOlder", { id: v.id }); showMain(); } catch (e) { showErr(err, e); }
    } }, t("Use it anyway")));
}

// consoleOffer: this tab is a MaxZit console (WatchZit) — one click lets its
// "Open with" use PassZit's logins. The address is shown, and the browser
// asks for its own permission; only this exact console is added.
function consoleOffer(origin) {
  const err = errBox();
  const box = el("div", { class: "offer console-offer" },
    el("b", { text: t("MaxZit console") }),
    el("p", { class: "small", text: t("Let \"Open with\" on the devices of this console use your PassZit logins?") }),
    el("code", { class: "cmd", text: origin }), err);
  const allow = el("button", { type: "button", class: "primary", onclick: async () => {
    showErr(err, "");
    // the background remembers it first (Firefox closes this popup for the
    // prompt); the permission is asked right away, still in the click
    bg("consolePending", { origin }).catch(() => {});
    let ok = false;
    try { ok = await api.permissions.request({ origins: [hostPattern(origin)] }); } catch (e) { ok = false; }
    if (!ok) { showErr(err, t("The browser did not allow PassZit on that console.")); return; }
    try {
      await bg("consoleAdd", { origin });
      box.replaceChildren(el("b", { text: t("MaxZit console") }), el("p", { class: "small", text: t("Done. \"Open with\" on this console now uses your PassZit logins.") }));
    } catch (e) { showErr(err, e); }
  } }, t("Allow on this console"));
  box.append(allow);
  return box;
}

const TOOLS = { rdp: "RDP", ssh: "SSH", winscp: "WinSCP", winbox: "WinBox", vnc: "VNC", telnet: "Telnet" };

// signText tells which of several sign-ins of an item this is.
function signText(m) { return !m.sign ? "" : m.sign === "web" ? "Web" : TOOLS[m.sign] || m.sign; }

// twins is the set of those in a list that would read the same: they get
// their address too.
function twins(list, text) {
  const n = new Map();
  for (const x of list) n.set(text(x), (n.get(text(x)) || 0) + 1);
  return new Set(list.filter((x) => n.get(text(x)) > 1));
}

function itemList(items, canFill, emptyText, helper) {
  const rowText = (m) => [m.label, m.creds && m.creds.ask ? (m.creds.kind === "item" ? m.creds.name : t("Personal credentials")) : m.username || m.site, signText(m), m.connect && m.connect.port ? t("port %d", m.connect.port) : "", m.vault,
    // the shortcut and Fill without a question need this very address
    canFill && !m.exact && m.savedHost ? t("saved for %s", m.savedHost) : ""].filter(Boolean).join(" · ");
  const same = twins(items, (m) => (m.name || m.site) + "\n" + rowText(m));
  if (!items.length) return el("p", { class: "empty", text: emptyText });
  return el("ul", { class: "list" }, ...items.map((m) => el("li", { class: "row" },
    el("span", { class: "tile" }, icon(kindIcon(m.kind))),
    el("span", { class: "who" }, el("b", { text: m.name || m.site, title: m.name || m.site }), el("small", { text: rowText(m) + (same.has(m) && m.address ? " · " + m.address : "") })),
    el("span", { class: "acts" },
      m.connect && helper ? el("button", { type: "button", class: "iconbtn", title: t("Connect with %s", TOOLS[m.connect.tool] || m.connect.tool),
        "aria-label": t("Connect with %s", TOOLS[m.connect.tool] || m.connect.tool), onclick: () => withCreds(m, (pick) => doConnect(m, pick)) }, icon(kindIcon(m.connect.tool))) : null,
      m.creds && !m.creds.ask ? el("button", { type: "button", class: "iconbtn", title: t("Use others…"), "aria-label": t("Use others…"), onclick: () => askCreds(m).catch((e) => toast(e.message)) }, icon("refresh")) : null,
      m.username || (m.creds && m.creds.ask) ? el("button", { type: "button", class: "iconbtn", title: t("Copy the user name"), "aria-label": t("Copy the user name"), onclick: () => withCreds(m, (pick) => copySecret(m.id, "username", pick)) }, icon("a-user")) : null,
      m.hasPassword || (m.creds && m.creds.ask) ? el("button", { type: "button", class: "iconbtn", title: t("Copy the password"), "aria-label": t("Copy the password"), onclick: () => withCreds(m, (pick) => copySecret(m.id, "password", pick)) }, icon("a-key")) : null,
      m.hasTotp ? el("button", { type: "button", class: "iconbtn", title: t("Copy the one-time code"), "aria-label": t("Copy the one-time code"), onclick: () => copySecret(m.id, "totp") }, icon("a-code")) : null,
      canFill ? el("button", { type: "button", class: "fill", onclick: () => withCreds(m, (pick) => doFill(m, pick)) }, t("Fill")) : null))));
}

// formList offers the cards and identities of the vault for the forms of
// this page (payment, shipping); filled only on a click, a card after a
// question.
function formList(items) {
  return el("details", { class: "forms" }, el("summary", { text: t("Cards and addresses") + " (" + items.length + ")" }),
    el("ul", { class: "list" }, ...items.map((m) => el("li", { class: "row" },
      el("span", { class: "tile" }, icon(kindIcon(m.type))),
      el("span", { class: "who" }, el("b", { text: m.name || m.hint }), el("small", { text: m.hint })),
      el("span", { class: "acts" }, el("button", { type: "button", class: "fill", onclick: () => doFillForm(m) }, t("Fill")))))));
}

// fieldName names what fillForm put into the page.
function fieldName(k) {
  return { "cc-name": t("Cardholder"), "cc-given-name": t("Cardholder"), "cc-family-name": t("Cardholder"), "cc-number": t("Card number"), "cc-csc": t("Security code"),
    "cc-exp": t("Valid until"), "cc-exp-month": t("Valid until"), "cc-exp-year": t("Valid until"), "honorific-prefix": t("Title"), "given-name": t("First name"),
    "additional-name": t("Middle name"), "family-name": t("Last name"), name: t("Name"), organization: t("Company"), email: t("E-mail"), tel: t("Phone"),
    "address-line1": t("Address"), "address-line2": t("Address (line 2)"), "street-address": t("Address"), "postal-code": t("Postal code"), "address-level2": t("City"),
    "address-level1": t("State or region"), country: t("Country") }[k] || k;
}

async function doFillForm(m) {
  if (m.type === "card" && !window.confirm(t("Fill the card %s into %s?", m.name || m.hint, pageHost))) return;
  try {
    const r = await bg("fillForm", Object.assign({ id: m.id }, pageTab));
    // what went into the page: one of its fields may be hard to see
    toast(t("Filled: %s. Check them before you send the form.", [...new Set((r.names || []).map(fieldName))].join(", ")));
    setTimeout(() => window.close(), 4000);
  } catch (e) { toast(e.message); }
}

async function doConnect(m, pick) {
  const tool = TOOLS[m.connect.tool] || m.connect.tool;
  const q = m.connect.tool === "winbox"
    ? t("Open %s with WinBox? WinBox takes the password only on its command line: other programs of your Windows user can see it while WinBox runs.", m.connect.host)
    : t("Open %s with %s?", m.connect.host, tool);
  if (!window.confirm(q)) return;
  try {
    const r = await bg("connect", Object.assign({ id: m.id }, pick));
    if (r.copy) {
      await navigator.clipboard.writeText(r.value);
      toast(r.copy === "password" ? t("The password is on the clipboard for the login prompt (cleared in %d seconds).", Math.max(r.clip, 30)) : t("The key's passphrase is on the clipboard (cleared in %d seconds).", Math.max(r.clip, 30)));
    } else {
      window.close();
    }
  } catch (e) { toast(e.message); }
}

let pageHost = ""; // the host of the tab the popup shows logins for
let pageTab = {};  // that tab and its website: what is filled goes only there

async function doFill(m, pick) {
  // a login of another host or port of this site: the user confirms first
  if (!m.exact && !window.confirm(m.localNet ? t("%s is an address of a local network. In another network it can be a different device. Fill the login here?", pageHost)
    : t("This login was saved for %s. Fill it into %s?", m.savedHost || m.site || m.name, pageHost))) return;
  try {
    const filled = await bg("fill", Object.assign({ id: m.id, anyHost: !m.exact }, pageTab, pick));
    // The one-time code went into the page, or there is none.
    if (filled.code || !m.hasTotp) return window.close();
    // The sign-in usually asks for the one-time code next.
    const r = await bg("secret", Object.assign({ id: m.id, field: "totp" }, pick));
    await navigator.clipboard.writeText(r.value);
    toast(t("Filled. The one-time code is on the clipboard (cleared in %d seconds).", Math.max(r.clip, 30)));
    setTimeout(() => window.close(), 1500);
  } catch (e) { toast(e.message); }
}

// scanPage reads an authenticator QR code on the visible page (the browser
// gives the extension a picture of the tab only after a click on PassZit)
// and saves the key in a login of the site or in a new one.
async function scanPage(p) {
  let keys;
  try {
    const shot = await api.tabs.captureVisibleTab({ format: "png" });
    keys = authenticatorKeys(await readQR(await (await fetch(shot)).blob()));
  } catch (e) { return toast(t("The page could not be read.")); }
  if (!keys.length) return toast(t("No authenticator QR code was found on this page."));
  const uri = keys[0];
  let cfg = null;
  try { cfg = totpParse(uri); } catch (e) { return toast(t("Invalid authenticator key")); }
  const err = errBox();
  const save = async (m) => {
    if (m && m.hasTotp && !window.confirm(t("%s already has an authenticator key. Replace it?", m.name || m.site))) return;
    try {
      await withVault(m && m.vault, (accept) => bg("addTotp", Object.assign({ uri, id: m ? m.id : "", accept }, pageTab)));
      toast(t("The authenticator key was saved."));
      showMain();
    } catch (e) { showErr(err, e); }
  };
  const who = [cfg.issuer, cfg.label].filter(Boolean).join(" · ");
  app.replaceChildren(el("div", { class: "pane" },
    el("b", { text: t("Authenticator key found") }),
    who ? el("div", { class: "small muted", text: who }) : null,
    keys.length > 1 ? el("div", { class: "small muted", text: t("The page has %d authenticator codes; the first one is used.", keys.length) }) : null,
    el("p", { class: "small", text: t("Save it in a login of this site:") }),
    el("ul", { class: "list" }, ...p.matches.filter((m) => !m.creds).map((m) => el("li", { class: "row" },
      el("span", { class: "tile" }, icon(kindIcon(m.kind))),
      el("span", { class: "who" }, el("b", { text: m.name || m.site }), el("small", { text: [m.username || m.site, signText(m), m.vault].filter(Boolean).join(" · ") })),
      el("span", { class: "acts" }, el("button", { type: "button", class: "fill", onclick: () => save(m) }, t("Save")))))),
    err,
    el("div", { class: "btns" },
      el("button", { type: "button", class: "primary", onclick: () => save(null) }, t("New login")),
      el("button", { type: "button", class: "secondary", onclick: () => showMain() }, t("Cancel")))));
}

async function copySecret(id, field, pick) {
  try {
    const r = await bg("secret", Object.assign({ id, field }, pick));
    await navigator.clipboard.writeText(r.value);
    toast(field === "password" || field === "totp" ? t("Copied. The clipboard is cleared in %d seconds.", Math.max(r.clip, 30)) : t("Copied."));
  } catch (e) { toast(e.message); }
}

// withVault runs a save; the first one into a shared vault is answered with
// 428: then the user is asked, with the vault's name, and it runs again.
async function withVault(vault, run) {
  try { return await run(false); } catch (e) {
    if (e.status !== 428) throw e;
    if (!window.confirm(t("Save this in the shared vault \"%s\"? Everyone who has access to that vault will know it. Go on only if you know this vault.", vault || "?"))) throw e;
    return run(true);
  }
}

// offer: a captured login to save, or a new password for a saved login.
// The vault of each login is named; with logins in several vaults (or a
// shared one only) the user picks which one changes.
function offer(o) {
  const err = errBox();
  const act = async (action, target) => {
    const x = target && (o.targets || []).find((y) => y.id === target);
    try { await withVault(x && x.vault, (accept) => bg("pending", { index: o.i, id: o.id, action, target: target || "", accept })); if (action !== "dismiss") toast(t("Saved.")); showMain(); } catch (e) { showErr(err, e); }
  };
  const targets = o.targets || [];
  const dismiss = el("button", { type: "button", class: "secondary", onclick: () => act("dismiss") }, t("Not now"));
  const who = el("div", { class: "small muted", text: o.username || t("(no user name)") });
  if (!targets.length) {
    return el("div", { class: "offer" }, el("b", { text: t("Save the login for %s?", o.host) }), who, err,
      el("div", { class: "btns" }, el("button", { type: "button", class: "primary", onclick: () => act("save") }, t("Save")), dismiss));
  }
  // one of several sign-ins of an item is named with its kind and address
  const plain = (x) => t("%s in %s", x.name || o.host, x.vault);
  const same = twins(targets, plain);
  const label = (x) => (x.sign || same.has(x) ? t("%s in %s", [x.name || o.host, signText(x), x.address].filter(Boolean).join(" · "), x.vault) : plain(x));
  const pick = targets.length > 1 || !targets[0].own;
  const rows = targets.map((x) => el("div", { class: "small" }, label(x)));
  if (!pick) {
    return el("div", { class: "offer" }, el("b", { text: t("Update the password for %s?", o.host) }), who, ...rows, err,
      el("div", { class: "btns" }, el("button", { type: "button", class: "primary", onclick: () => act("update", targets[0].id) }, t("Update")), dismiss));
  }
  return el("div", { class: "offer" }, el("b", { text: t("Update the password for %s?", o.host) }), who, err,
    el("p", { class: "small", text: t("Choose the login to update:") }),
    ...targets.map((x) => el("button", { type: "button", class: "secondary", style: "width:100%;margin-bottom:4px", onclick: () => act("update", x.id) }, label(x))),
    el("div", { class: "btns" }, el("button", { type: "button", class: "secondary", onclick: () => act("new") }, t("Save as a new login")), dismiss));
}

function searchPane() {
  const box = el("div");
  const note = el("div");
  const q = el("input", { type: "search", placeholder: t("Search the vault"), "aria-label": t("Search the vault") });
  const list = el("div");
  let asked = 0, shown = 0;
  let last = "";
  const run = async () => {
    const my = ++asked;
    const r = await bg("search", { q: q.value });
    if (r.locked) return start();
    if (my < shown) return; // (the answer to an earlier text)
    shown = my;
    // the same again: the list stays, with the button somebody is on
    const now = JSON.stringify(r.items);
    if (now === last) return;
    last = now;
    list.replaceChildren(itemList(r.items, false, t("Nothing found.")));
  };
  q.addEventListener("input", run);
  box.append(q, el("div", { style: "height:8px" }), note, list);
  setTimeout(() => q.focus(), 0);
  run();
  // what was changed elsewhere since the last look, once it is here
  bg("search", { q: "", fresh: true }).then((r) => {
    if (r.stale) note.replaceChildren(staleNote(r.stale));
    return run();
  }).catch(() => {});
  return box;
}

function generator() {
  const o = loadOptions();
  const out = el("output");
  const info = el("small", { class: "muted" });
  let value = "";
  const regen = () => { value = generate(o); out.textContent = value; info.textContent = "~" + entropy(o) + " " + t("bits"); saveOptions(o); };
  const check = (k, label) => { const c = el("input", { type: "checkbox", onchange: () => { o[k] = c.checked; regen(); } }); c.checked = !!o[k]; return el("label", { class: "check" }, c, label); };
  const len = el("input", { type: "range", min: 8, max: 64, value: o.length, oninput: () => { o.length = +len.value; lenLabel.textContent = len.value; regen(); } });
  const lenLabel = el("b", { text: String(o.length) });
  const words = el("input", { type: "range", min: 3, max: 12, value: o.words, oninput: () => { o.words = +words.value; wLabel.textContent = words.value; regen(); } });
  const wLabel = el("b", { text: String(o.words) });
  const pwOpts = el("div", { class: "opts" }, el("label", {}, el("span", {}, t("Length"), " ", lenLabel), len),
    el("div", { class: "checks" }, check("upper", "A–Z"), check("digits", "0–9"), check("symbols", "!@#$")));
  const phOpts = el("div", { class: "opts" }, el("label", {}, el("span", {}, t("Words"), " ", wLabel), words),
    el("div", { class: "checks" }, check("capitalize", t("Capital letters")), check("number", t("Add a digit"))));
  const kinds = el("div", { class: "tabs" });
  const setKind = (k) => { o.kind = k; for (const b of kinds.children) b.classList.toggle("on", b.dataset.k === k); pwOpts.hidden = k !== "password"; phOpts.hidden = k !== "passphrase"; regen(); };
  for (const [k, label] of [["password", t("Password")], ["passphrase", t("Passphrase")]]) {
    const b = el("button", { type: "button", onclick: () => setKind(k) }, label);
    b.dataset.k = k;
    kinds.append(b);
  }
  const box = el("div", { class: "gen" }, kinds, out, info, pwOpts, phOpts,
    el("div", { class: "btnrow" }, el("button", { type: "button", class: "secondary", onclick: regen }, icon("refresh"), t("New")),
      el("button", { type: "button", class: "secondary", onclick: async () => { await navigator.clipboard.writeText(value); toast(t("Copied.")); } }, icon("copy"), t("Copy"))));
  setKind(o.kind === "passphrase" ? "passphrase" : "password");
  return box;
}

// openVault: the background opens the tab, which then gets the unlocked
// keys (one unlock); a vault tab opened otherwise asks first.
async function openVault() {
  await bg("openVault").catch(() => {});
}

async function showMenu(st) {
  const s = await settings();
  const err = errBox();
  const save = el("input", { type: "checkbox" });
  save.checked = s.offerSave;
  save.addEventListener("change", async () => {
    showErr(err, "");
    if (save.checked) {
      let ok = false;
      try { ok = await api.permissions.request({ origins: ["https://*/*", "http://*/*"] }); } catch (e) { ok = false; }
      if (!ok) { save.checked = false; showErr(err, t("Offering to save needs access to the sites you sign in to. The browser did not allow it.")); return; }
    }
    await saveSettings({ offerSave: save.checked });
    await bg("settingsChanged");
  });
  // the number of logins of a website on the icon
  const count = el("input", { type: "checkbox" });
  count.checked = s.siteBadge;
  count.addEventListener("change", async () => {
    showErr(err, "");
    if (count.checked) {
      let ok = false;
      try { ok = await api.permissions.request({ origins: ["https://*/*", "http://*/*"] }); } catch (e) { ok = false; }
      if (!ok) { count.checked = false; showErr(err, t("For this the browser must let PassZit see the address of your tabs. It did not allow it.")); return; }
    }
    await saveSettings({ siteBadge: count.checked });
    await bg("settingsChanged");
  });
  // the one-time code of a login follows a Fill by itself
  const code = el("input", { type: "checkbox", onchange: () => saveSettings({ fillCode: code.checked }) });
  code.checked = s.fillCode !== false;
  // remote connections through the MaxZit Launcher (or passzit-helper);
  // the launcher accepts this extension only after pairing
  const helperState = el("p", { class: "small muted" });
  const firefox = typeof browser !== "undefined" && api.runtime.getURL("").startsWith("moz-extension:");
  // The MaxZit Launcher (shared with WatchZit) registers this extension
  // after the user allows it in the launcher's own window.
  const pairURL = "maxzit-launcher://pair?app=passzit&browser=" + (firefox ? "firefox" : "chromium") + "&id=" + encodeURIComponent(firefox ? "passzit@maxzit.com" : api.runtime.id);
  const pairBtn = el("button", { type: "button", class: "secondary", onclick: async () => {
    await api.tabs.create({ url: pairURL });
    window.close();
  } }, t("Pair with the MaxZit Launcher"));
  const checkHelper = async () => {
    const r = await bg("helperPing").catch(() => ({ ok: false }));
    if (r && r.ok) { helperState.replaceChildren(t("The MaxZit Launcher answers (%s).", r.version || "?")); return; }
    // not installed or not paired: download it from the Launcher page of the
    // server (the same program WatchZit offers), then pair this browser
    const page = el("button", { type: "button", class: "secondary", onclick: async () => {
      const cur = await settings();
      if (cur.server) await api.tabs.create({ url: cur.server + "/launcher" });
      window.close();
    } }, t("Download the MaxZit Launcher"));
    helperState.replaceChildren(t("Install the MaxZit Launcher on this computer and pair it with this browser."), page, pairBtn);
  };
  // passkeys of websites in the vault (needs all sites, like offering to save)
  const pkBox = el("input", { type: "checkbox" });
  pkBox.checked = !!s.passkeys;
  pkBox.addEventListener("change", async () => {
    showErr(err, "");
    if (pkBox.checked) {
      let ok = false;
      try { ok = await api.permissions.request({ origins: ["https://*/*", "http://*/*"] }); } catch (e) { ok = false; }
      if (!ok) { pkBox.checked = false; showErr(err, t("For passkeys the extension must answer on the websites you sign in to. The browser did not allow it.")); return; }
    }
    await saveSettings({ passkeys: pkBox.checked });
    await bg("settingsChanged");
  });
  // MaxZit consoles (WatchZit) whose "Open with" uses the logins of the vault
  const consoles = el("div", { class: "consoles" });
  const showConsoles = async () => {
    const cur = (await settings()).consoles;
    consoles.replaceChildren(...cur.map((o) => el("div", { class: "row console" }, el("code", { text: o }),
      el("button", { type: "button", class: "ghost", title: t("Remove"), "aria-label": t("Remove"), onclick: async () => {
        const cur2 = await settings();
        await saveSettings({ consoles: cur2.consoles.filter((x) => x !== o), openAllowed: cur2.openAllowed.filter((x) => !x.startsWith(o + " ")) });
        await bg("settingsChanged");
        showConsoles();
      } }, "×"))));
  };
  const consoleIn = el("input", { type: "url", placeholder: "https://watchzit.example.com:8443", "aria-label": t("Address of a MaxZit console") });
  const consoleAdd = el("button", { type: "button", class: "secondary", onclick: async () => {
    showErr(err, "");
    const origin = consoleOrigin(consoleIn.value);
    if (!origin) { showErr(err, t("Enter the address of the console, e.g. https://watchzit.example.com:8443.")); return; }
    // asked right away: the browser allows the question only on the click
    let ok = false;
    try { ok = await api.permissions.request({ origins: [hostPattern(origin)] }); } catch (e) { ok = false; }
    if (!ok) { showErr(err, t("The browser did not allow PassZit on that console.")); return; }
    const cur = (await settings()).consoles;
    if (!cur.includes(origin)) await saveSettings({ consoles: cur.concat(origin).slice(0, 20) });
    await bg("settingsChanged");
    consoleIn.value = "";
    showConsoles();
  } }, t("Add"));
  app.replaceChildren(el("div", { class: "menu" },
    el("h1", { text: t("Settings") }), err,
    el("p", { class: "small" }, el("b", { text: s.email }), el("br"), el("span", { class: "muted", text: s.server })),
    el("label", { class: "check" }, save, t("Offer to save new and changed logins")),
    el("p", { class: "small muted", text: t("For this the extension needs to see the sign-in forms of the sites you visit. Passwords never leave your browser unencrypted.") }),
    el("label", { class: "check" }, count, t("Show on the PassZit icon how many logins a website has")),
    el("label", { class: "check" }, code, t("Fill in the one-time code by itself after a login")),
    el("p", { class: "small muted", text: t("Once, within two minutes, in the same tab and on the same website, and only when the field is certain. PassZit never presses \"Sign in\".") }),
    el("label", { class: "check" }, pkBox, t("Use PassZit for passkeys")),
    el("p", { class: "small muted", text: t("Websites that offer a passkey can save it in PassZit and sign in with it; you confirm each time in a PassZit window. Without PassZit the browser's own passkeys answer.") }),
    el("p", { class: "small" }, el("b", { text: t("Connections (RDP, SSH, WinSCP, WinBox, VNC, Telnet)") })),
    helperState,
    el("p", { class: "small" }, el("b", { text: t("MaxZit consoles (WatchZit)") })),
    el("p", { class: "small muted", text: t("On these consoles \"Open with\" on a device opens the connection with the login saved for it, while PassZit is unlocked.") }),
    consoles, el("div", { class: "addconsole" }, consoleIn, consoleAdd),
    el("button", { type: "button", class: "secondary", onclick: openVault }, t("Open the web vault")),
    el("button", { type: "button", class: "ghost", onclick: async () => { await bg("logout"); start(); } }, t("Sign out of this browser")),
    el("button", { type: "button", class: "ghost", onclick: () => start() }, t("Back"))));
  checkHelper();
  showConsoles();
  if (!st.signedIn) start();
}

start().catch((e) => { app.replaceChildren(el("div", { class: "err", text: e.message })); });
