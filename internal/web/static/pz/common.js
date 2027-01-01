// Shared helpers of the web vault pages: translations, API calls, small
// DOM helpers, the clipboard and the locally kept (encrypted) keys.
import * as pz from "./crypto.js";
import { ART, SYMBOLS, folderArt, tileArt, picture } from "./art.js";

// ---- translations: the server sends the texts of these scripts

let texts = {};

export async function loadTexts() {
  const lang = document.body.dataset.lang || "en";
  if (lang === "en") return;
  try {
    const r = await fetch("/i18n/" + lang + ".json?v=" + (document.body.dataset.asset || ""));
    if (r.ok) texts = await r.json();
  } catch (e) { /* English then */ }
}

// t translates an English text; %s and %d take the arguments in order.
export function t(key, ...args) {
  let s = texts[key] || key;
  let i = 0;
  return s.replace(/%[sd]/g, () => String(args[i++]));
}

// ---- API

export class ApiError extends Error {
  constructor(status, code, message) { super(message); this.status = status; this.code = code; }
}

// ITEM_FORMAT says what this page knows about the content of items; the
// server takes changes of items only from pages that know all of it. Raise
// it (here and in internal/web/api.go) when an editor of an earlier page
// would lose something of an item. 2: keys and credentials from elsewhere
// among several sign-ins (0.9.19).
const ITEM_FORMAT = "2";

export async function api(method, path, body) {
  const opt = { method, headers: { "X-PassZit-Items": ITEM_FORMAT }, credentials: "same-origin", cache: "no-store" };
  if (body !== undefined) {
    opt.headers["Content-Type"] = "application/json";
    opt.body = JSON.stringify(body);
  }
  let r;
  try {
    r = await fetch(path, opt);
  } catch (e) {
    throw new ApiError(0, "network", t("The server cannot be reached. Check the connection and try again."));
  }
  let data = null;
  try { data = await r.json(); } catch (e) { /* not JSON */ }
  if (!r.ok) {
    if (r.status === 401 && (!data || data.error === "signed_out") && path.indexOf("/api/login") !== 0 && path.indexOf("/api/recover") !== 0) {
      clearKeys();
      location.href = "/login?next=" + encodeURIComponent(location.pathname);
    }
    throw new ApiError(r.status, data && data.error || "error", data && data.message || t("Something went wrong (%s).", r.status));
  }
  return data;
}

// ---- files of items

// The id of a file comes from the content of its item, which another
// member of a shared vault may have written: only an id as pz.uuid makes
// it ever becomes part of an address ("../vaults/…" would name something
// else, with this user's session).
const FILE_ID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
export function isFileID(id) { return typeof id === "string" && FILE_ID.test(id); }

// fetchFile returns the sealed bytes of a file (from: another address that
// gives files, such as an opened emergency access).
// (Two at a time: a page with many pictures asks for all of them at once, and
// the server sends each user only a few at the same time.)
export async function fetchFile(id, from) {
  if (!isFileID(id)) throw new Error(t("This file is damaged."));
  while (fetching >= 2) await new Promise((r) => waiting.push(r));
  fetching++;
  try {
    for (let again = 0; ; again++) {
      const r = await fetch((from || "/api/files/") + id, { credentials: "same-origin", cache: "no-store" });
      if (r.ok) return new Uint8Array(await r.arrayBuffer());
      if (r.status !== 503 || again === 5) throw new Error(t("Something went wrong (%s).", r.status));
      await new Promise((go) => setTimeout(go, 2000 * (again + 1)));
    }
  } finally {
    fetching--;
    const next = waiting.shift();
    if (next) next();
  }
}
let fetching = 0;
const waiting = [];

// dropFile removes a file of an item nothing uses any more; a failure only
// leaves it behind. The item is named: a reference somebody planted may be
// the right id of a file in another item, which the server then keeps.
export async function dropFile(id, itemID) {
  if (isFileID(id) && isFileID(itemID)) await api("DELETE", "/api/files/" + id + "?item=" + itemID).catch(() => {});
}

// unsure tells whether a failed request may have done its work after all:
// no answer came, or one from in front of the server.
export function unsure(e) { return e instanceof ApiError && (e.status === 0 || e.status >= 500); }

// ---- DOM

export function el(tag, attrs, ...kids) {
  const e = document.createElement(tag);
  if (attrs) {
    for (const [k, v] of Object.entries(attrs)) {
      if (v === undefined || v === null || v === false) continue;
      if (k === "class") e.className = v;
      else if (k === "text") e.textContent = v;
      else if (k.startsWith("on") && typeof v === "function") e.addEventListener(k.slice(2), v);
      else if (k === "dataset") Object.assign(e.dataset, v);
      else e.setAttribute(k, v === true ? "" : v);
    }
  }
  for (const k of kids.flat()) {
    if (k === undefined || k === null || k === false) continue;
    e.append(k instanceof Node ? k : document.createTextNode(String(k)));
  }
  return e;
}

const NS = "http://www.w3.org/2000/svg";
// Icon paths (24×24, stroke); several follow Feather Icons (MIT), see THIRD_PARTY_LICENSES.md.
const ICONS = {
  ...SYMBOLS,
  plus: ["M12 5v14M5 12h14"],
  search: ["M11 18a7 7 0 1 0 0-14 7 7 0 0 0 0 14Z", "m20 20-4-4"],
  copy: ["M11 9h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2h-8a2 2 0 0 1-2-2v-8a2 2 0 0 1 2-2Z", "M5 15H4a1 1 0 0 1-1-1V4a1 1 0 0 1 1-1h10a1 1 0 0 1 1 1v1"],
  eye: ["M2 12s3.6-7 10-7 10 7 10 7-3.6 7-10 7S2 12 2 12Z", "M12 15a3 3 0 1 0 0-6 3 3 0 0 0 0 6Z"],
  eyeoff: ["M3 3l18 18", "M10.6 6.1A10 10 0 0 1 12 6c6.4 0 10 6 10 6a17 17 0 0 1-3.1 3.7M6.6 6.6C3.8 8.4 2 12 2 12s3.6 7 10 7c1.6 0 3-.4 4.3-1", "M9.9 9.9a3 3 0 0 0 4.2 4.2"],
  edit: ["M4 20h4L19 9l-4-4L4 16v4Z", "m13 7 4 4"],
  trash: ["M3 6h18M8 6V4h8v2M6 6l1 15h10l1-15"],
  star: ["m12 3 2.8 5.7 6.2.9-4.5 4.4 1 6.2L12 17.3 6.5 20.2l1-6.2L3 9.6l6.2-.9L12 3Z"],
  folder: ["M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V7Z"],
  grid: ["M3 3h7v7H3zM14 3h7v7h-7zM3 14h7v7H3zM14 14h7v7h-7z"],
  link: ["M10 14a5 5 0 0 0 7 0l3-3a5 5 0 0 0-7-7l-1 1", "M14 10a5 5 0 0 0-7 0l-3 3a5 5 0 0 0 7 7l1-1"],
  dice: ["M6 3h12a3 3 0 0 1 3 3v12a3 3 0 0 1-3 3H6a3 3 0 0 1-3-3V6a3 3 0 0 1 3-3Z", "M8 8h.01M16 8h.01M12 12h.01M8 16h.01M16 16h.01"],
  back: ["m15 18-6-6 6-6"],
  lock: ["M6 11h12a2 2 0 0 1 2 2v6a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2v-6a2 2 0 0 1 2-2Z", "M8 11V7a4 4 0 0 1 8 0v4"],
  restore: ["M3 12a9 9 0 1 0 3-6.7L3 8", "M3 3v5h5"],
  x: ["M18 6 6 18M6 6l12 12"],
  refresh: ["M21 12a9 9 0 1 1-3-6.7L21 8", "M21 3v5h-5"],
  alert: ["M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18Z", "M12 8v5M12 16.5v.01"],
  check: ["M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18Z", "m8 12 3 3 5-6"],
  external: ["M14 3h7v7M21 3l-9 9", "M19 14v5a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V7a2 2 0 0 1 2-2h5"],
  download: ["M12 3v12M7 10l5 5 5-5M5 21h14"],
  upload: ["M12 21V9M7 14l5-5 5 5M5 3h14"],
  more: ["M5 12h.01M12 12h.01M19 12h.01"],
  checks: ["m3 6 1.7 1.7L8 4.5M3 13l1.7 1.7L8 11.5M3 19.5l1.7 1.7L8 18", "M12 6h9M12 13h9M12 20h9"],
  filter: ["M3 5h18l-7 8.5V20l-4-2v-4.5L3 5Z"],
  folderplus: ["M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V7Z", "M12 10v6M9 13h6"],
  briefcase: ["M4 7h16a1 1 0 0 1 1 1v11a1 1 0 0 1-1 1H4a1 1 0 0 1-1-1V8a1 1 0 0 1 1-1Z", "M9 7V5a1 1 0 0 1 1-1h4a1 1 0 0 1 1 1v2M3 12h18"],
  pin: ["M12 21s-7-6.2-7-12a7 7 0 0 1 14 0c0 5.8-7 12-7 12Z", "M12 11.5a2.5 2.5 0 1 0 0-5 2.5 2.5 0 0 0 0 5Z"],
  building: ["M5 21V4a1 1 0 0 1 1-1h8a1 1 0 0 1 1 1v17M15 9h3a1 1 0 0 1 1 1v11M3 21h18", "M8 7h4M8 11h4M8 15h4"],
  server: ["M4 4h16v6H4zM4 14h16v6H4z", "M8 7h.01M8 17h.01"],
  network: ["M9 2h6v6H9zM2 16h6v6H2zM16 16h6v6h-6z", "M12 8v4M5 16v-2h14v2"],
  flag: ["M5 21V4", "M5 4h11l-2 4 2 4H5"],
  screen: ["M4 4h16a1 1 0 0 1 1 1v10a1 1 0 0 1-1 1H4a1 1 0 0 1-1-1V5a1 1 0 0 1 1-1Z", "M8 20h8M12 16v4", "m9 10 2 2 4-4"],
  chevr: ["m9 18 6-6-6-6"],
  foldout: ["m7 8 5-5 5 5", "m7 16 5 5 5-5"],
  foldin: ["m7 3 5 5 5-5", "m7 21 5-5 5 5", "M5 12h14"],
  chevd: ["m6 9 6 6 6-6"],
  chevl: ["m15 18-6-6 6-6"],
  qr: ["M4 4h6v6H4zM14 4h6v6h-6zM4 14h6v6H4z", "M14 14h2v2h-2zM18 14h2M14 18v2M18 18h2v2h-2"],
  clock: ["M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18Z", "M12 7v5l3 2"],
  shield: ["M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10Z", "m9 12 2 2 4-4"],
  paperclip: ["m21 12-8.5 8.5a5 5 0 0 1-7-7L14 5a3.5 3.5 0 0 1 5 5l-8.5 8.5a2 2 0 0 1-3-3L15 8"],
  users: ["M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2", "M9 11a4 4 0 1 0 0-8 4 4 0 0 0 0 8Z", "M22 21v-2a4 4 0 0 0-3-3.9M16 3.1a4 4 0 0 1 0 7.8"],
  vault: ["M5 4h14a2 2 0 0 1 2 2v12a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V6a2 2 0 0 1 2-2Z", "M12 15.5a3.5 3.5 0 1 0 0-7 3.5 3.5 0 0 0 0 7Z", "M12 8.5V7M12 17v-1.5M15.5 12H17M7 12h1.5"],
  settings: ["M12 15a3 3 0 1 0 0-6 3 3 0 0 0 0 6Z", "M12 2v3M12 19v3M4.2 4.2l2.1 2.1M17.7 17.7l2.1 2.1M2 12h3M19 12h3M4.2 19.8l2.1-2.1M17.7 6.3l2.1-2.1"],
  sliders: ["M3 7h9.2M17.8 7H21M3 17h3.2M11.8 17H21", "M15 9.8a2.8 2.8 0 1 0 0-5.6 2.8 2.8 0 0 0 0 5.6Z", "M9 19.8a2.8 2.8 0 1 0 0-5.6 2.8 2.8 0 0 0 0 5.6Z"],
  move: ["M5 12h14M13 6l6 6-6 6"],
  layers: ["m12 3 9 5-9 5-9-5 9-5Z", "m3 12.5 9 5 9-5M3 17l9 5 9-5"],
};

// icon draws an icon by its name: the thin ones above in the color of the
// text, "a-…" a two-tone picture (art.js), "folder:…" a folder with an icon
// on it, "tile:…" the tile of a kind with its icon ("tile:ssh:terminal").
export function icon(name) {
  // (a name may come from an item: only what is really in the lists counts)
  const paths = (n) => (Object.hasOwn(ICONS, n) ? ICONS[n] : []);
  const [what, a, b] = String(name).split(":");
  if (what === "folder" && a !== undefined) return picture(folderArt(paths(a)));
  if (what === "tile") return picture(tileArt(a, paths(b)));
  if (Object.hasOwn(ART, name)) return picture(ART[name]);
  const s = document.createElementNS(NS, "svg");
  s.setAttribute("class", "ic");
  s.setAttribute("viewBox", "0 0 24 24");
  s.setAttribute("aria-hidden", "true");
  s.setAttribute("fill", "none");
  s.setAttribute("stroke", "currentColor");
  s.setAttribute("stroke-width", "1.8");
  s.setAttribute("stroke-linecap", "round");
  s.setAttribute("stroke-linejoin", "round");
  for (const d of paths(name)) {
    const p = document.createElementNS(NS, "path");
    p.setAttribute("d", d);
    s.append(p);
  }
  return s;
}

export function button(label, opts) {
  const o = opts || {};
  const b = el("button", { type: o.type || "button", class: o.class || "secondary", title: o.title, "aria-label": o.aria, onclick: o.onclick, disabled: o.disabled });
  if (o.icon) b.append(icon(o.icon));
  if (label) b.append(el("span", { text: label }));
  return b;
}

export function showError(box, msg) {
  if (!box) { alert(msg); return; }
  box.textContent = msg;
  box.hidden = !msg;
  if (msg) box.scrollIntoView({ block: "nearest" });
}

// toast shows a short message at the bottom of the page.
// toast shows a line for a moment; act ({ text, icon, onclick }) puts a
// button into it, then it stays longer.
export function toast(msg, bad, act) {
  let box = document.getElementById("pz-toasts");
  if (!box) { box = el("div", { id: "pz-toasts", class: "toasts", role: "status", "aria-live": "polite" }); document.body.append(box); }
  const n = el("div", { class: "toast" + (bad ? " bad" : "") }, icon(bad ? "alert" : "check"), el("span", { text: msg }));
  if (act) n.append(button(act.text, { class: "secondary sm", icon: act.icon, onclick: () => { n.remove(); act.onclick(); } }));
  box.append(n);
  setTimeout(() => n.remove(), act ? 15000 : 3500);
}

// confirmBox asks a yes/no question in a dialog; resolves true for yes.
export function confirmBox(question, yes, danger) {
  return new Promise((resolve) => {
    const d = el("dialog", { class: "dlg" },
      el("p", { text: question }),
      el("div", { class: "row end" },
        button(t("Cancel"), { class: "ghost", onclick: () => { d.close(); resolve(false); } }),
        button(yes || t("OK"), { class: danger ? "danger" : "primary", onclick: () => { d.close(); resolve(true); } })));
    d.addEventListener("close", () => { d.remove(); resolve(false); });
    document.body.append(d);
    d.showModal();
  });
}

// busy shows a spinner in a button while work runs.
export async function busy(btn, work) {
  if (btn) { btn.disabled = true; btn.classList.add("loading"); }
  try { return await work(); } finally { if (btn) { btn.disabled = false; btn.classList.remove("loading"); } }
}

// nextFrame lets the browser paint (before Argon2id blocks for a moment).
// (A hidden tab gets no animation frames: the timeout goes on anyway.)
export function nextFrame() {
  return new Promise((r) => {
    const done = () => { clearTimeout(tm); r(); };
    const tm = setTimeout(done, 60);
    requestAnimationFrame(() => setTimeout(done, 0));
  });
}

// ---- clipboard: copied secrets are cleared again

let clipTimer = 0;
let clipSecret = null; // the copied secret until it is cleared

// When to clear is kept for this tab: after a lock, a sign-out or on another
// page of PassZit the one that is open then does it (app.js).
const CLIP = "pz.clip";
function clipAt(at) {
  try { if (at === null) sessionStorage.removeItem(CLIP); else sessionStorage.setItem(CLIP, String(at)); } catch (e) { /* no storage */ }
}

// clearSoon: a lock does not wait for the time.
export function clearSoon() {
  if (clipSecret === null) return;
  clipAt(0);
  clearTimeout(clipTimer);
  clipTimer = 0;
  clearClip();
}

// clearClip empties the clipboard if it still holds the copied secret (when
// the browser lets this page read it; otherwise it empties it anyway). A
// page without focus may not write: then it tries again when it gets focus.
async function clearClip() {
  if (clipSecret === null) return;
  if (document.hasFocus && !document.hasFocus()) return; // the focus event retries
  try {
    let now = null;
    // read only with a permission given before (no prompt for it now)
    try {
      const p = navigator.permissions ? await navigator.permissions.query({ name: "clipboard-read" }) : null;
      if (p && p.state === "granted") now = await navigator.clipboard.readText();
    } catch (e) { /* reading not allowed: clear anyway */ }
    if (now === null || now === clipSecret) await navigator.clipboard.writeText("");
    clipSecret = null;
    clipAt(null);
  } catch (e) { /* not focused after all: the next focus tries again */ }
}

// (Firefox writes to the clipboard only right after a click or a key)
for (const ev of ["click", "keydown"]) document.addEventListener(ev, () => { if (clipSecret !== null && !clipTimer) clearClip(); });
window.addEventListener("focus", () => { if (clipSecret !== null && !clipTimer) clearClip(); });
document.addEventListener("visibilitychange", () => { if (!document.hidden && clipSecret !== null && !clipTimer) clearClip(); });

export async function copy(text, secret, quiet) {
  try {
    await navigator.clipboard.writeText(text);
  } catch (e) {
    toast(t("The browser did not allow copying."), true);
    return false;
  }
  clearTimeout(clipTimer);
  clipTimer = 0;
  // a new copy replaces the secret on the clipboard: nothing to clear then
  clipSecret = null;
  clipAt(null);
  if (secret) {
    const secs = +document.body.dataset.clip || 30;
    clipAt(Date.now() + secs * 1000);
    clipSecret = text;
    clipTimer = setTimeout(() => { clipTimer = 0; clearClip(); }, secs * 1000);
    toast(t("Copied. The clipboard is cleared in %d seconds.", secs));
  } else {
    if (!quiet) toast(t("Copied."));
  }
  return true;
}

// ---- password strength (an estimate for the meter, not a promise)

export function strength(pw) {
  if (!pw) return { score: 0, bits: 0 };
  let pool = 0;
  if (/[a-z]/.test(pw)) pool += 26;
  if (/[A-Z]/.test(pw)) pool += 26;
  if (/[0-9]/.test(pw)) pool += 10;
  if (/[^A-Za-z0-9]/.test(pw)) pool += 33;
  if (/[^\x00-\x7f]/.test(pw)) pool += 100;
  let bits = pw.length * Math.log2(Math.max(pool, 2));
  // repeated characters and simple sequences are worth much less
  const uniq = new Set(pw).size;
  bits *= Math.min(1, 0.35 + uniq / pw.length);
  if (/^(.)\1+$/.test(pw) || /(0123|1234|2345|3456|4567|5678|6789|abcd|qwer|asdf|password|passwort|lozinka|admin)/i.test(pw)) bits = Math.min(bits, 20);
  // words separated by spaces or dashes: count them as words of a large list
  const words = pw.split(/[\s\-_.]+/).filter((w) => w.length >= 3);
  if (words.length >= 3) bits = Math.max(bits, words.length * 12.9);
  const score = bits < 40 ? 1 : bits < 60 ? 2 : bits < 80 ? 3 : 4;
  return { score, bits: Math.round(bits) };
}

const strengthNames = ["", "Weak", "Fair", "Good", "Strong"];

// wireStrength connects password inputs with data-strength to their meter.
export function wireStrength(root) {
  for (const inp of (root || document).querySelectorAll("input[data-strength]")) {
    const m = document.querySelector(inp.dataset.strength);
    if (!m) continue;
    const upd = () => {
      const s = strength(inp.value);
      m.dataset.score = s.score;
      m.querySelector("small").textContent = inp.value ? t(strengthNames[s.score]) + " · ~" + s.bits + " " + t("bits") : "";
    };
    inp.addEventListener("input", upd);
    upd();
  }
}

// wireReveal makes the eye buttons next to password fields show the text.
export function wireReveal(root) {
  (root || document).addEventListener("click", (ev) => {
    const b = ev.target.closest("[data-reveal]");
    if (!b) return;
    const inp = b.parentElement.querySelector("input");
    if (inp) inp.type = inp.type === "password" ? "text" : "password";
  });
}

// ---- unlocked keys in this tab: encrypted with a key that only the
// server session holds, so they survive page changes but not a lock,
// a sign-out or the end of the session.

const KEYS = "pz.keys";
// when they were unlocked: the PassZit extension tells when the user last
// locked there, and keys from before that are forgotten (a tab that slept or
// showed another site at that moment did not hear of it)
const SINCE = "pz.since";
export function keysSince() { try { return Number(sessionStorage.getItem(SINCE)) || 0; } catch (e) { return 0; } }

// extKnown remembers that an extension that tells this (0.9.14) was seen on
// these pages: only then is it worth waiting for its word.
const EXT = "pz.ext";
export function extKnown(yes) {
  try {
    if (yes === true) localStorage.setItem(EXT, "1"); else if (yes === false) localStorage.removeItem(EXT);
    return localStorage.getItem(EXT) === "1";
  } catch (e) { return false; }
}

export function hasKeys() { try { return !!sessionStorage.getItem(KEYS); } catch (e) { return false; } }

// ---- the lock after inactivity: the time of the last activity in any tab
// of this browser stands beside the keys, so it also counts on pages without
// the vault, while the computer sleeps and after the browser was closed.

const ACTIVE = "pz.active";
let touched = 0;

export function touch(now) {
  if (!now && Date.now() - touched < 5000) return;
  touched = Date.now();
  try { localStorage.setItem(ACTIVE, String(touched)); } catch (e) {
    // no room for it: at least for the pages of this tab
    try { sessionStorage.setItem(ACTIVE, String(touched)); } catch (x) { /* no storage at all */ }
  }
}

// idleLeft is how many milliseconds are left until the lock (0: it is
// time); null: no automatic lock, or no way to know.
export function idleLeft() {
  const mins = +document.body.dataset.lock || 0;
  if (mins <= 0) return null;
  let at;
  try { at = Math.max(+localStorage.getItem(ACTIVE) || 0, +sessionStorage.getItem(ACTIVE) || 0); } catch (e) { return null; }
  const age = Date.now() - at;
  // a time in the future: the clock was changed, so nothing is known
  return age < -60000 ? 0 : Math.max(0, mins * 60000 - age);
}

export async function saveKeys(keys) {
  touch(true);
  const { key } = await api("GET", "/api/session/key");
  const blob = await pz.sealJSON(pz.unb64u(key), { a: pz.b64u(keys.accountKey), p: pz.b64u(keys.privateKey), u: pz.b64u(keys.publicKey) }, pz.AAD.session());
  sessionStorage.setItem(KEYS, blob);
  sessionStorage.setItem(SINCE, String(Date.now()));
  window.dispatchEvent(new Event("pz-unlocked"));
}

export async function loadKeys() {
  const blob = sessionStorage.getItem(KEYS);
  if (!blob) return null;
  if (idleLeft() === 0) { await lockNow(); return null; }
  try {
    const { key } = await api("GET", "/api/session/key");
    const k = await pz.openJSON(pz.unb64u(key), blob, pz.AAD.session());
    return { accountKey: pz.unb64u(k.a), privateKey: pz.unb64u(k.p), publicKey: pz.unb64u(k.u) };
  } catch (e) {
    if (e instanceof ApiError && e.status === 0) throw e;
    sessionStorage.removeItem(KEYS);
    return null;
  }
}

export function clearKeys() {
  try { sessionStorage.removeItem(KEYS); sessionStorage.removeItem(SINCE); } catch (e) { /* ignore */ }
}

// lockNow forgets the keys here and on the server. It does not wait long
// for a server that does not answer.
export async function lockNow() {
  clearKeys();
  await Promise.race([api("POST", "/api/session/lock").catch(() => { /* signed out anyway */ }), new Promise((r) => setTimeout(r, 3000))]);
}

// tabs connects the pages of this server in the same browser: a lock in one
// tab locks the others, and activity in one keeps the others open.
export const tabs = typeof BroadcastChannel === "function" ? new BroadcastChannel("pz-tabs") : null;

export function tellTabs(type) {
  try { if (tabs) tabs.postMessage({ type }); } catch (e) { /* closed */ }
}

// onTabs calls fn with the type of every message from another tab, and
// whether the PassZit extension sent it (then the server does not know yet).
export function onTabs(fn) {
  if (tabs) tabs.addEventListener("message", (ev) => { if (ev.data && typeof ev.data.type === "string") fn(ev.data.type, ev.data.ext === true); });
}

// The sign-out button also forgets the keys of this tab and tells the others:
// what they show would stay on the screen until they ask the server again.
// before (optional) runs first and may take a moment.
export function wireLogout(before) {
  const f = document.getElementById("pz-logout");
  if (!f || f.dataset.wired) return;
  f.dataset.wired = "1";
  f.addEventListener("submit", async (ev) => {
    clearSoon(); clearKeys(); tellTabs("lock");
    if (!before) return;
    ev.preventDefault();
    try { await before(); } finally { f.submit(); }
  });
}

// ---- weaker key derivation than before

// The server says how the master password becomes keys (it must, before the
// sign-in). Somebody who controls its answers could ask for a weak way, to
// guess the password from what the browser sends. This browser remembers the
// strongest one an account used and asks before it uses less.
const KDFS = "pz-kdf:";
const kdfName = (email) => KDFS + String(email || "").trim().toLowerCase();

function kdfSeen(email) {
  try { const k = JSON.parse(localStorage.getItem(kdfName(email))); return k && pz.validKDF(k) ? k : null; } catch (e) { return null; }
}

// kdfAsk goes on only with the same or a stronger way, or a yes.
export async function kdfAsk(email, kdf) {
  const seen = kdfSeen(email);
  if (!seen || !pz.kdfBelow(kdf, seen)) return;
  if (!(await confirmBox(t("The server asks for weaker protection of your master password than this browser used for this account before. If your administrator did not lower it on purpose, somebody may have changed the server: stop and ask. Go on anyway?"), t("Use the weaker settings"), true))) {
    throw new Error(t("Stopped: the master password was not used. Ask your administrator whether the key derivation was lowered."));
  }
}

// kdfKeep remembers what the account uses, once the password was right. A
// weaker way gets here only after the yes above.
export function kdfKeep(email, kdf) {
  if (!email || !pz.validKDF(kdf)) return;
  const seen = kdfSeen(email);
  let k = { alg: kdf.alg, m: kdf.m, t: kdf.t, p: kdf.p };
  if (seen && !pz.kdfBelow(kdf, seen) && seen.alg === kdf.alg) k = Object.assign(k, { m: kdf.m === undefined ? undefined : Math.max(seen.m || 0, kdf.m), t: Math.max(seen.t, kdf.t) });
  try { localStorage.setItem(kdfName(email), JSON.stringify(k)); } catch (e) { /* no storage */ }
}

// ownEmail is the address this page was opened for: the memory is looked up
// under it, not under one that comes with the settings it is to check.
const ownEmail = (acct) => document.body.dataset.email || acct.email;

// myAccount loads the own account for a step that uses the master password.
export async function myAccount() {
  const acct = await api("GET", "/api/account");
  await kdfAsk(ownEmail(acct), acct.kdf);
  return acct;
}

// unlockWithPassword derives the keys and opens the account key; it also
// returns the auth key (for checks that need the master password again).
export async function unlockWithPassword(acct, password) {
  const salt = pz.unb64u(acct.salt);
  const { auth, wrap } = await pz.keysFromPassword(password, salt, acct.kdf);
  try {
    const keys = await pz.unlockAccount(wrap, acct);
    kdfKeep(ownEmail(acct), acct.kdf);
    return { keys, auth: pz.b64u(auth) };
  } finally {
    pz.wipe(wrap);
  }
}

// authFor returns the auth key of a master password (for re-checks).
export async function authFor(acct, password) {
  const { auth, wrap } = await pz.keysFromPassword(password, pz.unb64u(acct.salt), acct.kdf);
  pz.wipe(wrap);
  return pz.b64u(auth);
}

// kdfWeaker reports an account whose key derivation the policy raises: the
// policy is above it somewhere (pz.kdfBelow) and below it nowhere. Only
// then is the account key wrapped again on unlock; a policy with less
// memory or fewer passes (even with more of the other) never lowers an
// account by itself.
export function kdfWeaker(have, want) {
  if (!pz.validKDF(want) || !pz.validKDF(have)) return false;
  return pz.kdfBelow(have, want) && !pz.kdfBelow(want, have);
}

// safeFileType is the type a decrypted file gets as a blob: URL on this
// origin. The type comes from whoever made the file; a page type (HTML,
// SVG, …) opened from the blob would run on PassZit's origin, so only
// pictures and PDF keep theirs.
const VIEWABLE = ["image/png", "image/jpeg", "image/gif", "image/webp", "image/avif", "application/pdf"];
export function safeFileType(type) {
  const t = String(type || "").toLowerCase().split(";")[0].trim();
  return VIEWABLE.includes(t) ? t : "application/octet-stream";
}
