// Import and export of the web vault. Everything happens in the browser:
// files are read and written here; the server only receives the items
// already encrypted. Imports turn every format into PassZit item data
// ({ type, name, folder, login: { username, password, urls, totp }, notes,
// fields, favorite }); "folder" holds a folder name until the vault maps it.
import * as pz from "./crypto.js";
import { noProto } from "./crypto.js";
import { signIns } from "./item.js";

// ---- CSV (RFC 4180: quotes, doubled quotes, line breaks inside quotes)

export function parseCSV(text) {
  const s = text.replace(/^﻿/, "");
  const rows = [];
  let row = [], field = "", quoted = false;
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (quoted) {
      if (c === '"') {
        if (s[i + 1] === '"') { field += '"'; i++; } else quoted = false;
      } else field += c;
    } else if (c === '"' && field === "") quoted = true;
    else if (c === ",") { row.push(field); field = ""; }
    else if (c === "\n" || c === "\r") {
      if (c === "\r" && s[i + 1] === "\n") i++;
      row.push(field); field = "";
      if (row.length > 1 || row[0] !== "") rows.push(row);
      row = [];
    } else field += c;
  }
  row.push(field);
  if (row.length > 1 || row[0] !== "") rows.push(row);
  return rows;
}

// A cell that starts like a formula (= + - @, tab, CR) gets an apostrophe,
// so a spreadsheet shows it as text instead of running it. A value that
// already starts with apostrophes before such a character gets one more,
// so the import of a PassZit CSV (and only of one: other programs do not
// add them) takes exactly one away and gets the value back as it was.
const FORMULA = /^[=+\-@\t\r]/;
const ESCAPED = /^'+[=+\-@\t\r]/;
// Spreadsheets with ";" as their list separator (Serbian, German, ... settings)
// split a cell again at ";", at tabs and at line breaks, also inside quotes,
// and then run what starts like a formula there. Such a place gets an
// apostrophe too; + and - only when what follows could do something (a call,
// a reference to another file or program), so lists in notes stay as they are.
const INNER = /([;\t\r\n])(?='*"*(?:[=@]|[+\-][^;\t\r\n]*[(|!\[]))/g;
const INNER_ESCAPED = /([;\t\r\n])'(?='*"*(?:[=@]|[+\-][^;\t\r\n]*[(|!\[]))/g;

function csvField(v) {
  let s = v === undefined || v === null ? "" : String(v);
  const start = FORMULA.test(s) || ESCAPED.test(s) ? "'" : "";
  s = start + s.replace(INNER, "$1'");
  return /[",\r\n]/.test(s) || /^\s|\s$/.test(s) ? '"' + s.replace(/"/g, '""') + '"' : s;
}

export function toCSV(rows) { return rows.map((r) => r.map(csvField).join(",")).join("\r\n") + "\r\n"; }

// ---- item helpers

export function blankItem(type) {
  return { type: type || "login", name: "", folder: "", favorite: false, notes: "", fields: [], history: [], passwordChanged: "",
    login: { username: "", password: "", urls: [], totp: "" } };
}

function hostName(u) {
  try { return new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(u) ? u : "https://" + u).hostname; } catch (e) { return ""; }
}

function finish(it) {
  it.name = (it.name || "").trim() || hostName(it.login.urls[0] || "") || it.login.username || "(no name)";
  it.login.urls = it.login.urls.map((u) => u.trim()).filter(Boolean);
  if (it.type !== "login") it.login = { username: "", password: "", urls: [], totp: "" };
  return it;
}

// ---- CSV of browsers and other password managers, recognised by the headers

// Per value the names in order of preference: a file with a "username" and
// an "email" column has the user name in the first, wherever they stand.
const HEADERS = {
  name: ["name", "title", "item name", "account"],
  url: ["url", "login_uri", "login uri", "website", "web site", "uri", "urls", "login url", "hostname", "web address"],
  username: ["username", "login_username", "user name", "login name", "user", "login", "email", "e-mail"],
  password: ["password", "login_password", "pass", "pwd", "passwort"],
  notes: ["note", "notes", "extra", "comments", "comment"],
  totp: ["totp", "login_totp", "otpauth", "otpurl", "otp url", "otp", "otpsecret", "otp secret", "one-time password"],
  folder: ["folder", "grouping", "group", "category", "collections", "vault"],
  favorite: ["favorite", "fav", "favourite"],
  type: ["type"],
  fields: ["fields"],
};

// Columns that say nothing about a login: dates, internal ids and flags of
// the program that made the file.
const NOISE = new Set(["httprealm", "formactionorigin", "guid", "timecreated", "timelastused", "timepasswordchanged", "createtime", "modifytime",
  "created", "modified", "last modified", "created at", "updated at", "icon", "reprompt", "archived"]);
// (RfFields: RoboForm's own list of form fields, passwords included)
const SECRETISH = /pass|pwd|secret|token|\bpin\b|code|cvv|cvc|key|otp|kennwort|wachtwoord|contrase|senha|has[łl]o|lozink|парол|heslo|[şs]ifre|parola|\bclave\b|密码|密碼|パスワード|^rffields/i;

// columns finds the columns of each value, the preferred one first.
function columns(header) {
  const h = header.map((x) => x.trim().toLowerCase());
  const map = {};
  for (const [k, names] of Object.entries(HEADERS)) {
    const list = [];
    for (const n of names) h.forEach((x, i) => { if (x === n) list.push(i); });
    if (list.length) map[k] = list;
  }
  return map;
}

// splitURLs: some programs put several addresses into one cell, on lines
// or with commas. A comma in the query of an address is part of it.
function splitURLs(v) {
  return v.includes("?") ? v.split(/\n+|,\s*(?=[a-z][a-z0-9+.-]*:\/\/)/i) : v.split(/[\n,]+/);
}

// The columns of PassZit's own CSV export. Newer exports add
// "passzit_fields" (the fields as JSON, with their hidden flag) and escape
// leading apostrophes (ESCAPED); older ones have only these ten.
const OWN_HEADER = ["folder", "favorite", "type", "name", "url", "username", "password", "totp", "notes", "fields"];
const OWN_FIELDS = "passzit_fields";
// An empty last column that says: apostrophes also stand inside cells (INNER).
const OWN_INNER = "passzit_escaped";

// ownCSV tells PassZit's own export apart: 0 not ours, 1 the
// oldest exports, 2 with the fields as JSON, 3 with apostrophes inside cells too.
function ownCSV(header) {
  const h = header.map((x) => x.trim().toLowerCase());
  if (!OWN_HEADER.every((x, i) => h[i] === x)) return 0;
  if (h[OWN_HEADER.length] !== OWN_FIELDS) return 1;
  return h[OWN_HEADER.length + 1] === OWN_INNER ? 3 : 2;
}

// ownFields reads the JSON column of a current export (null: none or damaged).
function ownFields(v) {
  if (!v) return null;
  let list;
  try { list = JSON.parse(v); } catch (e) { return null; }
  if (!Array.isArray(list)) return null;
  return list.filter((f) => f && typeof f === "object").map((f) => ({ name: String(f.name ?? ""), value: String(f.value ?? ""), hidden: !!f.hidden }));
}

export function fromCSV(text) {
  const rows = parseCSV(text);
  if (rows.length < 1) throw new Error("empty");
  const col = columns(rows[0]);
  if (col.password === undefined && col.notes === undefined) throw new Error("unknown");
  // Only PassZit adds an apostrophe before formula characters: in files of
  // other programs a leading apostrophe is part of the value (a password
  // like '-x9). A current PassZit export escapes real leading apostrophes,
  // so one comes off; an older one did not, so one comes off before a
  // formula character only (as those versions did).
  const own = ownCSV(rows[0]);
  const unescape = (v) => {
    if (own === 3) v = v.replace(INNER_ESCAPED, "$1");
    if (own >= 2) return ESCAPED.test(v) ? v.slice(1) : v;
    if (own === 1) return v[0] === "'" && FORMULA.test(v.slice(1)) ? v.slice(1) : v;
    return v;
  };
  // the first column of a value that is filled in this row
  const at = (r, k) => (col[k] || []).find((i) => r[i]);
  const get = (r, k) => { const i = at(r, k); return i === undefined ? "" : unescape(r[i]); };
  // what no value took goes into fields, so nothing is lost unnoticed
  const rest = (r, it) => {
    const used = new Set(Object.keys(HEADERS).map((k) => at(r, k)));
    const have = new Set([...used].map((i) => (i === undefined ? "" : r[i])));
    rows[0].forEach((name, i) => {
      const n = name.trim();
      if (used.has(i) || !r[i] || have.has(r[i]) || NOISE.has(n.toLowerCase())) return;
      it.fields.push({ name: n || "Column " + (i + 1), value: r[i], hidden: !n || SECRETISH.test(n) });
    });
  };
  const jsonCol = own >= 2 ? OWN_HEADER.length : -1;
  const items = [];
  for (const r of rows.slice(1)) {
    if (r.every((x) => !x)) continue;
    const t = get(r, "type").toLowerCase();
    const url = get(r, "url");
    const lastpassNote = url === "http://sn"; // LastPass marks secure notes so
    const it = blankItem(t === "note" || t === "securenote" || t === "secure note" || lastpassNote ? "note" : "login");
    it.name = get(r, "name");
    it.notes = get(r, "notes");
    it.folder = get(r, "folder").replace(/\\/g, "/");
    it.favorite = ["1", "true", "yes", "x"].includes(get(r, "favorite").toLowerCase());
    it.login.username = get(r, "username");
    it.login.password = get(r, "password");
    it.login.totp = get(r, "totp");
    // our own export has one address per line; a comma belongs to it
    it.login.urls = lastpassNote ? [] : own ? url.split(/[\r\n]+/) : splitURLs(url);
    const exact = jsonCol >= 0 ? ownFields(unescape(r[jsonCol] || "")) : null;
    if (exact) it.fields = exact;
    else {
      for (const line of get(r, "fields").split("\n")) {
        const m = line.match(/^([^:]+):\s?(.*)$/);
        if (m) it.fields.push({ name: m[1], value: m[2], hidden: false });
      }
      if (!own) rest(r, it);
    }
    items.push(finish(it));
  }
  return { format: "CSV", items };
}

// ---- Bitwarden JSON (unencrypted export)

// bwPasskey turns a passkey of the file into ours (null: not one we can use:
// another kind of key, or one whose use the website counts).
function bwPasskey(f) {
  const s = (v) => (v == null || typeof v === "object" ? "" : String(v));
  const b64u = (v) => v.replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  const id = s(f.credentialId), guid = /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i.test(id);
  if (f.keyType !== "public-key" || f.keyAlgorithm !== "ECDSA" || f.keyCurve !== "P-256" || (Number(f.counter) || 0) > 0 || !s(f.rpId)) return null;
  try {
    const key = pz.unb64u(b64u(s(f.keyValue)));
    const cred = guid ? Uint8Array.from(id.replace(/-/g, "").match(/../g), (x) => parseInt(x, 16)) : id.startsWith("b64.") ? pz.unb64u(b64u(id.slice(4))) : null;
    if (!cred || !cred.length || key.length < 60 || key.length > 300 || key[0] !== 0x30) return null;
    const handle = b64u(s(f.userHandle));
    pz.unb64u(handle);
    return { credentialId: pz.b64u(cred), rpId: s(f.rpId).toLowerCase(), userHandle: handle, userName: s(f.userName), userDisplayName: s(f.userDisplayName),
      privateKey: pz.b64u(key), algorithm: -7, created: bwDate(f.creationDate) };
  } catch (e) { return null; }
}

function bwDate(v) {
  const d = new Date(typeof v === "string" ? v : "");
  return isNaN(d) ? "" : d.toISOString();
}

export function fromBitwarden(data) {
  if (data.encrypted) throw new Error("bitwarden-encrypted");
  // the file comes from outside: lists that are not lists and values that
  // are not text are taken as empty, not as a reason to fail the import
  const list = (v) => (Array.isArray(v) ? v.filter((x) => x && typeof x === "object") : []);
  const s = (v) => (v == null || typeof v === "object" ? "" : String(v));
  const folders = new Map();
  for (const f of list(data.folders)) folders.set(f.id, s(f.name));
  // the export of an organization has collections instead of folders
  const collections = new Map();
  for (const c of list(data.collections)) collections.set(c.id, s(c.name));
  const items = [];
  let passkeys = 0, unknown = 0; // what has no place here
  for (const b of list(data.items)) {
    // 1 login, 2 secure note, 3 card, 4 identity, 5 SSH key
    const type = { 1: "login", 2: "note", 3: "card", 4: "identity", 5: "sshkey" }[b.type];
    if (!type) { unknown++; continue; }
    const it = blankItem(type);
    it.name = s(b.name);
    it.notes = s(b.notes);
    it.favorite = !!b.favorite;
    const coll = (Array.isArray(b.collectionIds) ? b.collectionIds : []).map((id) => collections.get(id)).filter(Boolean);
    it.folder = folders.get(b.folderId) || coll[0] || "";
    if (b.login && typeof b.login === "object") {
      it.login.username = s(b.login.username);
      it.login.password = s(b.login.password);
      it.login.totp = s(b.login.totp);
      it.login.urls = list(b.login.uris).map((u) => s(u.uri)).filter(Boolean);
      if (type === "login") {
        // an item here holds one passkey
        for (const f of list(b.login.fido2Credentials)) {
          const k = it.passkey ? null : bwPasskey(f);
          if (k) it.passkey = k; else passkeys++;
        }
        it.passwordChanged = bwDate(b.login.passwordRevisionDate);
        it.history = list(b.passwordHistory).map((h) => ({ password: s(h.password), changed: bwDate(h.lastUsedDate) })).filter((h) => h.password)
          .sort((x, y) => (x.changed < y.changed ? -1 : x.changed > y.changed ? 1 : 0)).slice(-20);
      }
    }
    if (type === "card" && b.card) {
      const c = b.card;
      it.card = { holder: s(c.cardholderName), number: s(c.number), expMonth: s(c.expMonth), expYear: s(c.expYear), code: s(c.code), brand: s(c.brand) };
    }
    if (type === "identity" && b.identity) {
      const p = b.identity;
      it.identity = { title: s(p.title), first: s(p.firstName), middle: s(p.middleName), last: s(p.lastName), email: s(p.email), phone: s(p.phone), company: s(p.company), username: s(p.username),
        address1: s(p.address1), address2: [p.address2, p.address3].filter(Boolean).join(", "), postal: s(p.postalCode), city: s(p.city), state: s(p.state), country: s(p.country) };
      // what our identities have no place for stays with the item
      for (const [name, v] of [["Social security number", p.ssn], ["Passport number", p.passportNumber], ["License number", p.licenseNumber]]) {
        if (s(v)) it.fields.push({ name, value: s(v), hidden: true });
      }
    }
    if (type === "sshkey" && b.sshKey) {
      const k = b.sshKey;
      it.ssh = { privateKey: s(k.privateKey), publicKey: s(k.publicKey), passphrase: "", fingerprint: s(k.keyFingerprint) };
    }
    for (const f of list(b.fields)) it.fields.push({ name: s(f.name), value: s(f.value), hidden: f.type === 1 });
    if (coll.length > 1) it.fields.push({ name: "Collections", value: coll.join(", "), hidden: false });
    items.push(finish(it));
  }
  return { format: "Bitwarden", items, passkeys, unknown };
}

// ---- KeePass 2 XML (KeePass and KeePassXC "XML" export, unencrypted)

export function fromKeePassXML(text) {
  const doc = new DOMParser().parseFromString(text, "application/xml");
  if (doc.querySelector("parsererror") || !doc.querySelector("KeePassFile")) throw new Error("unknown");
  const items = [];
  const recycle = (doc.querySelector("Meta > RecycleBinUUID") || {}).textContent || "";
  const walk = (group, path, root) => {
    const uuid = (group.querySelector(":scope > UUID") || {}).textContent || "";
    if (recycle && uuid === recycle) return;
    const name = (group.querySelector(":scope > Name") || {}).textContent || "";
    const here = root ? "" : (path ? path + "/" : "") + name; // the root group is no folder
    for (const e of group.querySelectorAll(":scope > Entry")) {
      const it = blankItem("login");
      it.folder = here;
      for (const s of e.querySelectorAll(":scope > String")) {
        const k = (s.querySelector("Key") || {}).textContent || "";
        const vEl = s.querySelector("Value");
        const v = vEl ? vEl.textContent : "";
        if (k === "Title") it.name = v;
        else if (k === "UserName") it.login.username = v;
        else if (k === "Password") it.login.password = v;
        else if (k === "URL") it.login.urls = v ? [v] : [];
        else if (k === "Notes") it.notes = v;
        else if (k === "otp" || k === "TOTP Seed") it.login.totp = v;
        else if (v) it.fields.push({ name: k, value: v, hidden: !!vEl && vEl.getAttribute("ProtectInMemory") === "True" });
      }
      if (!it.login.password && !it.login.username && !it.login.urls.length && it.notes) it.type = "note";
      items.push(finish(it));
    }
    for (const g of group.querySelectorAll(":scope > Group")) walk(g, here, false);
  };
  const root = doc.querySelector("KeePassFile > Root > Group");
  if (root) walk(root, "", true);
  return { format: "KeePass", items };
}

// ---- PassZit encrypted export

export async function exportEncrypted(payload, password, kdf) {
  const salt = pz.random(16);
  const key = await pz.masterKey(password, salt, kdf);
  try {
    const data = await pz.sealJSON(key, payload, pz.AAD.export());
    return JSON.stringify({ passzit_export: 1, kdf, salt: pz.b64u(salt), data }, null, 1);
  } finally {
    pz.wipe(key);
  }
}

export async function importEncrypted(file, password) {
  if (!pz.validKDF(file.kdf)) throw new Error("unknown");
  const key = await pz.masterKey(password, pz.unb64u(file.salt), file.kdf);
  try {
    return await pz.openJSON(key, file.data, pz.AAD.export());
  } finally {
    pz.wipe(key);
  }
}

// exportCSV writes items (with folder names) as PassZit CSV. "fields" is
// readable by people and other programs; "passzit_fields" keeps them
// exactly (hidden flag, line breaks, ":" in names) for PassZit's import.
export function exportCSV(items) {
  const rows = [[...OWN_HEADER, OWN_FIELDS, OWN_INNER]];
  for (const d of items) {
    let l = d.login || {};
    const fields = d.fields || [];
    const signs = signIns(d);
    if (signs[0] && signs[0].id) { // nothing in the main sign-in: the first of the others stands in its line
      l = signs.shift().data.login;
    }
    rows.push([d.folderName || "", d.favorite ? "1" : "", d.type || "login", d.name || "", (l.urls || []).join("\n"), l.username || "", l.password || "",
      l.totp || "", d.notes || "", fields.map((f) => f.name + ": " + f.value).join("\n"),
      fields.length ? JSON.stringify(fields.map((f) => ({ name: f.name || "", value: f.value || "", hidden: !!f.hidden }))) : "", ""]);
    // a table has one login in a line: further sign-ins follow with the same name
    for (const s of signs) {
      const x = s.id && s.data.login;
      if (x) rows.push([d.folderName || "", "", "login", d.name || "", (x.urls || []).join("\n"), x.username || "", x.password || "", x.totp || "", "", "", "", ""]);
    }
  }
  return toCSV(rows);
}

// detect reads any supported file. A PassZit encrypted export needs its
// password: the result then says { encrypted: file } and the caller asks.
export function detect(text) {
  const t = text.replace(/^﻿/, "").trimStart();
  if (t.startsWith("{")) {
    let data;
    try { data = noProto(JSON.parse(t)); } catch (e) { throw new Error("unknown"); }
    if (data.passzit_export === 1) return { format: "PassZit", encrypted: data };
    if (Array.isArray(data.items)) return fromBitwarden(data);
    throw new Error("unknown");
  }
  if (t.startsWith("<")) return fromKeePassXML(t);
  return fromCSV(t);
}

// inVault returns a function that finds an item of the vault an imported one
// adds nothing to (or null). The same name, user name and password are not
// enough: what is skipped may be gone with the old password manager, so
// everything else in it has to be in the vault as well.
export function inVault(items) {
  const have = new Map();
  for (const it of items) {
    const k = dedupeKey(it.data);
    if (!have.has(k)) have.set(k, []);
    have.get(k).push(it);
  }
  return (d) => (have.get(dedupeKey(d)) || []).find((it) => covers(it.data, d)) || null;
}

function covers(have, d) {
  const plain = (x) => String(x || "").replace(/\s+/g, " ").trim();
  const lines = (x) => String(x || "").split("\n").map(plain).filter(Boolean);
  const text = (x) => JSON.stringify(x, (k, v) => (v && typeof v === "object" && !Array.isArray(v) ? Object.fromEntries(Object.entries(v).sort(([m], [n]) => (m < n ? -1 : 1))) : v));
  const code = (x) => String(x || "").replace(/\s+/g, "").toLowerCase();
  const inside = (a, b, key) => { const l = new Set((a || []).map(key)); return (b || []).every((x) => l.has(key(x))); };
  const sameLogin = (a, b) => {
    const x = a.login || {}, y = b.login || {}, c = a.connect || {}, e = b.connect || {};
    return (!y.totp || code(y.totp) === code(x.totp)) && inside(x.urls, (y.urls || []).filter(Boolean), plain) &&
      (!(e.tool || e.host) || ["tool", "host", "port", "user"].every((k) => String(e[k] || "") === String(c[k] || ""))) &&
      inside(a.history, b.history, (h) => (h || {}).password || "") && (!b.label || b.label === a.label) &&
      ["source", "rotation"].every((k) => !b[k] || text(b[k]) === text(a[k]));
  };
  if (!inside(lines(have.notes), lines(d.notes), (x) => x)) return false;
  if (!inside(have.fields, (d.fields || []).filter((f) => f && f.value), (f) => (f.name || "") + "\u0000" + (f.value || ""))) return false;
  if (d.passkey && d.passkey.credentialId !== (have.passkey || {}).credentialId) return false;
  if ((d.attachments || []).length > (have.attachments || []).length || (d.doc && !have.doc)) return false;
  const a = signIns(have), b = signIns(d);
  return b.every((s, i) => a[i] && sameLogin(a[i].data, s.data));
}

// dedupeKey tells items apart by what every one of them has; see inVault.
export function dedupeKey(d) {
  const l = d.login || {};
  return [d.type, (d.name || "").toLowerCase(), (l.username || "").toLowerCase(), hostName((l.urls || [])[0] || ""), l.password || "", d.type === "note" ? d.notes : "",
    // cards, identities and keys are told apart by what they hold
    // (without the empty parts, so a part that came with a later version changes nothing)
    ...(Array.isArray(d.logins) && d.logins.length ? [signIns(d).map((s) => { const x = s.data.login || {}; return [x.username, x.password, (x.urls || []).join(" "), (s.data.connect || {}).host, ...(s.data.ssh ? [s.data.ssh.publicKey || s.data.ssh.privateKey] : []), ...(s.data.source ? [s.data.source.kind] : [])].join("\u0001"); }).join("\u0002")] : []),
    ...[d.card, d.identity, d.ssh].map((x) => (x ? Object.keys(x).sort().filter((k) => x[k]).map((k) => k + "=" + x[k]).join("\u0001") : ""))].join("\u0000");
}
