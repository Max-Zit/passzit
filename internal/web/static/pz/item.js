// The shape of a decrypted item, for the web vault and the extension. What
// is inside an item was written by any member of its vault, with any
// program: a number where a text belongs, or a text where a list belongs,
// must not stop the page or the extension for everybody else.

const TEXT = ["type", "name", "label", "folder", "parent", "notes", "passwordChanged", "passwordChangedBy"];
// parts of an item and the texts in them the code works with
const PARTS = { login: ["username", "password", "totp"], card: ["holder", "number", "expMonth", "expYear", "code", "brand"],
  identity: ["title", "first", "middle", "last", "company", "email", "phone", "username", "address1", "address2", "postal", "city", "state", "country"], ssh: ["privateKey", "publicKey", "passphrase", "fingerprint"],
  connect: ["tool", "host", "user"], passkey: ["rpId", "credentialId", "userName"], rotation: [] };
const LISTS = { fields: ["name", "value"], history: ["password", "changed", "by"], attachments: ["id", "name", "type", "key"] };

const SIGNIN = ["label", "username", "password", "totp", "passwordChanged", "passwordChangedBy"];

const isObject = (v) => !!v && typeof v === "object" && !Array.isArray(v);
const text = (v) => (typeof v === "string" ? v : typeof v === "number" || typeof v === "boolean" ? String(v) : "");

// texts returns o with the named values as texts (o itself when they are).
function texts(o, names) {
  let out = o;
  for (const k of names) {
    if (o[k] === undefined || typeof o[k] === "string") continue;
    if (out === o) out = Object.assign({}, o);
    out[k] = text(o[k]);
  }
  return out;
}

function tidyURLs(p) {
  if (Array.isArray(p.urls) && p.urls.every((u) => typeof u === "string")) return p;
  return Object.assign({}, p, { urls: Array.isArray(p.urls) ? p.urls.map(text).filter(Boolean) : p.urls ? [text(p.urls)].filter(Boolean) : [] });
}

function tidyPort(p) {
  if (p.port === undefined || (Number.isInteger(p.port) && p.port >= 0 && p.port <= 65535)) return p;
  const n = /^\d{1,5}$/.test(p.port) ? +p.port : 0;
  return Object.assign({}, p, { port: n <= 65535 ? n : 0 });
}

function tidyList(list, names) {
  if (!Array.isArray(list)) return [];
  const l = list.filter(isObject).map((x) => texts(x, names));
  return l.length !== list.length || l.some((x, i) => x !== list[i]) ? l : list;
}

// tidySource: where a sign-in takes its credentials from (creds.js). Anything
// not understood asks the user, it never falls back to stored ones.
function tidySource(s) {
  if (s === null) return null;
  if (!isObject(s) || s.kind !== "item") return isObject(s) && s.kind === "personal" ? s : { kind: "personal" };
  return texts(Object.assign({ item: "", sign: "", vault: "", name: "" }, s), ["kind", "item", "sign", "vault", "name"]);
}

// tidySignIns: every further sign-in has an id of its own that fits into
// "item#id"; one without gets it from its place in the list.
function tidySignIns(list) {
  if (!Array.isArray(list)) return [];
  const seen = new Set();
  const l = list.filter(isObject).map((x, i) => {
    let e = tidyURLs(texts(x, SIGNIN));
    const own = (k, v) => { if (e[k] !== v) e = Object.assign({}, e, { [k]: v }); };
    if (typeof e.id !== "string" || !/^[A-Za-z0-9_-]{1,40}$/.test(e.id) || seen.has(e.id)) {
      let id = "n" + i;
      while (seen.has(id)) id += "x";
      own("id", id);
    }
    seen.add(e.id);
    if (e.connect !== undefined) own("connect", isObject(e.connect) ? tidyPort(texts(e.connect, PARTS.connect)) : null);
    if (e.rotation !== undefined) own("rotation", isObject(e.rotation) ? e.rotation : null);
    if (e.ssh !== undefined) own("ssh", isObject(e.ssh) ? texts(e.ssh, PARTS.ssh) : null);
    if (e.source !== undefined) own("source", tidySource(e.source));
    if (e.history !== undefined) own("history", tidyList(e.history, LISTS.history));
    return e;
  });
  return l.length !== list.length || l.some((x, i) => x !== list[i]) ? l : list;
}

// tidyItem returns the data of an item in the shape the code expects; null
// when it is no item at all. Values it does not know stay as they are, and
// data in the right shape is returned as it is.
export function tidyItem(data) {
  if (!isObject(data)) return null;
  let d = texts(data, TEXT);
  const set = (k, v) => {
    if (d[k] === v) return;
    if (d === data) d = Object.assign({}, data);
    d[k] = v;
  };
  for (const [k, names] of Object.entries(PARTS)) {
    if (d[k] === undefined || d[k] === null) continue;
    if (!isObject(d[k])) { set(k, null); continue; }
    let p = texts(d[k], names);
    if (k === "login") p = tidyURLs(p);
    if (k === "connect") p = tidyPort(p);
    set(k, p);
  }
  for (const [k, names] of Object.entries(LISTS)) {
    if (d[k] === undefined || d[k] === null) continue;
    set(k, tidyList(d[k], names));
  }
  if (d.logins !== undefined) set("logins", tidySignIns(d.logins));
  if (d.source !== undefined) set("source", tidySource(d.source));
  if (d.doc !== undefined && d.doc !== null && !(isObject(d.doc) && isObject(d.doc.file))) set("doc", null);
  else if (d.doc) {
    const doc = texts(d.doc, ["preview", "updated", "by"]), file = texts(d.doc.file, ["id", "key"]);
    if (doc !== d.doc || file !== d.doc.file) set("doc", Object.assign({}, doc, { file }));
  }
  return d;
}

// ---- several sign-ins in one item (a device with a web console and SSH)
//
// The first ("main") sign-in is where it always was: login, connect,
// history, passwordChanged and rotation of the item. Further ones are in
// logins: [{ id, label, username, password, totp, urls, connect, ssh, source,
// rotation, history, passwordChanged, passwordChangedBy }]. label is a name
// the user gave it; ssh is a key pair (as in an item of the type "sshkey"),
// only in further ones; source says that the credentials are elsewhere
// (creds.js), for the main one it is the "source" of the item. Programs that do not know the list
// keep it as it is and see the main one only; that is why a connection with
// credentials of its own never goes into the item's "connect": they would
// send it the password of the main sign-in.

const OF_LOGIN = ["username", "password", "totp", "urls"];
const OF_SIGNIN = ["label", "connect", "ssh", "source", "rotation", "history", "passwordChanged", "passwordChangedBy"];

// The most sign-ins the editor and "Merge into one item" put into an item.
export const MAX_SIGNINS = 20;

// signInData is the item as if the sign-in id ("": the main one) were its
// only one, so code for one sign-in works with each; null when it is gone.
export function signInData(d, id) {
  if (!d || !id) return d || null;
  const e = d.type === "login" && Array.isArray(d.logins) ? d.logins.find((x) => x.id === id) : null;
  return e ? viewOf(d, e) : null;
}

function viewOf(d, e) {
  const v = Object.assign({}, d, { login: {} });
  delete v.logins;
  delete v.passkey; // a passkey belongs to the main one
  for (const k of OF_LOGIN) v.login[k] = e[k] === undefined ? (k === "urls" ? [] : "") : e[k];
  for (const k of OF_SIGNIN) { if (e[k] === undefined || e[k] === null) delete v[k]; else v[k] = e[k]; }
  return v;
}

// withSignIn puts a changed sign-in (what signInData gave) back into the item.
export function withSignIn(d, id, v) {
  if (!id) return v;
  const logins = (d.logins || []).map((x) => {
    if (x.id !== id) return x;
    const e = Object.assign({}, x);
    for (const k of OF_LOGIN) e[k] = (v.login || {})[k];
    for (const k of OF_SIGNIN) { if (v[k] === undefined || v[k] === null) delete e[k]; else e[k] = v[k]; }
    return e;
  });
  return Object.assign({}, d, { logins });
}

function holds(v) {
  const l = v.login || {};
  return !!(l.username || l.password || l.totp || (l.urls || []).some(Boolean) || (v.connect && v.connect.tool) || v.passkey || v.source || hasKey(v));
}

// hasKey tells whether a sign-in (or an item of the type "sshkey") signs in
// with an SSH key.
export function hasKey(v) { return !!(v && v.ssh && (v.ssh.privateKey || v.ssh.publicKey)); }

// signIns lists the sign-ins of an item, the main one first:
// [{ id, data }] with data as signInData gives it. An empty main one is
// left out when there are others.
export function signIns(d) {
  if (!d) return [];
  if (d.type !== "login" || !Array.isArray(d.logins) || !d.logins.length) return [{ id: "", data: d }];
  const all = [{ id: "", data: d }, ...d.logins.map((e) => ({ id: e.id, data: viewOf(d, e) }))];
  return all.length > 1 && !holds(d) ? all.slice(1) : all;
}

// ---- the key of a shared vault only moves forward

// vaultKeyState compares the key of a shared vault with what this device
// saw before ({ v: key version, h: hash of the key, old: hashes of the keys
// before it }): "new" (first or newer), "same", or "old" — an earlier key
// came back, under whatever version, or another one under the same version.
// That happens after an administrator restored a backup, or when somebody
// changed the server's data to have new passwords sealed with a key a
// former member knows. (A key the server makes up now is no earlier key: that
// is the limit of trusting the server's list of vaults.)
export function vaultKeyState(seen, version, hash) {
  if (!seen) return "new";
  if (hash === seen.h) return "same";
  if ((seen.old || []).includes(hash) || !Number.isInteger(version) || version <= seen.v) return "old";
  return "new";
}

// vaultKeySeen is what to remember once a new key was taken.
export function vaultKeySeen(seen, version, hash) {
  return { v: Number.isInteger(version) ? version : 0, h: hash, old: seen ? (seen.old || []).concat(seen.h).slice(-50) : [] };
}
