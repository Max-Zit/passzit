// The shape of a decrypted item, for the web vault and the extension. What
// is inside an item was written by any member of its vault, with any
// program: a number where a text belongs, or a text where a list belongs,
// must not stop the page or the extension for everybody else.

const TEXT = ["type", "name", "folder", "parent", "notes", "passwordChanged", "passwordChangedBy"];
// parts of an item and the texts in them the code works with
const PARTS = { login: ["username", "password", "totp"], card: [], identity: [], ssh: ["privateKey", "publicKey", "passphrase", "fingerprint"],
  connect: ["tool", "host", "user"], passkey: ["rpId", "credentialId", "userName"], rotation: [] };
const LISTS = { fields: ["name", "value"], history: ["password", "changed", "by"], attachments: ["id", "name", "type", "key"] };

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
    // a card, an identity, …: single values only
    for (const n of Object.keys(p)) {
      if (n === "urls" || p[n] === null || typeof p[n] !== "object") continue;
      if (p === d[k]) p = Object.assign({}, p);
      p[n] = "";
    }
    if (k === "login" && (!Array.isArray(p.urls) || p.urls.some((u) => typeof u !== "string"))) {
      p = Object.assign({}, p, { urls: Array.isArray(p.urls) ? p.urls.map(text).filter(Boolean) : p.urls ? [text(p.urls)].filter(Boolean) : [] });
    }
    if (k === "connect" && p.port !== undefined && !(Number.isInteger(p.port) && p.port >= 0 && p.port <= 65535)) p = Object.assign({}, p, { port: 0 });
    set(k, p);
  }
  for (const [k, names] of Object.entries(LISTS)) {
    if (d[k] === undefined || d[k] === null) continue;
    if (!Array.isArray(d[k])) { set(k, []); continue; }
    const l = d[k].filter(isObject).map((x) => texts(x, names));
    if (l.length !== d[k].length || l.some((x, i) => x !== d[k][i])) set(k, l);
  }
  if (d.doc !== undefined && d.doc !== null && !(isObject(d.doc) && isObject(d.doc.file))) set("doc", null);
  else if (d.doc) {
    const doc = texts(d.doc, ["preview", "updated", "by"]), file = texts(d.doc.file, ["id", "key"]);
    if (doc !== d.doc || file !== d.doc.file) set("doc", Object.assign({}, doc, { file }));
  }
  return d;
}

// ---- the key of a shared vault only moves forward

// vaultKeyState compares the key of a shared vault with the newest one seen
// on this device ({ v: key version, h: hash of the key }): "new" (first or
// newer), "same", or "old" — an earlier key came back, or another key under
// the same version. That happens after an administrator restored a backup,
// or when somebody changed the server's data to have new passwords sealed
// with a key a former member knows.
export function vaultKeyState(seen, version, hash) {
  if (!seen || version > seen.v) return "new";
  return version === seen.v && hash === seen.h ? "same" : "old";
}
