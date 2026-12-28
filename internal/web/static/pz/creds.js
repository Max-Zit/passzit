// Credentials from elsewhere, for the web vault and the extension. A sign-in
// can hold none of its own but say where they come from (its "source"):
//
//   { kind: "personal" }                     each user takes their own
//   { kind: "item", vault, item, sign, name }  a sign-in of another item
//
// Whoever may change a shared item writes its address and its source. They
// could point it at a computer of their own and wait for somebody's personal
// password. So the user says yes for each item before credentials go to it,
// seeing its address, and that yes holds only while the address, the program,
// the websites and the source stay the same. What was chosen is private to
// the user ("choices", sealed with the account key):
//
//   { "item#sign": { from: "item#sign", to, link, at } }
import { signInData, signIns } from "./item.js";

const MAX_CHOICES = 1000;

export const refOf = (item, sign) => item + "#" + (sign || "");

export function sourceOf(v) { return (v && v.source) || null; }

// linkOf is what the source names ("" for personal credentials).
function linkOf(src) { return src.kind === "item" ? refOf(src.item, src.sign) : ""; }

// siteOf reads a website as the extension does (domain.js): without "//"
// it is a host, maybe with a port ("nas:8443"), on HTTPS. It names what a
// yes is good for: the origin, and for one without a scheme the text itself,
// since an address like "nas" fits more than https://nas. What is no
// website is named by its text, too: never two of them alike.
function siteOf(u) {
  const text = String(u).trim(), full = /^[a-z][a-z0-9+.-]*:\/\//i.test(text);
  try {
    const p = new URL(full ? text : "https://" + text);
    if ((p.protocol === "https:" || p.protocol === "http:") && p.host) return { key: full ? p.origin : "?" + text.toLowerCase(), show: (full ? p.protocol + "//" : "") + p.host };
  } catch (e) { /* below */ }
  return { key: "!" + text, show: text };
}

const websites = (v) => ((v.login || {}).urls || []).filter(Boolean).map(siteOf);

// targetOf is where the credentials of a sign-in go.
export function targetOf(v) {
  const c = v.connect && v.connect.tool ? v.connect : null;
  return JSON.stringify([c ? [c.tool, String(c.host || "").toLowerCase(), c.port || 0] : 0, [...new Set(websites(v).map((x) => x.key))].sort()]);
}

// FEW places can be seen at a glance; with more the question does not offer
// to remember the answer by itself.
export const FEW = 4;

// placesOf names all of that for the question: every place the yes is good
// for has to be seen. The connection is { tool, host, port }, the websites
// are texts.
export function placesOf(v) {
  const c = v.connect && v.connect.tool ? v.connect : null;
  return { connect: c ? { tool: String(c.tool), host: String(c.host || ""), port: c.port || 0 } : null, sites: [...new Set(websites(v).map((x) => x.show))] };
}

// gives tells whether a sign-in has credentials another one can take, fits
// also whether v can use them: a key only opens SSH.
export function gives(s) {
  return !!s && !sourceOf(s) && !!((s.login || {}).username || (s.login || {}).password || (s.ssh && s.ssh.privateKey));
}
export function fits(v, s) {
  return gives(s) && (!(s.ssh && s.ssh.privateKey) || !!(v.connect && v.connect.tool === "ssh"));
}

// find is the sign-in a reference names, as { ref, it, data }, or null.
export function find(items, ref) {
  const [id, sign = "", more] = String(ref || "").split("#");
  const it = items.get(id);
  if (more !== undefined || !it || it.deleted_at || !it.data || (it.data.type !== "login" && it.data.type !== "sshkey")) return null;
  const data = signInData(it.data, sign);
  // an SSH key item that got further sign-ins: its key moved from the main
  // one to the first of the list (signins.js, asLogin); references to it
  // still mean the key. (Never another password: that would be an account
  // nobody chose.)
  if (!sign && data && it.data.type === "login" && !gives(data) && !sourceOf(data)) {
    const first = signIns(it.data)[0];
    if (first && first.id && first.data.ssh && first.data.ssh.privateKey) return { ref: refOf(id, first.id), it, data: first.data };
  }
  return data ? { ref: refOf(id, sign), it, data } : null;
}

// credentials decides for the sign-in v (its id is sign) of the item it:
//
//   { state: "own" }          it holds its own
//   { state: "ready", from }  these may be used without a question
//   { state: "ask", from }    the user has to say yes; from: what to suggest
//   { state: "gone", name }   the linked ones cannot be opened by this user,
//                             who may take others
//
// use: what the user chose just now for this one time.
export function credentials(items, it, sign, v, choices, use) {
  const src = sourceOf(v);
  if (!src) return { state: "own" };
  const good = (ref) => { const f = ref ? find(items, ref) : null; return f && fits(v, f.data) ? f : null; };
  if (use) { const f = good(use); return f ? { state: "ready", from: f } : { state: "ask", from: null }; }
  const link = linkOf(src);
  const c = choices && Object.prototype.hasOwnProperty.call(choices, refOf(it.id, sign)) ? choices[refOf(it.id, sign)] : null;
  if (c && c.to === targetOf(v) && c.link === link) {
    const f = good(c.from);
    if (f) return { state: "ready", from: f };
  }
  if (src.kind !== "item") return { state: "ask", from: null };
  const f = good(link);
  if (!f) return { state: "gone", from: null, name: src.name || "" };
  // in the same vault: whoever can change the item knows them already
  return { state: f.it.vault_id === it.vault_id ? "ready" : "ask", from: f };
}

// borrow is the sign-in v with the credentials of from: what is opened,
// copied or filled. Its address stays its own.
export function borrow(v, from) {
  const s = from.data, l = s.login || {}, c = placesOf(v).connect, out = Object.assign({}, v);
  delete out.source;
  delete out.ssh;
  out.login = { username: l.username || (s.connect && s.connect.user) || "", password: "", totp: "", urls: (v.login || {}).urls || [] };
  if (s.ssh && s.ssh.privateKey) out.ssh = s.ssh; else { out.login.password = l.password || ""; out.login.totp = l.totp || ""; }
  // exactly what the question named and targetOf holds, nothing else of it
  if (c) out.connect = c; else delete out.connect;
  return out;
}

// choose notes a yes in the list of choices and returns the new list; the
// oldest ones go when it gets too long.
export function choose(choices, it, sign, v, ref, now) {
  const out = Object.assign({}, choices, { [refOf(it.id, sign)]: { from: ref, to: targetOf(v), link: linkOf(sourceOf(v)), at: now } });
  const keys = Object.keys(out);
  if (keys.length > MAX_CHOICES) {
    keys.sort((a, b) => String(out[a].at).localeCompare(String(out[b].at)));
    for (const k of keys.slice(0, keys.length - MAX_CHOICES)) delete out[k];
  }
  return out;
}

// tidyChoices takes the opened list as it should be.
export function tidyChoices(d) {
  const out = {};
  const list = d && typeof d === "object" && d.list && typeof d.list === "object" ? d.list : {};
  for (const [k, c] of Object.entries(list)) {
    if (c && typeof c === "object" && ["from", "to", "link"].every((x) => typeof c[x] === "string")) out[k] = { from: c.from, to: c.to, link: c.link, at: String(c.at || "") };
  }
  return out;
}

// offered lists what the user can choose for a sign-in: { ref, it, data,
// first }; first: made to be used elsewhere (credentials without a website
// or a connection, SSH keys).
export function offered(items, it, sign, v) {
  const out = [], self = refOf(it.id, sign);
  for (const x of items.values()) {
    if (x.deleted_at || !x.data || (x.data.type !== "login" && x.data.type !== "sshkey")) continue;
    const all = signIns(x.data);
    for (const s of all.slice(0, 100)) {
      const ref = refOf(x.id, s.id);
      if (ref === self || !fits(v, s.data)) continue;
      const own = all.length === 1 && !(s.data.connect && s.data.connect.tool) && !((s.data.login || {}).urls || []).some(Boolean);
      out.push({ ref, it: x, data: s.data, first: own || !!(s.data.ssh && s.data.ssh.privateKey) });
    }
  }
  return out.sort((a, b) => (b.first - a.first) || String(a.it.data.name || "").localeCompare(String(b.it.data.name || ""), undefined, { sensitivity: "base" }));
}
