// Sign-ins of an item in the web vault: what an item holds (its tags,
// connections, websites), the parts of the editor for a sign-in, further
// sign-ins of an item, and "Merge into one item". The shape of the data is
// in item.js.
import { t, el, icon, button, toast, copy, confirmBox, dropFile, unsure } from "./common.js";
import { KIND_ICONS, kindIcon } from "./art.js";
import { parse as totpParse, code as totpCode, address as totpAddress, isCode } from "./totp.js";
import { readQR, authenticatorKeys } from "./qr.js";
import { signIns, signInData, hasKey, MAX_SIGNINS } from "./item.js";
import { sourceOf, refOf } from "./creds.js";
import { sourceControls, sourceText, relink } from "./credui.js";
import { popMenu } from "./arrange.js";
import { generate as sshGenerate, fingerprint as sshFingerprint } from "./sshkey.js";
import { vaultLabel } from "./sharing.js";

let C = null; // S, render, sync, saveItem, itemOp, uploadFile, openFile, clearMarks, openGenerator, historyCount, fmtDate, itemName, avatar, safeHref, hostOf
export function initSignIns(ctx) { C = ctx; }

// ---- what an item holds

// TOOL_NAMES name the programs of connections.
export const TOOL_NAMES = { rdp: "RDP", ssh: "SSH", winscp: "WinSCP", winbox: "WinBox", vnc: "VNC", telnet: "Telnet" };

const own = (o, k) => Object.prototype.hasOwnProperty.call(o, k);
// (a sign-in with a key is named by the key)
const toolOf = (d) => (hasKey(d) ? "sshkey" : d.connect && own(TOOL_NAMES, d.connect.tool) ? d.connect.tool : "");
const hasSite = (d) => !!(d.login && (d.login.urls || []).some(Boolean));

// kindsOf lists the kinds of an item (KIND_ICONS keys) by what is filled
// in: the programs of its connections, then "web"; "cred" is a login with
// neither. The first one gives the icon.
export function kindsOf(d) {
  if (!d) return [];
  if (d.type !== "login") return own(KIND_ICONS, d.type) ? [d.type] : [];
  const all = signIns(d).map((s) => s.data);
  const out = [...new Set(all.map(toolOf).filter(Boolean))];
  if (all.some(hasSite)) out.push("web");
  return out.length ? out : ["cred"];
}

// kindsOfOne are the kinds of one sign-in (its data from signIns).
function kindsOfOne(v) { return kindsOf(v.logins ? Object.assign({}, v, { logins: null }) : v); }

// kindTag is the short word for a kind next to a name.
export function kindTag(k) {
  const word = own(TOOL_NAMES, k) ? TOOL_NAMES[k] : { web: "Web", cred: t("Credentials"), sshkey: t("SSH key"), note: t("Secure note"), card: t("Card"), identity: t("Identity") }[k];
  return word ? el("span", { class: "vtag", dataset: { kind: k }, text: word }) : null;
}

export function signInTags(v) { return kindsOfOne(v).map(kindTag); }

// toolName and toolIcon take what an item says its program is.
export function toolName(tool) { return own(TOOL_NAMES, tool) ? TOOL_NAMES[tool] : String(tool); }
export { KIND_ICONS, kindIcon };

export function toolIcon(tool) { return own(KIND_ICONS, tool) ? KIND_ICONS[tool] : "terminal"; }

// connectionsOf are the sign-ins with a connection.
export function connectionsOf(d) {
  return !d || (d.type !== "login" && d.type !== "sshkey") ? [] : signIns(d).filter((s) => s.data.connect && s.data.connect.tool);
}

// sitesOf are the websites of a login that can be opened: { href, text, user }.
export function sitesOf(d) {
  const out = [];
  if (!d || d.type !== "login") return out;
  for (const s of signIns(d)) {
    for (const u of (s.data.login || {}).urls || []) {
      const href = C.safeHref(u);
      if (href && !out.some((x) => x.href === href)) out.push({ href, text: u, user: s.data.login.username || "" });
    }
  }
  return out;
}

// usersOf are the user names of an item, each once; for a sign-in without
// credentials of its own, where they come from.
export function usersOf(d) { return d && d.type === "login" ? [...new Set(signIns(d).map((s) => sourceText(s.data) || (s.data.login || {}).username).filter(Boolean))] : []; }

// searchText is what the search looks through, in lower case. hidden: the
// notes are not shown to this user, so the search does not tell them either.
export function searchText(d, hidden) {
  const parts = [d.name, hidden ? "" : d.notes];
  for (const s of signIns(d)) {
    const l = s.data.login || {}, c = s.data.connect || {};
    parts.push(l.username, ...(l.urls || []), c.host, c.user, s.data.label, (sourceOf(s.data) || {}).name);
  }
  return parts.filter(Boolean).join("\n").toLowerCase();
}

// signInName tells the sign-ins of an item apart: its own name, the user
// name, else where it goes.
export function signInName(v) { return v.label || userName(v); }

function userName(v) {
  const l = v.login || {};
  return sourceText(v) || l.username || (v.connect && (v.connect.user || v.connect.host)) || C.hostOf((l.urls || [])[0]) || t("(no user name)");
}

// choices are the entries of a menu with one line for each sign-in.
export function choices(list, act) {
  const names = list.map((s) => (s.data.label ? s.data.label + " · " : "") + userName(s.data));
  return list.map((s, i) => {
    const again = names.indexOf(names[i]) !== names.lastIndexOf(names[i]);
    const where = (s.data.connect && s.data.connect.host) || C.hostOf(((s.data.login || {}).urls || [])[0]);
    return { tags: signInTags(s.data), text: names[i] + (again && where && where !== names[i] ? " · " + where : ""), onclick: () => act(s) };
  });
}

// ---- the parts of the editor

const ROTATE = [["linux", "Linux / Unix (SSH, passwd)"], ["mikrotik", "MikroTik RouterOS (SSH)"], ["windows", "Windows (OpenSSH, local account)"]];
export const TOOLS = [["rdp", "RDP (Remote Desktop)"], ["ssh", "SSH"], ["winscp", "WinSCP (SFTP)"], ["winbox", "WinBox (MikroTik)"], ["vnc", "VNC"], ["telnet", "Telnet"]];

// loginControls are the fields of user name, password, one-time code and
// websites. p goes before their names (nothing for the main sign-in).
export function loginControls(l, p) {
  const user = el("input", { name: p + "username", value: l.username || "", autocomplete: "off", autocapitalize: "none", spellcheck: "false" });
  const pass = el("input", { name: p + "password", type: "password", value: l.password || "", autocomplete: "new-password", class: "mono", spellcheck: "false" });
  const genBtn = el("button", { type: "button", class: "iconbtn", title: t("Generate a password"), "aria-label": t("Generate a password"), onclick: () => C.openGenerator((v) => { pass.value = v; pass.type = "text"; }) }, icon("dice"));
  const showBtn = el("button", { type: "button", class: "iconbtn", title: t("Show"), "aria-label": t("Show"), onclick: () => { pass.type = pass.type === "password" ? "text" : "password"; } }, icon("eye"));
  const urls = el("div", { class: "rows" });
  const addURL = (v) => {
    const inp = el("input", { value: v, placeholder: "https://example.com", autocomplete: "off", spellcheck: "false", "aria-label": t("Website") });
    urls.append(el("div", { class: "rowline" }, inp, el("button", { type: "button", class: "iconbtn", "aria-label": t("Remove"), title: t("Remove"), onclick: (ev) => ev.currentTarget.parentElement.remove() }, icon("x"))));
  };
  for (const u of l.urls || []) addURL(u);
  const key = totpControls(l.totp || "", p);
  return {
    user, pass, addURL,
    userRow: el("label", null, t("User name"), user),
    passRow: el("label", null, t("Password"), el("span", { class: "pwfield" }, pass, showBtn, genBtn)),
    totpRow: key.node,
    urlsPart: el("div", null, el("label", { text: t("Websites") }), urls, button(t("Add a website"), { class: "ghost sm", icon: "plus", onclick: () => addURL("") })),
    urls: () => [...urls.querySelectorAll("input")].map((i) => i.value.trim()).filter(Boolean),
    // value is the login of the sign-in; what this editor does not know stays
    value(old) {
      const out = Object.assign({}, old || {}, { username: user.value.trim(), password: pass.value, urls: this.urls(), totp: key.value() });
      return out;
    },
  };
}

// totpControls are the field of the authenticator key: typed, from a QR
// picture or from a pasted screenshot. The current code is shown at once,
// because websites ask for it to finish the set-up.
function totpControls(value, p) {
  const input = el("input", { name: p + "totp", value, autocomplete: "off", autocapitalize: "none", spellcheck: "false", class: "mono", placeholder: "JBSW Y3DP EHPK 3PXP", "aria-label": t("Authenticator key (TOTP)") });
  const note = el("small", { class: "vkeynote", "aria-live": "polite" });
  const codeText = el("code", { class: "mono totp" }), left = el("small", { class: "muted" });
  const live = el("div", { class: "row vkeycode", hidden: true }, icon("a-code"), codeText, left,
    button(t("Copy"), { class: "ghost sm", icon: "copy", onclick: async () => { const c = read(); if (c) copy((await totpCode(c)).value, false); } }));
  const sel = (label, list) => el("select", { "aria-label": label }, ...list.map(([v, text]) => el("option", { value: v, text })));
  const digits = sel(t("Digits"), [[6, "6"], [7, "7"], [8, "8"]]);
  const algorithm = sel(t("Algorithm"), [["SHA-1", "SHA-1"], ["SHA-256", "SHA-256"], ["SHA-512", "SHA-512"]]);
  const period = el("input", { type: "number", step: "any", value: 30, class: "narrow", "aria-label": t("Seconds per code") });
  const more = el("details", { class: "vkeymore" }, el("summary", { text: t("More: digits, seconds, algorithm") }),
    el("div", { class: "grid3" }, el("label", null, t("Digits"), digits), el("label", null, t("Seconds per code"), period), el("label", null, t("Algorithm"), algorithm)),
    el("small", { text: t("Only when the website names other values than 6 digits and 30 seconds.") }));
  const isAddress = () => /^otpauth:/i.test(input.value.trim());
  const usual = { digits: 6, period: 30, algorithm: "SHA-1" };
  let opts = Object.assign({}, usual), mine = false; // mine: chosen by hand, for a key without an address
  // the key as it stands in the fields, or null
  const read = () => {
    let c = null;
    try { c = totpParse(input.value); } catch (e) { return null; }
    return c && !isAddress() ? Object.assign(c, opts) : c;
  };
  const showOpts = () => { digits.value = String(opts.digits); period.value = String(opts.period); algorithm.value = opts.algorithm; };
  const show = async () => {
    const c = read();
    live.hidden = !c;
    if (!c) return;
    const now = await totpCode(c);
    codeText.textContent = now.value.length === 6 ? now.value.slice(0, 3) + " " + now.value.slice(3) : now.value;
    left.textContent = now.remaining + " s";
  };
  let timer = 0;
  const tick = () => {
    show();
    if (!timer) timer = setInterval(() => { if (input.isConnected) show(); else { clearInterval(timer); timer = 0; } }, 1000);
  };
  const changed = () => {
    const c = read(), text = input.value.trim();
    note.textContent = !text || c ? "" : isCode(text) ? t("This looks like a code. Enter the key the website shows, usually under the QR code.") : t("The authenticator key is not valid.");
    if (!c) { live.hidden = true; return; }
    // an address brings its own values; a plain key has the usual ones unless
    // others were chosen for it
    if (isAddress()) { opts = { digits: c.digits, period: c.period, algorithm: c.algorithm }; mine = false; } else if (!mine) opts = Object.assign({}, usual);
    showOpts();
    tick();
  };
  const set = () => {
    const n = Number(period.value);
    opts = { digits: Number(digits.value), period: Number.isInteger(n) && n >= 10 && n <= 300 ? n : opts.period, algorithm: algorithm.value };
    showOpts();
    if (isAddress()) { const c = read(); if (c) input.value = totpAddress(Object.assign(c, opts), "", ""); } else mine = true;
    if (read()) tick();
  };
  for (const x of [digits, period, algorithm]) x.addEventListener("change", set);
  input.addEventListener("input", changed);
  // A QR code (a picture, a screenshot or a pasted image) is read here in
  // the browser.
  const takeQR = async (blob) => {
    try {
      const keys = authenticatorKeys(await readQR(blob));
      if (!keys.length) return toast(t("No authenticator QR code was found in the picture."), true);
      input.value = keys[0];
      changed();
      toast(keys.length > 1 ? t("The picture has %d authenticator codes; the first one was taken.", keys.length) : t("The authenticator key was read."));
    } catch (e) { toast(t("The picture could not be read."), true); }
  };
  const file = el("input", { type: "file", accept: "image/*", hidden: true, onchange: () => { if (file.files[0]) takeQR(file.files[0]); file.value = ""; } });
  input.addEventListener("paste", (ev) => {
    const f = [...(ev.clipboardData && ev.clipboardData.files || [])].find((x) => x.type.startsWith("image/"));
    if (f) { ev.preventDefault(); takeQR(f); }
  });
  const paste = async () => {
    try {
      for (const x of await navigator.clipboard.read()) {
        const type = x.types.find((y) => y.startsWith("image/"));
        if (type) return void takeQR(await x.getType(type));
      }
      toast(t("The clipboard holds no picture."), true);
    } catch (e) {
      // not allowed, or a browser without it: the field takes the picture
      input.focus();
      toast(t("Press Ctrl+V in the field to paste the screenshot."));
    }
  };
  if (value) changed();
  return {
    node: el("div", { class: "vkey" }, el("span", { class: "lbl", text: t("Authenticator key (TOTP)") }),
      el("div", { class: "row vkeyways" },
        button(t("Enter the key"), { class: "secondary sm", icon: "a-keyboard", onclick: () => input.focus() }),
        button(t("QR picture"), { class: "secondary sm", icon: "a-qr", onclick: () => file.click() }),
        button(t("Paste a screenshot"), { class: "secondary sm", icon: "a-shot", onclick: paste })),
      input, file, note, live, more,
      p ? null : el("small", { text: t("The key a website shows when you set up two-factor sign-in, as text or as a QR code. PassZit then makes the codes.") })),
    value() {
      const v = input.value.trim();
      const c = read();
      // (a key PassZit cannot use, from an import, stays as it was)
      if (v && !c && v !== String(value).trim()) throw new Error(isCode(v) ? t("This looks like a code. Enter the key the website shows, usually under the QR code.") : t("The authenticator key is not valid."));
      // other values than the usual ones are kept in the address form
      const other = c && (c.digits !== 6 || c.period !== 30 || c.algorithm !== "SHA-1");
      return other && !isAddress() ? totpAddress(c, "", "") : v;
    },
  };
}

// connectControls are the address, the port and the automatic change of the
// password; the program itself is chosen by the caller.
export function connectControls(cn, rt, p) {
  const host = el("input", { name: p + "connect_host", value: cn.host || "", placeholder: "10.0.0.5", autocomplete: "off", spellcheck: "false", class: "mono" });
  const port = el("input", { name: p + "connect_port", type: "number", min: 1, max: 65535, value: cn.port || "", placeholder: t("default"), class: "narrow" });
  // automatic password change (passzit rotate: the command line changes it
  // on the device over SSH and saves it here; the server never sees it)
  const method = el("select", { name: p + "rotation_method", "aria-label": t("Change the password on the device") },
    el("option", { value: "" }, t("No")), ...ROTATE.map(([v, l]) => el("option", { value: v, selected: rt.method === v }, l)));
  const days = el("input", { name: p + "rotation_days", type: "number", min: 1, max: 3650, value: rt.days || 90, class: "narrow" });
  return {
    host, port,
    rotationRow: el("div", { class: "grid2" }, el("label", null, t("Change the password on the device"), method), el("label", null, t("Every (days)"), days)),
    last: rt.last ? el("small", { class: "muted", text: t("Last changed by PassZit: %s", C.fmtDate(rt.last)) }) : null,
    connect(tool) {
      const h = host.value.trim();
      if (!/^[A-Za-z0-9][A-Za-z0-9.\-:]{0,252}$/.test(h)) throw new Error(t("Enter the address of the connection (a name or an IP address)."));
      return { tool, host: h, port: +port.value || 0 };
    },
    rotation() {
      if (!method.value) return null;
      const r = { method: method.value, days: Math.max(1, Math.min(3650, +days.value || 90)) };
      if (rt.last) r.last = rt.last;
      return r;
    },
  };
}

// newPassword notes a changed password: the former one goes into the
// history of the sign-in. was and v are data of one sign-in (login, history,
// passwordChanged …); it reports whether a former password was replaced.
export function newPassword(was, v) {
  const old = (was && was.login || {}).password || "", now = new Date().toISOString();
  v.history = was && was.history ? was.history.slice() : [];
  if (old === (v.login.password || "")) return false;
  if (old) v.history = v.history.concat([{ password: old, changed: now, by: C.S.acct.email }]).slice(-C.historyCount());
  v.passwordChanged = now;
  v.passwordChangedBy = C.S.acct.email;
  return !!old;
}

function newID() {
  return Array.from(crypto.getRandomValues(new Uint8Array(6)), (b) => b.toString(16).padStart(2, "0")).join("");
}

const PARTS = ["label", "connect", "ssh", "source", "rotation", "history", "passwordChanged", "passwordChangedBy"];

function entryOf(id, v) {
  const l = v.login || {};
  const e = { id, username: l.username || "", password: l.password || "", totp: l.totp || "", urls: (l.urls || []).slice() };
  for (const k of PARTS) if (v[k] !== undefined && v[k] !== null && v[k] !== "") e[k] = v[k];
  return e;
}

// setMain makes v the main sign-in of the data d.
function setMain(d, v) {
  d.login = v.login || { username: "", password: "", totp: "", urls: [] };
  for (const k of PARTS) { if (v[k] === undefined || v[k] === null) delete d[k]; else d[k] = v[k]; }
  if (!d.history) d.history = [];
}

const filled = (v) => { const l = v.login || {}; return !!(l.username || l.password || l.totp || (l.urls || []).some(Boolean) || (v.connect && v.connect.tool) || hasKey(v) || v.source); };

// keepsCode asks before the authenticator key of a sign-in goes together
// with its password: unlike the password it is kept in no history. It
// throws when the user does not want that.
export async function keepsCode(was, now) {
  if (!was || !was.totp || now.totp) return;
  if (!(await confirmBox(t("The authenticator key of %s is removed from this item, and it is kept nowhere else here. Go on?", was.username || t("(no user name)")), t("Remove"), true))) throw new Error(t("Nothing was saved."));
}

// asLogin is an SSH key item as an item with sign-ins: the key becomes the
// first of its list, where programs that do not know keys in the list leave
// it alone, and its main sign-in stays empty. Other items as they are.
export function asLogin(d) {
  if (d.type !== "sshkey") return d;
  const out = Object.assign({}, d, { type: "login" });
  delete out.ssh;
  const c = d.connect ? Object.assign({}, d.connect) : null;
  if (c) delete c.user;
  setMain(out, { history: [] });
  out.logins = [entryOf(newID(), { login: { username: (d.connect || {}).user || "" }, connect: c, ssh: d.ssh })];
  return out;
}

// keyControls are the fields of an SSH key pair.
export function keyControls(k, name) {
  const priv = el("textarea", { name: "privateKey", rows: 5, class: "mono", spellcheck: "false" }, k.privateKey || "");
  const pub = el("textarea", { name: "publicKey", rows: 2, class: "mono", spellcheck: "false" }, k.publicKey || "");
  const pass = el("input", { name: "passphrase", value: k.passphrase || "", type: "password", autocomplete: "off", spellcheck: "false" });
  const fp = el("small", { class: "muted mono", text: k.fingerprint || "" });
  pub.addEventListener("input", async () => { fp.textContent = await sshFingerprint(pub.value); });
  return {
    node: el("div", { class: "stack" },
      button(t("Generate an Ed25519 key"), { class: "secondary sm", icon: "key", onclick: async () => {
        if ((priv.value || pub.value) && !(await confirmBox(t("Replace the key in this item with a new one?"), t("Generate"), true))) return;
        const g = await sshGenerate(name() || "passzit");
        priv.value = g.privateKey; pub.value = g.publicKey; fp.textContent = g.fingerprint;
      } }),
      el("label", null, t("Private key"), priv), el("label", null, t("Public key"), pub, fp), el("label", null, t("Passphrase of the key"), pass)),
    value: async () => ({ privateKey: priv.value.trim() ? priv.value.trim() + "\n" : "", publicKey: pub.value.trim(), passphrase: pass.value, fingerprint: await sshFingerprint(pub.value) }),
  };
}

// moreSignIns is the part of the editor with the further sign-ins of an
// item. main() tells the websites and the address of the main one, for a
// new sign-in to the same device, and the item and vault it is edited for.
export function moreSignIns(d, main, onChange) {
  const box = el("div", { class: "signins" });
  const blocks = [];
  const NEW = [["web", t("Website login")], ["ssh", t("SSH with a password")], ["sshkey", t("SSH key")], ["cred", t("Credentials")], ...TOOLS.filter(([v]) => v !== "ssh")];
  const addKind = (kind) => {
    if (blocks.length + 1 >= MAX_SIGNINS) { toast(t("An item holds at most %d sign-ins.", MAX_SIGNINS), true); return; }
    // the address of the others: the same device
    const m = main(), at = [m, ...blocks.map((b) => b.address())];
    const host = at.map((x) => x.host || C.hostOf(x.urls[0]).replace(/:\d+$/, "").replace(/^\[|\]$/g, "")).find(Boolean) || "";
    const b = block({ id: "", urls: kind === "web" ? [host ? "https://" + (host.includes(":") ? "[" + host + "]" : host) : ""] : [],
      connect: kind === "web" || kind === "cred" ? null : { tool: kind === "sshkey" ? "ssh" : kind, host, port: 0 } }, kind);
    b.box.scrollIntoView({ block: "nearest" });
    b.login.user.focus({ preventScroll: true });
  };
  const add = button(t("Add another sign-in"), { class: "secondary sm vaddsign", icon: "plus",
    onclick: () => popMenu(add, t("Add another sign-in"), NEW.map(([k, label]) => ({ icon: kindIcon(k), text: label, onclick: () => addKind(k) }))) });
  add.setAttribute("aria-haspopup", "menu");
  const count = () => {
    const first = onChange(blocks.length) ? 2 : 1; // the main one is the first when it is shown
    blocks.forEach((b, i) => { b.title.textContent = t("Sign-in %d", i + first); });
  };
  const block = (e, isNew) => {
    const cn = e.connect || {}, guess = isNew ? (e.urls || [])[0] || "" : "";
    const is = isNew || (hasKey(e) ? "sshkey" : own(TOOL_NAMES, cn.tool) ? cn.tool : (e.urls || []).some(Boolean) ? "web" : "cred");
    const kind = el("select", { name: "s_kind", onchange: () => show() }, ...[["web", t("Website login")], ...TOOLS, ["sshkey", t("SSH key")], ["cred", t("Credentials")]].map(([v, l]) => el("option", { value: v, selected: is === v }, l)));
    const label = el("input", { name: "s_label", value: e.label || "", maxlength: 100, autocomplete: "off", placeholder: t("for example Hypervisor console") });
    const login = loginControls(Object.assign({}, e, { urls: is === "web" && !(e.urls || []).length ? [""] : e.urls }), "s_");
    const con = connectControls(cn, e.rotation || {}, "s_");
    const key = keyControls(e.ssh || {}, () => main().name);
    const source = sourceControls(e, "s_", () => { const m = main(); return { it: m.it, sign: e.id, vault: m.vault, view: { connect: { tool: toolNow() } } }; }, () => show());
    // (a key keeps the program it was saved with)
    const toolNow = () => (kind.value === "sshkey" ? (is === "sshkey" && own(TOOL_NAMES, cn.tool) ? cn.tool : "ssh") : own(TOOL_NAMES, kind.value) ? kind.value : "");
    const title = el("b");
    const tags = el("span", { class: "row vtags" });
    const address = el("div", { class: "grid2" }, el("label", null, t("Address"), con.host), el("label", null, t("Port"), con.port));
    const rot = el("div", { class: "stack" }, con.rotationRow, con.last);
    const names = el("div", { class: "grid2" }, login.userRow, login.passRow);
    const b = {
      login, title,
      address: () => ({ host: toolNow() ? con.host.value.trim() : "", urls: kind.value === "web" ? login.urls() : [] }),
      box: el("fieldset", { class: "box vsignbox" }, el("div", { class: "row vsignhead" }, tags, title,
        el("button", { type: "button", class: "iconbtn sm", title: t("Remove this sign-in"), "aria-label": t("Remove this sign-in"), onclick: () => { blocks.splice(blocks.indexOf(b), 1); b.box.remove(); count(); } }, icon("a-trash"))),
      el("div", { class: "grid2" }, el("label", null, t("Kind"), kind), el("label", null, t("Name (optional)"), label)), address, source.node, names, login.urlsPart, login.totpRow, key.node, rot),
      // value is the entry for the item, null for one with nothing in it
      async value(old) {
        const was = e.id ? signInData(old, e.id) : null;
        const v = { login: login.value(was && was.login) }, isKey = kind.value === "sshkey";
        const tool = toolNow(), src = isKey ? null : source.value();
        // a hidden field keeps nothing: what the user does not see is gone
        // (the password goes into the history)
        if (isKey) { Object.assign(v.login, { password: "", totp: "" }); v.ssh = await key.value(); }
        if (src) { Object.assign(v.login, { username: "", password: "", totp: "" }); v.source = src; }
        if (tool && (!isKey || con.host.value.trim())) {
          v.connect = con.connect(tool);
          const r = isKey || src ? null : con.rotation();
          if (r) v.rotation = r;
        }
        if (label.value.trim()) v.label = label.value.trim();
        if (!filled(v)) return null;
        if ((isKey || src) && was) await keepsCode(was.login, v.login);
        if (was) { v.passwordChanged = was.passwordChanged; v.passwordChangedBy = was.passwordChangedBy; }
        const changed = newPassword(was, v);
        // what a later version keeps in it stays
        const before = e.id ? (old.logins || []).find((x) => x.id === e.id) || {} : {};
        const entry = Object.assign({}, before, entryOf(e.id || newID(), v));
        for (const k of ["label", "connect", "ssh", "source", "rotation"]) if (!v[k]) delete entry[k];
        return { entry, changed };
      },
    };
    const show = () => {
      const tool = !!toolNow(), isKey = kind.value === "sshkey", mine = isKey || source.own();
      address.hidden = !tool;
      rot.hidden = !tool || isKey || !mine;
      source.node.hidden = isKey;
      key.node.hidden = !isKey;
      names.hidden = !mine;
      login.passRow.hidden = isKey;
      login.totpRow.hidden = isKey || names.hidden;
      // a device login keeps the websites it has; the guess of a new one goes
      if (kind.value !== "web" && guess && login.urls().join() === guess) login.urlsPart.querySelector(".rows").replaceChildren();
      login.urlsPart.hidden = kind.value !== "web" && !login.urls().length;
      if (kind.value === "web" && !login.urlsPart.querySelector("input")) login.addURL(guess);
      tags.replaceChildren(kindTag(kind.value));
    };
    blocks.push(b);
    box.append(b.box);
    show();
    if (isNew) count();
    return b;
  };
  for (const e of Array.isArray(d.logins) ? d.logins : []) block(e, "");
  count();
  return {
    node: el("div", { class: "stack" }, box, el("div", null, add)),
    count: () => blocks.length,
    // into puts the sign-ins into the item to save (its main one is filled
    // in already) and reports whether a password was replaced
    async into(out, old) {
      const made = [];
      for (const b of blocks) { const x = await b.value(old || {}); if (x) made.push(x); }
      let list = made.map((x) => x.entry);
      if (out.type === "sshkey") {
        // a key item with a further sign-in: the key moves into the list
        if (!list.length) return false;
        const as = asLogin(out);
        for (const k of Object.keys(out)) delete out[k];
        Object.assign(out, as);
        list = as.logins.concat(list);
      }
      // an empty main sign-in gives its place to the first of the others;
      // with a key among them they all stay in the list, in their order
      if (list.length && !filled(out) && !out.passkey) {
        if (list.some(hasKey)) setMain(out, {});
        else {
          setMain(out, signInData({ type: "login", logins: list }, list[0].id));
          list.shift();
        }
      }
      if (list.length) out.logins = list; else delete out.logins;
      return made.some((x) => x.changed);
    },
  };
}

// ---- several items into one

// mergedName is what the names have in common ("Backup - 10.0.0.5" of
// "Backup - 10.0.0.5 - Web" and "… - SSH"), else the first name.
function mergedName(names) {
  if (!names.length) return "";
  let p = names[0];
  for (const n of names) while (p && !n.toLowerCase().startsWith(p.toLowerCase())) p = p.slice(0, -1);
  // only whole words
  if (names.some((n) => n.length > p.length && /[\p{L}\p{N}]/u.test(n[p.length]) && /[\p{L}\p{N}]$/u.test(p))) p = p.replace(/[\p{L}\p{N}]+$/u, "");
  p = p.replace(/[\s\-–—·:,/(|]+$/u, "");
  return p.length > 2 ? p : names[0];
}

// mergePlan puts items ({ id, data }) into one: { keep (its item), data,
// files (of the others, to be copied), signIns } or { error }. The first
// item with documentation, else with a website, stays; the others give their
// sign-ins, notes, fields and files.
export function mergePlan(items) {
  if (items.length < 2) return { error: "" };
  if (items.some((i) => i.data.type !== "login" && i.data.type !== "sshkey")) return { error: t("Only logins and SSH keys can be merged.") };
  if (new Set(items.map((i) => i.vault_id)).size > 1) return { error: t("The items are in different vaults. Move them into one vault first.") };
  if (items.filter((i) => i.data.passkey).length > 1) return { error: t("More than one of the items has a passkey; an item can hold only one.") };
  if (items.filter((i) => i.data.doc).length > 1) return { error: t("More than one of the items has documentation; an item can hold only one.") };
  const keep = items.find((i) => i.data.doc) || items.find((i) => i.data.passkey) || items.find((i) => hasSite(i.data)) || items[0];
  const data = asLogin(JSON.parse(JSON.stringify(keep.data)));
  const list = signIns(data).map((s) => s.data).map((v) => ({ id: "", v: Object.assign({}, v, { logins: undefined }) }));
  const ids = signIns(data).map((s) => s.id);
  list.forEach((x, i) => { x.id = ids[i]; });
  const notes = [data.notes || ""], fields = (data.fields || []).slice(), files = [];
  const now = new Map(); // where each sign-in of the others went (for links to it)
  const rest = items.filter((i) => i !== keep);
  for (const it of rest) {
    const d = asLogin(JSON.parse(JSON.stringify(it.data)));
    for (const s of signIns(d)) {
      if (!filled(s.data)) continue;
      const l = s.data.login || {};
      // the same user name and password: one sign-in with both, unless
      // each has a connection or another code of its own
      const same = hasKey(s.data) || s.data.source ? null : list.find((x) => {
        const m = x.v.login || {};
        return !hasKey(x.v) && !x.v.source && !(x.v.label && s.data.label && x.v.label !== s.data.label) && (m.username || "") === (l.username || "") && (m.password || "") === (l.password || "") && (l.username || l.password) &&
          !(x.v.connect && x.v.connect.tool && s.data.connect && s.data.connect.tool && JSON.stringify(x.v.connect) !== JSON.stringify(s.data.connect)) &&
          !(m.totp && l.totp && m.totp !== l.totp);
      });
      const from = [refOf(it.id, it.data.type === "sshkey" ? "" : s.id)];
      if (s.id === signIns(d)[0].id) from.push(refOf(it.id, "")); // the empty main one meant the first
      if (!same) { const x = { id: newID(), v: Object.assign({}, s.data, { logins: undefined }) }; list.push(x); for (const f of from) now.set(f, x); continue; }
      for (const f of from) now.set(f, same);
      const m = same.v.login;
      m.urls = [...new Set([...(m.urls || []), ...(l.urls || [])])].filter(Boolean);
      m.totp = m.totp || l.totp || "";
      if (!same.v.label && s.data.label) same.v.label = s.data.label;
      if (!(same.v.connect && same.v.connect.tool) && s.data.connect && s.data.connect.tool) { same.v.connect = s.data.connect; }
      if (!same.v.rotation && s.data.rotation && same.v.connect) same.v.rotation = s.data.rotation;
      const hist = [...(same.v.history || []), ...(s.data.history || [])];
      same.v.history = hist.filter((h, i) => hist.findIndex((x) => x.password === h.password && x.changed === h.changed) === i).sort((a, b) => String(a.changed).localeCompare(String(b.changed)));
    }
    if (d.notes && !notes.includes(d.notes)) notes.push(d.notes);
    for (const f of d.fields || []) if (!fields.some((x) => x.name === f.name && x.value === f.value)) fields.push(f);
    for (const f of (d.attachments || []).filter((x) => !x.doc)) files.push({ from: it.id, file: f });
    if (d.passkey) data.passkey = d.passkey;
    if (d.favorite) data.favorite = true;
  }
  // a kept item without credentials (only documentation): the first of the
  // others becomes the main sign-in
  if (list.length > 1 && !filled(list[0].v) && !data.passkey) list.shift();
  if (list.length > MAX_SIGNINS) return { error: t("An item holds at most %d sign-ins.", MAX_SIGNINS) };
  // the first one is the main one (when the main one was empty, too), but a
  // key stays in the list and what follows it as well
  let main = null;
  if (list[0].id && list.some((x) => hasKey(x.v))) setMain(data, {}); else { main = list.shift(); setMain(data, main.v); }
  const moved = new Map([...now].map(([f, x]) => [f, refOf(keep.id, x === main ? "" : x.id)]));
  if (main && main.id) moved.set(refOf(keep.id, main.id), refOf(keep.id, ""));
  // one of them took its credentials from another one: both are here now
  const own = (s) => (s && s.kind === "item" && moved.has(refOf(s.item, s.sign)) ? Object.assign({}, s, { item: keep.id, sign: moved.get(refOf(s.item, s.sign)).split("#")[1], vault: keep.vault_id, name: "" }) : s);
  if (data.source) data.source = own(data.source);
  if (list.length) data.logins = list.map((x) => entryOf(x.id, x.v.source ? Object.assign({}, x.v, { source: own(x.v.source) }) : x.v)); else delete data.logins;
  data.notes = notes.filter(Boolean).join("\n\n");
  data.fields = fields;
  data.name = mergedName([keep, ...rest].map((i) => i.data.name || "").filter(Boolean));
  return { keep, rest, data, files, moved };
}

// mergeDialog asks, then makes one item of the marked ones.
export function mergeDialog(ids) {
  const S = C.S;
  const plan0 = mergePlan(ids.map((id) => S.items.get(id)));
  if (plan0.error !== undefined) { if (plan0.error) toast(plan0.error, true); return; }
  const name = el("input", { name: "name", value: plan0.data.name || C.itemName(plan0.keep), required: true, maxlength: 200, autocomplete: "off" });
  const err = el("div", { class: "flash err", role: "alert", hidden: true });
  const go = button(t("Merge"), { type: "submit", class: "primary", icon: "check" });
  const cancel = button(t("Cancel"), { class: "ghost", onclick: () => d.close() });
  // each item as it was planned with: one that changed meanwhile is not
  // overwritten and not thrown away
  const planned = new Map(ids.map((id) => [id, S.items.get(id).revision]));
  const same = (id) => { const it = S.items.get(id); return !!it && !it.deleted_at && it.revision === planned.get(id); };
  let running = false, merged = null, linked = false, left = [];
  const f = el("form", { class: "stack" },
    el("h2", { text: t("Merge %d items into one?", ids.length) }), err,
    el("label", null, t("Name"), name),
    el("div", null, el("label", { text: t("Sign-ins of the item") }), el("ul", { class: "vmove-list" }, ...signIns(plan0.data).map((s) => {
      const where = [(s.data.connect && s.data.connect.host) || "", ...((s.data.login || {}).urls || []).map(C.hostOf)].filter(Boolean);
      return el("li", null, ...signInTags(s.data), el("b", { text: signInName(s.data) }), el("small", { class: "muted", text: [...new Set(where)].join(", ") }));
    }))),
    plan0.files.length ? el("p", { class: "small muted", text: t("Files copied into the merged item: %d", plan0.files.length) }) : null,
    el("p", { class: "small muted", text: t("Notes, fields and files are kept. The other items go to the trash when the merged one is saved: %s", plan0.rest.map(C.itemName).join(", ")) }),
    el("div", { class: "row end" }, cancel, go));
  const d = el("dialog", { class: "dlg" }, f);
  d.addEventListener("cancel", (ev) => { if (running) ev.preventDefault(); });
  d.addEventListener("close", () => { d.remove(); if (merged) C.render(); });
  f.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    if (running) return;
    running = true;
    err.hidden = true;
    name.disabled = go.disabled = cancel.disabled = true;
    go.classList.add("loading");
    try {
      if (!merged) {
        await C.sync(S.revision);
        // what was shown is what is merged
        if (!ids.every(same)) throw new Error(t("One of the items was changed meanwhile. Close this window and look at them again."));
        const keep = S.items.get(plan0.keep.id), added = []; // with this revision: the server refuses a save over a newer one
        const data = Object.assign({}, plan0.data, { name: name.value.trim() || plan0.data.name });
        try {
          for (const x of plan0.files) {
            const bytes = await C.openFile(x.file);
            added.push(await C.uploadFile(plan0.keep.id, x.file.name || "", x.file.type, bytes.length, () => bytes));
          }
          if (added.length) data.attachments = (data.attachments || []).concat(added);
          merged = await C.saveItem(keep, data);
        } catch (e) {
          // without an answer the save may have worked: files it may use stay
          if (!unsure(e)) for (const x of added) await dropFile(x.id, plan0.keep.id);
          throw e;
        }
        left = plan0.rest.map((i) => i.id);
      }
      // the links first: when this stops in the middle nothing points into
      // the trash
      if (!linked) {
        const lost = await relink(plan0.moved, new Set(ids), C.saveItem, C.canEditItem);
        linked = true;
        if (lost) toast(t("%d items could not be changed and still take their credentials from the merged ones; they ask for others now.", lost), true);
      }
      const changed = [];
      while (left.length) {
        await C.sync(S.revision);
        const id = left[0], it = S.items.get(id);
        if (it && !it.deleted_at) { if (same(id)) await C.itemOp(id, "trash"); else changed.push(it); }
        left.shift();
      }

      if (changed.length) toast(t("Changed on another device meanwhile and not moved to the trash: %s", changed.map(C.itemName).join(", ")), true);
      S.selected = merged.id;
      C.clearMarks();
      running = false;
      toast(t("Merged into %s.", C.itemName(merged)));
      d.close();
    } catch (e) {
      running = false;
      if (!d.isConnected) { if (S.keys) toast(e.message, true); return; }
      go.classList.remove("loading");
      go.disabled = cancel.disabled = false;
      err.replaceChildren(icon("alert"), el("span", { text: (merged ? t("The merged item is saved, but not every other item is in the trash yet.") + " " : "") + e.message }));
      err.hidden = false;
    }
  });
  document.body.append(d);
  d.showModal();
  name.focus();
}
