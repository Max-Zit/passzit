// Sign-ins of an item in the web vault: what an item holds (its tags,
// connections, websites), the parts of the editor for a sign-in, further
// sign-ins of an item, and "Merge into one item". The shape of the data is
// in item.js.
import { t, el, icon, button, toast, dropFile, unsure } from "./common.js";
import { parse as totpParse } from "./totp.js";
import { readQR, authenticatorKeys } from "./qr.js";
import { signIns, signInData, MAX_SIGNINS } from "./item.js";
import { vaultLabel } from "./sharing.js";

let C = null; // S, render, sync, saveItem, itemOp, uploadFile, openFile, clearMarks, openGenerator, historyCount, fmtDate, itemName, avatar, safeHref, hostOf
export function initSignIns(ctx) { C = ctx; }

// ---- what an item holds

// KIND_ICONS are the icons of the kinds of items.
export const KIND_ICONS = { web: "globe", cred: "idcard", rdp: "monitor", ssh: "terminal", winscp: "folderopen", winbox: "router", vnc: "screens", telnet: "plug", sshkey: "key", note: "note", card: "card", identity: "user" };

// TOOL_NAMES name the programs of connections.
export const TOOL_NAMES = { rdp: "RDP", ssh: "SSH", winscp: "WinSCP", winbox: "WinBox", vnc: "VNC", telnet: "Telnet" };

const own = (o, k) => Object.prototype.hasOwnProperty.call(o, k);
const toolOf = (d) => (d.connect && own(TOOL_NAMES, d.connect.tool) ? d.connect.tool : "");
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
  const word = own(TOOL_NAMES, k) ? TOOL_NAMES[k] : { web: "Web", cred: t("Login"), sshkey: t("SSH key"), note: t("Secure note"), card: t("Card"), identity: t("Identity") }[k];
  return word ? el("span", { class: "vtag", dataset: { kind: k }, text: word }) : null;
}

export function signInTags(v) { return kindsOfOne(v).map(kindTag); }

export function kindIcon(k) { return own(KIND_ICONS, k) ? "tile:" + k + ":" + KIND_ICONS[k] : "tile::key"; }

// toolName and toolIcon take what an item says its program is.
export function toolName(tool) { return own(TOOL_NAMES, tool) ? TOOL_NAMES[tool] : String(tool); }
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

// usersOf are the user names of an item, each once.
export function usersOf(d) { return d && d.type === "login" ? [...new Set(signIns(d).map((s) => (s.data.login || {}).username).filter(Boolean))] : []; }

// searchText is what the search looks through, in lower case.
export function searchText(d) {
  const parts = [d.name, d.notes];
  for (const s of signIns(d)) {
    const l = s.data.login || {}, c = s.data.connect || {};
    parts.push(l.username, ...(l.urls || []), c.host, c.user);
  }
  return parts.filter(Boolean).join("\n").toLowerCase();
}

// signInName tells the sign-ins of an item apart: the user name, else where
// it goes.
export function signInName(v) {
  const l = v.login || {};
  return l.username || (v.connect && v.connect.host) || C.hostOf((l.urls || [])[0]) || t("(no user name)");
}

// choices are the entries of a menu with one line for each sign-in.
export function choices(list, act) {
  const names = list.map((s) => signInName(s.data));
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
  const totp = el("input", { name: p + "totp", value: l.totp || "", autocomplete: "off", spellcheck: "false", class: "mono", placeholder: "otpauth://totp/… " + t("or the key") });
  // A QR code (a picture, a screenshot or a pasted image) is read here in
  // the browser.
  const takeQR = async (blob) => {
    try {
      const keys = authenticatorKeys(await readQR(blob));
      if (!keys.length) return toast(t("No authenticator QR code was found in the picture."), true);
      totp.value = keys[0];
      toast(keys.length > 1 ? t("The picture has %d authenticator codes; the first one was taken.", keys.length) : t("The authenticator key was read."));
    } catch (e) { toast(t("The picture could not be read."), true); }
  };
  const qrFile = el("input", { type: "file", accept: "image/*", hidden: true, onchange: () => { if (qrFile.files[0]) takeQR(qrFile.files[0]); qrFile.value = ""; } });
  const qrBtn = el("button", { type: "button", class: "iconbtn", title: t("Read a QR code"), "aria-label": t("Read a QR code"), onclick: () => qrFile.click() }, icon("qr"));
  totp.addEventListener("paste", (ev) => {
    const f = [...(ev.clipboardData && ev.clipboardData.files || [])].find((x) => x.type.startsWith("image/"));
    if (f) { ev.preventDefault(); takeQR(f); }
  });
  return {
    user, pass, addURL,
    userRow: el("label", null, t("User name"), user),
    passRow: el("label", null, t("Password"), el("span", { class: "pwfield" }, pass, showBtn, genBtn)),
    totpRow: el("label", null, t("Authenticator key (TOTP)"), el("span", { class: "pwfield" }, totp, qrBtn, qrFile),
      p ? null : el("small", { text: t("The secret key or otpauth:// address a website shows when you set up two-factor sign-in, or its QR code: choose a picture or a screenshot, or paste it here. PassZit then shows the codes.") })),
    urlsPart: el("div", null, el("label", { text: t("Websites") }), urls, button(t("Add a website"), { class: "ghost sm", icon: "plus", onclick: () => addURL("") })),
    urls: () => [...urls.querySelectorAll("input")].map((i) => i.value.trim()).filter(Boolean),
    // value is the login of the sign-in; what this editor does not know stays
    value(old) {
      const out = Object.assign({}, old || {}, { username: user.value.trim(), password: pass.value, urls: this.urls(), totp: totp.value.trim() });
      if (out.totp) { try { totpParse(out.totp); } catch (x) { throw new Error(t("The authenticator key is not valid.")); } }
      return out;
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

function entryOf(id, v) {
  const l = v.login || {};
  const e = { id, username: l.username || "", password: l.password || "", totp: l.totp || "", urls: (l.urls || []).slice() };
  for (const k of ["connect", "rotation", "history", "passwordChanged", "passwordChangedBy"]) if (v[k] !== undefined && v[k] !== null) e[k] = v[k];
  return e;
}

const filled = (v) => { const l = v.login || {}; return !!(l.username || l.password || l.totp || (l.urls || []).some(Boolean) || (v.connect && v.connect.tool)); };

// moreSignIns is the part of the editor with the further sign-ins of an
// item. main() tells the websites and the address of the main one, for a
// new sign-in to the same device.
export function moreSignIns(d, main, onChange) {
  const box = el("div", { class: "signins" });
  const blocks = [];
  const add = button(t("Add another sign-in"), { class: "secondary sm vaddsign", icon: "plus", onclick: () => {
    if (blocks.length + 1 >= MAX_SIGNINS) { toast(t("An item holds at most %d sign-ins.", MAX_SIGNINS), true); return; }
    const m = main();
    const host = m.host || C.hostOf(m.urls[0]).replace(/:\d+$/, "").replace(/^\[|\]$/g, "");
    const site = !!m.tool && !m.urls.length;
    const b = block({ id: "", urls: site ? [host ? "https://" + (host.includes(":") ? "[" + host + "]" : host) : ""] : [], connect: site ? null : { tool: "ssh", host, port: 0 } }, true);
    b.box.scrollIntoView({ block: "nearest" });
    b.login.user.focus();
  } });
  const count = () => {
    blocks.forEach((b, i) => { b.title.textContent = t("Sign-in %d", i + 2); });
    onChange(blocks.length);
  };
  const block = (e, isNew) => {
    const cn = e.connect || {}, guess = isNew ? (e.urls || [])[0] || "" : "";
    const kind = el("select", { name: "s_kind", onchange: () => show() }, el("option", { value: "web" }, t("Website login")), ...TOOLS.map(([v, l]) => el("option", { value: v, selected: cn.tool === v }, l)),
      el("option", { value: "cred", selected: !cn.tool && !(e.urls || []).length }, t("Credentials")));
    const login = loginControls(Object.assign({}, e, { urls: !cn.tool && !(e.urls || []).length ? [""] : e.urls }), "s_");
    const con = connectControls(cn, e.rotation || {}, "s_");
    const title = el("b");
    const tags = el("span", { class: "row vtags" });
    const address = el("div", { class: "grid2" }, el("label", null, t("Address"), con.host), el("label", null, t("Port"), con.port));
    const rot = el("div", { class: "stack" }, con.rotationRow, con.last);
    const b = {
      login, title,
      box: el("fieldset", { class: "box vsignbox" }, el("div", { class: "row vsignhead" }, tags, title,
        el("button", { type: "button", class: "iconbtn sm", title: t("Remove this sign-in"), "aria-label": t("Remove this sign-in"), onclick: () => { blocks.splice(blocks.indexOf(b), 1); b.box.remove(); count(); } }, icon("a-trash"))),
      el("label", null, t("Kind"), kind), address, el("div", { class: "grid2" }, login.userRow, login.passRow), login.urlsPart, login.totpRow, rot),
      // value is the entry for the item, null for one with nothing in it
      value(old) {
        const was = e.id ? signInData(old, e.id) : null;
        const v = { login: login.value(was && was.login) };
        const tool = own(TOOL_NAMES, kind.value) ? kind.value : "";
        if (tool) {
          v.connect = con.connect(tool);
          const r = con.rotation();
          if (r) v.rotation = r;
        }
        if (!filled(v)) return null;
        if (was) { v.passwordChanged = was.passwordChanged; v.passwordChangedBy = was.passwordChangedBy; }
        const changed = newPassword(was, v);
        // what a later version keeps in it stays
        const before = e.id ? (old.logins || []).find((x) => x.id === e.id) || {} : {};
        const entry = Object.assign({}, before, entryOf(e.id || newID(), v));
        if (!v.connect) delete entry.connect;
        if (!v.rotation) delete entry.rotation;
        return { entry, changed };
      },
    };
    const show = () => {
      const tool = own(TOOL_NAMES, kind.value);
      address.hidden = rot.hidden = !tool;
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
  for (const e of Array.isArray(d.logins) ? d.logins : []) block(e, false);
  count();
  return {
    node: el("div", { class: "stack" }, box, el("div", null, add)),
    // into puts the sign-ins into the item to save (its main one is filled
    // in already) and reports whether a password was replaced
    into(out, old) {
      const made = blocks.map((b) => b.value(old || {})).filter(Boolean);
      const list = made.map((x) => x.entry);
      // an empty main sign-in gives its place to the first of the others
      if (list.length && !filled(out) && !out.passkey) {
        const v = signInData({ type: "login", logins: list }, list[0].id);
        for (const k of ["login", "connect", "rotation", "history", "passwordChanged", "passwordChangedBy"]) { if (v[k] === undefined) delete out[k]; else out[k] = v[k]; }
        if (!out.history) out.history = [];
        list.shift();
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
  if (items.some((i) => i.data.type !== "login")) return { error: t("Only logins can be merged.") };
  if (new Set(items.map((i) => i.vault_id)).size > 1) return { error: t("The items are in different vaults. Move them into one vault first.") };
  if (items.filter((i) => i.data.passkey).length > 1) return { error: t("More than one of the items has a passkey; an item can hold only one.") };
  if (items.filter((i) => i.data.doc).length > 1) return { error: t("More than one of the items has documentation; an item can hold only one.") };
  const keep = items.find((i) => i.data.doc) || items.find((i) => i.data.passkey) || items.find((i) => hasSite(i.data)) || items[0];
  const data = JSON.parse(JSON.stringify(keep.data));
  const list = signIns(data).map((s) => s.data).map((v) => ({ id: "", v: Object.assign({}, v, { logins: undefined }) }));
  const ids = signIns(data).map((s) => s.id);
  list.forEach((x, i) => { x.id = ids[i]; });
  const notes = [data.notes || ""], fields = (data.fields || []).slice(), files = [];
  const rest = items.filter((i) => i !== keep);
  for (const it of rest) {
    const d = JSON.parse(JSON.stringify(it.data));
    for (const s of signIns(d)) {
      if (!filled(s.data)) continue;
      const l = s.data.login || {};
      // the same user name and password: one sign-in with both, unless
      // each has a connection or another code of its own
      const same = list.find((x) => {
        const m = x.v.login || {};
        return (m.username || "") === (l.username || "") && (m.password || "") === (l.password || "") && (l.username || l.password) &&
          !(x.v.connect && x.v.connect.tool && s.data.connect && s.data.connect.tool && JSON.stringify(x.v.connect) !== JSON.stringify(s.data.connect)) &&
          !(m.totp && l.totp && m.totp !== l.totp);
      });
      if (!same) { list.push({ id: newID(), v: Object.assign({}, s.data, { logins: undefined }) }); continue; }
      const m = same.v.login;
      m.urls = [...new Set([...(m.urls || []), ...(l.urls || [])])].filter(Boolean);
      m.totp = m.totp || l.totp || "";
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
  // the first one is the main one (when the main one was empty, too)
  const main = list[0].v;
  for (const k of ["login", "connect", "rotation", "history", "passwordChanged", "passwordChangedBy"]) { if (main[k] === undefined || main[k] === null) delete data[k]; else data[k] = main[k]; }
  if (list.length > 1) data.logins = list.slice(1).map((x) => entryOf(x.id || newID(), x.v)); else delete data.logins;
  data.notes = notes.filter(Boolean).join("\n\n");
  data.fields = fields;
  data.name = mergedName([keep, ...rest].map((i) => i.data.name || "").filter(Boolean));
  return { keep, rest, data, files };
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
  let running = false, merged = null, left = [];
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
