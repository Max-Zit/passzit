// Credentials from elsewhere in the web vault: the question which ones to
// use for a sign-in that holds none, what the user chose before (sealed with
// the account key), and the part of the editor that says where they come
// from. What may be used without a question is decided in creds.js.
import { t, api, el, icon, button, toast, unsure } from "./common.js";
import * as pz from "./crypto.js";
import { signIns, signInData, hasKey } from "./item.js";
import { sourceOf, targetOf, placesOf, credentials, borrow, choose, tidyChoices, offered, find, refOf, fits, FEW } from "./creds.js";
import { kindIcon, kindsOf, signInTags, toolName } from "./signins.js";
import { vaultLabel } from "./sharing.js";

let C = null; // S, itemName, hostOf
export function initCreds(ctx) { C = ctx; }

// ---- what the user chose before

let choices = {}, rev = 0, loaded = false;

export function forgetChoices() { choices = {}; rev = 0; loaded = false; }

export async function loadChoices() {
  const r = await api("GET", "/api/account/choices");
  let d = null;
  if (r.data) {
    // a list that does not open is no reason to use nothing: the user is
    // asked again, and the next answer writes a new one
    try { d = await pz.openJSON(C.S.keys.accountKey, r.data, pz.AAD.choices()); } catch (e) { console.warn("choices", e); }
  }
  choices = tidyChoices(d);
  rev = r.revision;
  loaded = true;
}

// remember notes a yes for a sign-in; another device may have written
// meanwhile, then it goes into the newer list.
export async function remember(it, sign, v, ref) {
  if (!loaded) await loadChoices();
  for (let i = 0; ; i++) {
    const next = choose(choices, it, sign, v, ref, new Date().toISOString());
    try {
      const r = await api("PUT", "/api/account/choices", { data: await pz.sealJSON(C.S.keys.accountKey, { v: 1, list: next }, pz.AAD.choices()), revision: rev });
      choices = next;
      rev = r.revision;
      return;
    } catch (e) {
      if (i >= 3 || (e.code !== "stale" && !unsure(e))) throw e;
      await loadChoices();
    }
  }
}

// ---- words

// sourceText names where the credentials come from.
export function sourceText(v) {
  const s = sourceOf(v);
  if (!s) return "";
  if (s.kind !== "item") return t("Personal credentials");
  // as it is called now, for those who can open it
  // (emergency access shows items without a vault page)
  const it = C ? C.S.items.get(s.item) : null;
  return (it && it.data && !it.deleted_at && C.itemName(it)) || s.name || t("Credentials from a vault");
}

// using is the name of what would be used without a question, or "".
export function using(it, sign, v) {
  const f = usedBy(it, sign, v, true);
  return f ? credName(f) : "";
}

// usedBy is the entry a sign-in takes its credentials from: the chosen or
// linked one. sure: only one that may be used without a question.
export function usedBy(it, sign, v, sure) {
  const r = credentials(C.S.items, it, sign, v, choices);
  return r.state === "ready" || !sure ? r.from || null : null;
}

function credName(f) {
  const u = (f.data.login || {}).username || (f.data.connect || {}).user || "";
  return C.itemName(f.it) + (u ? " (" + u + ")" : "");
}

// places lists every address the credentials may go to, one under the other.
function places(v) {
  const p = placesOf(v), c = p.connect, n = count(p);
  return el("div", null, n > FEW ? el("p", { class: "flash warn" }, icon("alert"), el("span", { text: t("They can go to %d addresses. Look at all of them.", n) })) : null, el("ul", { class: "vwhere" }, ...[c ? t("%s to %s", toolName(c.tool), c.host + (c.port ? ":" + c.port : "")) : "", ...p.sites].filter(Boolean).map((x) => el("li", { text: x }))));
}
const count = (p) => p.sites.length + (p.connect ? 1 : 0);

// ---- the question

// pickList is the list of credentials with a search; pick(ref) when one is
// chosen. pre: the reference chosen at first.
function pickList(list, pre) {
  const SHOW = 60;
  let ref = pre && list.some((x) => x.ref === pre) ? pre : "";
  const q = el("input", { type: "search", class: "vsearch", placeholder: t("Search credentials"), "aria-label": t("Search credentials") });
  const ul = el("ul", { class: "vpick", role: "radiogroup", "aria-label": t("Credentials") });
  const draw = () => {
    const f = q.value.trim().toLowerCase();
    // without a search those made for it; the others are found by name
    const some = list.filter((x) => (f ? [x.it.data.name, x.data.label, (x.data.login || {}).username, vaultLabel(x.it.vault_id)].filter(Boolean).join("\n").toLowerCase().includes(f) : x.first || x.ref === ref || x.ref === pre));
    ul.replaceChildren(...some.slice(0, SHOW).map((x) => el("li", null, el("label", { class: x.ref === ref ? "on" : "" },
      el("input", { type: "radio", name: "cred", value: x.ref, checked: x.ref === ref, onchange: () => { ref = x.ref; for (const l of ul.querySelectorAll("label")) l.classList.toggle("on", l.querySelector("input").checked); } }),
      el("span", { class: "vicon" }, icon(kindIcon(hasKey(x.data) ? "sshkey" : kindsOf(x.it.data)[0]))),
      el("span", { class: "vname" }, el("span", { class: "vtitle" }, el("b", { text: C.itemName(x.it) }), ...(signIns(x.it.data).length > 1 ? signInTags(x.data) : [])),
        el("small", { text: (x.data.login || {}).username || (x.data.connect || {}).user || x.data.label || "" })),
      el("small", { class: "muted", text: vaultLabel(x.it.vault_id) })))));
    if (!some.length) ul.append(el("li", { class: "muted small", text: f || !list.length ? t("Nothing found.") : t("No credentials without a website yet. Search for any login, or add one with New item → Credentials.") }));
    if (some.length > SHOW) ul.append(el("li", { class: "muted small", text: t("and %d more", some.length - SHOW) }));
  };
  q.addEventListener("input", draw);
  draw();
  return { node: el("div", { class: "stack" }, q, ul), ref: () => ref, focus: () => (ul.querySelector("input:checked") || q).focus() };
}

function ask(title, body, list, goText) {
  return new Promise((resolve) => {
    let answer = null;
    const err = el("div", { class: "flash err", role: "alert", hidden: true });
    const f = el("form", { class: "stack" }, el("h2", { text: title }), err, ...body, list.node, list.after || null,
      el("div", { class: "row end" }, button(t("Cancel"), { class: "ghost", onclick: () => d.close() }), button(goText, { type: "submit", class: "primary", icon: "check" })));
    const d = el("dialog", { class: "dlg vcreddlg" }, f);
    f.addEventListener("submit", (ev) => {
      ev.preventDefault();
      if (!list.ref()) { err.textContent = t("Choose the credentials."); err.hidden = false; return; }
      answer = list.ref();
      d.close();
    });
    d.addEventListener("close", () => { d.remove(); resolve(answer); });
    document.body.append(d);
    d.showModal();
    list.focus();
  });
}

// credentialsFor gives what to use for the sign-in of an item:
// { view, from } with view as signInData gives it, and from (null: its own)
// the sign-in the credentials are of; null when the user cancels. again:
// ask even when an answer is remembered.
export async function credentialsFor(it, sign, again) {
  const S = C.S;
  const v = signInData(it.data, sign);
  if (!v) return null;
  if (!sourceOf(v)) return { view: v, from: null };
  let r = credentials(S.items, it, sign, v, choices);
  if (r.state !== "ready") {
    // answered on another device?
    try { await loadChoices(); } catch (e) { /* asked below */ }
    r = credentials(S.items, it, sign, v, choices);
  }
  if (r.state === "ready" && !again) return { view: borrow(v, r.from), from: r.from };
  const keep = el("input", { type: "checkbox", checked: count(placesOf(v)) <= FEW });
  const list = pickList(offered(S.items, it, sign, v), r.from && r.from.ref);
  list.after = el("label", { class: "check" }, keep, t("Remember for this item and address"));
  const shared = (S.vaults.get(it.vault_id) || {}).kind === "shared";
  const ref = await ask(t("Sign in with which credentials?"), [
    el("div", null, el("b", { text: C.itemName(it) }), places(v)),
    r.state === "gone" ? el("p", { class: "flash warn" }, icon("alert"), el("span", { text: t("The credentials this item names (%s) are not in a vault you can open. You can use others.", r.name || "?") })) : null,
    shared ? el("p", { class: "small muted", text: t("The credentials go to this address. Others can change it: look at it before you go on.") }) : null], list, t("Use"));
  if (!ref || !S.keys) return null;
  // as it is now: what changed while the question was open was not seen
  const now = S.items.get(it.id), nv = now && !now.deleted_at ? signInData(now.data, sign) : null;
  const from = find(S.items, ref);
  if (!nv || !sourceOf(nv) || targetOf(nv) !== targetOf(v) || !from || !fits(nv, from.data)) { toast(t("This item was changed in the meantime. Open it again and repeat the change."), true); return null; }
  if (keep.checked) { try { await remember(now, sign, nv, ref); if (C.chosen) C.chosen(); } catch (e) { toast(e.message, true); } }
  return { view: borrow(nv, from), from };
}

// ---- in the editor

// sourceControls says where the credentials of a sign-in come from. now()
// gives the sign-in as it is being edited ({ it, sign, vault, view }),
// onChange runs when the user chooses another way.
export function sourceControls(v, p, now, onChange) {
  let link = sourceOf(v) && sourceOf(v).kind === "item" ? sourceOf(v) : null;
  const sel = el("select", { name: p + "source", onchange: () => { show(); onChange(); if (sel.value === "item" && !link) choose1(); } },
    ...[["own", t("User name and password")], ["personal", t("Personal credentials")], ["item", t("Credentials from a vault")]]
      .map(([k, label]) => el("option", { value: k, selected: (sourceOf(v) ? sourceOf(v).kind : "own") === k }, label)));
  const name = el("b");
  const choose1 = async () => {
    const n = now();
    const list = offered(C.S.items, n.it, n.sign, n.view)
      // what only this user can open is no use to the others
      .filter((x) => x.it.vault_id === n.vault || (C.S.vaults.get(n.vault) || {}).kind !== "shared" || (C.S.vaults.get(x.it.vault_id) || {}).kind === "shared");
    const ref = await ask(t("Credentials from a vault"), [el("p", { class: "small muted", text: t("The item uses these credentials; change them in one place. Who may not open their vault is asked for others.") })],
      pickList(list, link && refOf(link.item, link.sign)), t("Use"));
    if (!ref) return;
    const f = find(C.S.items, ref);
    if (f) link = { kind: "item", vault: f.it.vault_id, item: f.it.id, sign: ref.split("#")[1], name: C.itemName(f.it) };
    show();
  };
  const linkRow = el("div", { class: "row vlinked" }, icon("a-key"), name, button(t("Choose…"), { class: "secondary sm", onclick: choose1 }));
  const hint = el("small", { class: "muted" });
  const show = () => {
    linkRow.hidden = sel.value !== "item";
    name.textContent = link ? link.name || "?" : t("None chosen yet");
    hint.hidden = sel.value !== "personal";
    hint.textContent = t("No password is saved here. When the item is opened, PassZit asks each person which of their own credentials to use.");
  };
  show();
  return {
    node: el("div", { class: "stack vsource" }, el("label", null, el("span", { text: t("Credentials") }), sel), linkRow, hint),
    own: () => sel.value === "own",
    value() {
      if (sel.value === "own") return null;
      if (sel.value === "personal") return { kind: "personal" };
      if (!link) throw new Error(t("Choose the credentials."));
      return link;
    },
  };
}

// tieSources makes the data fit a shared vault: a link into the own vault is
// of no use to its members, and the name of an item of another vault would
// tell them about that vault.
export function tieSources(data, vaultID) {
  const S = C.S;
  if (!data || (S.vaults.get(vaultID) || {}).kind !== "shared") return data;
  const fit = (s) => {
    if (!s || s.kind !== "item") return s;
    const in_ = (S.items.get(s.item) || {}).vault_id || s.vault;
    if ((S.vaults.get(in_) || {}).kind === "personal") return { kind: "personal" };
    return in_ !== vaultID && s.name ? Object.assign({}, s, { name: "" }) : s;
  };
  let out = data;
  if (fit(data.source) !== data.source) out = Object.assign({}, out, { source: fit(data.source) });
  if ((data.logins || []).some((e) => fit(e.source) !== e.source)) out = Object.assign({}, out, { logins: data.logins.map((e) => (fit(e.source) !== e.source ? Object.assign({}, e, { source: fit(e.source) }) : e)) });
  return out;
}

// entering makes the data of an item fit another vault it moves or is copied
// to (from: the vault it was in, "" for a file; was: its data there). Inside
// one vault a link to credentials needs no question, because whoever could
// write it can read them. That is not so for a link somebody wrote in the
// other vault: one that leads into the vault it enters now, or to nothing this
// user can open, gives way to "credentials the user chooses". A link the user
// chose just now (it is not in was) stays, and so does one to an item that
// came the same way (came: item id → the vault it was in before).
export function entering(data, vaultID, from, was, came) {
  if (!data || from === vaultID) return data;
  const old = new Set(signIns(was || data).map((s) => sourceOf(s.data)).filter((s) => s && s.kind === "item").map((s) => refOf(s.item, s.sign)));
  const cut = (s) => {
    if (!s || s.kind !== "item" || !old.has(refOf(s.item, s.sign))) return s;
    const it = C.S.items.get(s.item);
    if (it && (it.vault_id !== vaultID || (from && came && came.get(s.item) === from))) return s;
    return { kind: "personal" };
  };
  const out = Object.assign({}, data);
  if (data.source) out.source = cut(data.source);
  if (Array.isArray(data.logins)) out.logins = data.logins.map((e) => (e && e.source ? Object.assign({}, e, { source: cut(e.source) }) : e));
  return out;
}

// relink points the items that take their credentials from a merged one to
// their new place: moved maps a reference to the reference it has now. The
// merged items themselves (skip) are left out. Without an answer of the
// server it stops; done again it goes on. It returns how many could not be
// changed.
export async function relink(moved, skip, saveItem, mayEdit) {
  let left = 0;
  const to = (s) => (s && s.kind === "item" ? moved.get(refOf(s.item, s.sign)) : undefined);
  const fix = (s) => { const [item, sign] = to(s).split("#"); return Object.assign({}, s, { item, sign, vault: (C.S.items.get(item) || {}).vault_id || s.vault, name: s.name && C.itemName(C.S.items.get(item) || {}) }); };
  for (const it of [...C.S.items.values()]) {
    if (it.deleted_at || !it.data || skip.has(it.id) || !signIns(it.data).some((s) => to(sourceOf(s.data)))) continue;
    if (!mayEdit(it)) { left++; continue; }
    const data = Object.assign({}, it.data);
    if (to(data.source)) data.source = fix(data.source);
    if (data.logins) data.logins = data.logins.map((e) => (to(e.source) ? Object.assign({}, e, { source: fix(e.source) }) : e));
    try { await saveItem(it, data); } catch (e) { if (unsure(e) || !C.S.keys) throw e; left++; }
  }
  return left;
}

// linkedBy lists the items whose sign-ins name one of these items.
export function linkedBy(ids) {
  const out = [];
  for (const it of C.S.items.values()) {
    if (it.deleted_at || !it.data || ids.has(it.id)) continue;
    if (signIns(it.data).some((s) => { const x = sourceOf(s.data); return x && x.kind === "item" && ids.has(x.item); })) out.push(it);
  }
  return out;
}
