// Shared vaults in the web vault. The vault key never reaches the server:
// it is sealed here to the X25519 public key of every member. Public keys
// come from the server, so a changed key of a known person is reported
// before anything is sealed to it (the confirmed fingerprints are kept
// sealed with the account key).
import * as pz from "./crypto.js";
import { t, api, el, icon, button, toast, confirmBox, ApiError } from "./common.js";

let C = null; // { S, render, sync, dialog, prompt1 } from vault.js

export function initSharing(ctx) { C = ctx; }

export const RIGHTS = ["use", "view", "edit", "manage"];

export function rightsLabel(r) {
  return { use: t("Use (no reading)"), view: t("Read"), edit: t("Read and change"), manage: t("Manage") }[r] || r;
}

export function canEditVault(id) {
  const v = C.S.vaults.get(id);
  return !!(v && v.key && (v.rights === "edit" || v.rights === "manage"));
}

export function vaultLabel(id) {
  const v = C.S.vaults.get(id);
  if (!v) return "";
  return v.kind === "personal" ? t("My vault") : v.name || t("Shared vault");
}

// ---- confirmed public keys

// known is null until the list loaded: then nothing is sealed or
// remembered, so a failed load never replaces the list with an empty one.
let known = null; // user id → { fp, email }

let knownRev = 0; // its revision on the server

// hadList remembers in this browser that the account (named by its public
// key) has a list: an empty answer later is then a lost list, not a new one.
const hadList = (keys) => "pz-known:" + pz.b64u((keys || C.S.keys).publicKey).slice(0, 22);
function listSeen(keys, set) {
  try {
    if (set) localStorage.setItem(hadList(keys), "1");
    return localStorage.getItem(hadList(keys)) === "1";
  } catch (e) { return false; }
}

async function fetchKnown(keys) {
  const r = await api("GET", "/api/account/known-keys");
  if (!r.data) return { list: null, rev: r.revision || 0 };
  return { list: await pz.openJSON((keys || C.S.keys).accountKey, r.data, pz.AAD.knownKeys()), rev: r.revision || 0 };
}

export async function loadKnown(keys) {
  known = null;
  try {
    const r = await fetchKnown(keys);
    if (!r.list && listSeen(keys)) {
      if (!(await confirmBox(t("The server has no list of the keys you confirmed, but there was one before. After a restored backup that is right; otherwise somebody may want you to accept other keys. Start a new list? You then compare every fingerprint again."), t("Start a new list"), true))) return false;
    }
    const fresh = !r.list && listSeen(keys);
    if (r.list) listSeen(keys, true);
    known = r.list || {};
    knownRev = r.rev;
    if (fresh) await saveKnown(null, keys); // the user said yes: asked once
  } catch (e) { console.warn("known keys", e); }
  return !!known;
}

function needKnown() {
  if (!known) throw new Error(t("The list of confirmed keys could not be loaded, so no key is sealed now. Reload the page and try again."));
}

// saveKnown stores the entry of id. When another tab or device stored the
// list meanwhile, its entries stay: only this one is put into the newer list.
async function saveKnown(id, keys) {
  for (let left = 3; ; left--) {
    try {
      const r = await api("PUT", "/api/account/known-keys", { data: await pz.sealJSON((keys || C.S.keys).accountKey, known, pz.AAD.knownKeys()), revision: knownRev });
      knownRev = r.revision;
      listSeen(keys, true);
      return;
    } catch (e) {
      if (!left || e.status !== 409) throw e;
      const mine = id === null ? {} : { [id]: known[id] };
      const r = await fetchKnown(keys);
      if (!r.list) throw e;
      known = Object.assign({}, r.list, mine);
      knownRev = r.rev;
    }
  }
}

// personID: the id of a person is a number. The key of a FullZit is kept
// under "service:…", and the server must not pass one off as a person.
function personID(id) {
  if (!Number.isInteger(id)) throw new Error(t("Something went wrong (%s).", "user id"));
  return id;
}

// keyCheck tells whether a person's public key is new, the confirmed one,
// or a different one than confirmed before (also when the same e-mail
// address comes back with another user id).
export async function keyCheck(userID, pubB64, email) {
  needKnown();
  const fp = await pz.fingerprint(pz.unb64u(pubB64));
  let k = known[userID];
  if (!k && email) {
    // among people only: the name of a FullZit is no address of a person
    const e = String(email).toLowerCase(), person = Number.isInteger(userID);
    const [, found] = Object.entries(known).find(([id, x]) => x && id.startsWith("service:") !== person && String(x.email || "").toLowerCase() === e) || [];
    k = found;
  }
  // the confirmed key under another address: somebody else to the user
  const other = k && k.email && email && String(k.email).toLowerCase() !== String(email).toLowerCase() && Number.isInteger(userID);
  return { fp, status: !k ? "new" : k.fp === fp && !other ? "same" : "changed" };
}

export async function remember(userID, email, fp, keys) {
  needKnown();
  if (known[userID] && known[userID].fp === fp && known[userID].email === email) return;
  known[userID] = { fp, email };
  await saveKnown(userID, keys);
}

function sealFor(pubB64, key, vaultID) {
  return pz.sealTo(pz.unb64u(pubB64), key, pz.AAD.vaultKey(vaultID));
}

// grantMember gives a person access to a shared vault until a time (an
// approved request): the fingerprint is confirmed like when adding a member,
// then the vault key is sealed to the person. False when not confirmed.
export async function grantMember(vaultID, user, rights, expiresAt) {
  const v = C.S.vaults.get(vaultID);
  if (!v || !v.key) throw new Error(t("This vault cannot be opened."));
  const k = await keyCheck(personID(user.user_id), user.public_key, user.email);
  const q = k.status === "changed"
    ? t("Warning: the key of %s is not the one you confirmed before. Fingerprint now: %s. Add the person anyway?", user.email, k.fp)
    : t("Fingerprint of %s: %s. The person sees it under My account. Add?", user.email, k.fp);
  if (!(await confirmBox(q, t("Add"), k.status === "changed"))) return false;
  await api("PUT", "/api/vaults/" + vaultID + "/members", { user_id: user.user_id, wrapped_key: await sealFor(user.public_key, v.key, vaultID), rights, expires_at: expiresAt, key_version: v.keyVersion });
  await remember(user.user_id, user.email, k.fp);
  warnings.delete(user.user_id);
  return true;
}

// ---- FullZit: a service user may read a vault

// serviceKey is the entry of a service in the list of confirmed keys (user
// ids are numbers, so the two never meet).
const serviceKey = (id) => "service:" + id;

// confirmService asks the manager to compare the fingerprint of a service
// with the one FullZit shows; true when it was confirmed before.
async function confirmService(s, force) {
  const k = await keyCheck(serviceKey(s.id), s.public_key, s.name);
  if (k.status === "same" && !force) return k;
  const q = k.status === "changed"
    ? t("Warning: the key of %s is not the one you confirmed before. Fingerprint now: %s. Compare it with the one FullZit shows for this PassZit. Is it the same?", s.name, k.fp)
    : t("Fingerprint of %s: %s. Compare it with the one FullZit shows for this PassZit. Is it the same?", s.name, k.fp);
  return (await confirmBox(q, t("It is the same"), k.status === "changed")) ? k : null;
}

async function giveVault(vaultID, s, expiresAt) {
  const v = C.S.vaults.get(vaultID);
  if (!v || !v.key) throw new Error(t("This vault cannot be opened."));
  if (v.needsRotation) throw new Error(t("Replace the key of this vault first."));
  await api("PUT", "/api/vaults/" + vaultID + "/services", { service_id: s.id, public_key: s.public_key, wrapped_key: await sealFor(s.public_key, v.key, vaultID), key_version: v.keyVersion, expires_at: expiresAt || null });
}

async function takeVault(vaultID, s) {
  await api("DELETE", "/api/vaults/" + vaultID + "/services/" + s.id);
  await C.sync(0);
  await rotate(vaultID, { service: s.id, key: s.public_key });
}

const SERVICE_NOTE = () => t("Whoever controls that FullZit can read every login in the vaults it has, also without asking. Give it only a vault of its own, with accounts made for it that have few rights, never the main administrator logins.");

// openShareService is the page FullZit links to after it was connected
// (/vault?share=…): the manager picks the vaults it may read.
export async function openShareService(id) {
  const body = el("div", { class: "stack" }, el("p", { class: "busy" }, el("span", { class: "spinner" })));
  const d = C.dialog(t("Share vaults with FullZit"), body);
  const refresh = async () => {
    try {
      const s = (await api("GET", "/api/services")).find((x) => String(x.id) === String(id));
      const mine = [...C.S.vaults].filter(([, v]) => v.kind === "shared" && v.rights === "manage" && v.key).map(([vid]) => ({ id: vid }));
      // as in the side menu: the policy may leave this to administrators
      const make = () => C.S.acct.shared_admins_only && C.S.acct.role !== "admin" ? null : button(t("Make a vault for FullZit"), { class: "primary sm", icon: "plus", onclick: async (ev) => {
        const b = ev.currentTarget;
        b.disabled = true;
        try { await createVault("FullZit"); await refresh(); } catch (e) { toast(e.message, true); } finally { b.disabled = false; }
      } });
      if (!mine.length && s) { body.replaceChildren(el("p", { text: t("You manage no shared vault. Make one for FullZit, or ask the manager of a vault to open this page.") }), el("div", null, make())); return; }
      if (!s) { body.replaceChildren(el("p", { text: t("This FullZit connection has ended. Connect again in FullZit.") })); return; }
      const has = new Map(await Promise.all(mine.map(async (v) => [v.id, (await api("GET", "/api/vaults/" + v.id + "/members")).services.some((x) => x.id === s.id)])));
      const list = el("div", { class: "stack" });
      for (const v of mine) {
        const c = el("input", { type: "checkbox" });
        c.checked = has.get(v.id);
        c.addEventListener("change", async () => {
          const on = c.checked;
          c.disabled = true;
          try {
            if (on) {
              const k = await confirmService(s);
              if (!k) { c.checked = false; return; }
              await giveVault(v.id, s, null);
              await remember(serviceKey(s.id), s.name, k.fp);
              toast(t("%s may read %s now.", s.name, vaultLabel(v.id)));
            } else {
              if (!(await confirmBox(t("Take the vault %s away from %s? The vault then gets a new key.", vaultLabel(v.id), s.name), t("Remove"), true))) { c.checked = true; return; }
              await takeVault(v.id, s);
              toast(t("Removed; the vault has a new key."));
            }
          } catch (e) { toast(e.message, true); await refresh(); } finally { c.disabled = false; }
        });
        const n = [...C.S.items.values()].filter((it) => it.vault_id === v.id && !it.deleted_at && !(it.data && it.data.type === "folder")).length;
        list.append(el("label", { class: "check" }, c, el("span", null, vaultLabel(v.id), el("small", { class: "muted", text: " · " + t("%d items", n) }))));
      }
      body.replaceChildren(
        el("div", { class: "flash warn" }, icon("alert"), el("span", null, el("b", { text: t("Best: a vault made only for FullZit.") }), " ", SERVICE_NOTE())),
        el("div", null, make()),
        el("p", null, t("Choose the vaults %s may read:", s.name)), list,
        el("p", { class: "small muted" }, t("Fingerprint of the public key") + ": ", el("code", { class: "fp", text: await pz.fingerprint(pz.unb64u(s.public_key)) })));
    } catch (e) { body.replaceChildren(el("div", { class: "flash err" }, icon("alert"), el("span", { text: e.message }))); }
  };
  await refresh();
  return d;
}

// serviceRows is the FullZit part of a vault's dialog.
async function serviceRows(vaultID, manage, services, all, guard, refresh) {
  if (!services.length && !(manage && all.length)) return [];
  const rows = [];
  for (const s of services) {
    const until = dateInput(s.expires_at);
    until.disabled = !manage;
    until.addEventListener("change", guard(async () => {
      if (!(await noEnd(until, s.expires_at, s.name))) return;
      try {
        await api("PUT", "/api/vaults/" + vaultID + "/services", { service_id: s.id, expires_at: endOfDay(until, s.expires_at), seen: { expires_at: s.expires_at || null } });
        toast(t("Saved."));
      } finally { await refresh(); } // (also after a refusal: what is there now)
    }));
    rows.push(el("tr", null,
      el("td", null, el("b", { text: s.name }), el("br"), el("small", { class: "muted mono", title: t("Fingerprint of the public key"), text: await pz.fingerprint(pz.unb64u(s.public_key)) })),
      el("td", { text: t("Read") }),
      el("td", { class: "hide-sm" }, until),
      el("td", { class: "actions" }, manage ? button("", { class: "ghost sm", icon: "trash", aria: t("Remove"), title: t("Remove"), onclick: guard(async () => {
        if (!(await confirmBox(t("Take the vault %s away from %s? The vault then gets a new key.", vaultLabel(vaultID), s.name), t("Remove"), true))) return;
        try { await takeVault(vaultID, s); toast(t("Removed; the vault has a new key.")); } catch (e) { toast(e.message, true); }
        C.render(); await refresh();
      }) }) : null)));
  }
  const has = new Set(services.map((s) => s.id));
  const free = all.filter((s) => !has.has(s.id));
  return [
    el("h3", { text: "FullZit" }),
    rows.length ? el("div", { class: "table-wrap" }, el("table", null, el("tbody", null, ...rows))) : null,
    el("p", { class: "small muted", text: SERVICE_NOTE() }),
    manage && free.length ? el("div", { class: "row wrap" }, ...free.map((s) => button(t("Share with %s", s.name), { class: "secondary sm", icon: "plus", onclick: guard(async () => {
      const k = await confirmService(s, true);
      if (!k) return;
      await giveVault(vaultID, s, null);
      await remember(serviceKey(s.id), s.name, k.fp);
      toast(t("Added."));
      await refresh();
    }) }))) : null,
  ];
}

// ---- creating a vault

export async function createVault(suggested) {
  const name = await C.prompt1(t("New shared vault"), t("Name"), typeof suggested === "string" ? suggested : "");
  if (!name) return;
  try {
    const id = pz.uuid();
    const key = pz.random(32);
    await api("POST", "/api/vaults", {
      id,
      data: await pz.seal(key, pz.utf8(name), pz.AAD.vaultName(id)),
      wrapped_key: await sealFor(pz.b64u(C.S.keys.publicKey), key, id),
    });
    await C.sync(0);
    C.S.view = "vault"; C.S.vault = id; C.S.selected = "";
    C.render();
    toast(t("The vault is created. Add members with the gear next to its name."));
  } catch (e) { toast(e.message, true); }
}

// ---- access that groups give, sealed by the managers' browsers

let pendingAt = 0;
let pendingBusy = false;
export const warnings = new Map(); // user id → email, for changed keys
const declined = new Map(); // user id → fingerprint the manager did not confirm (until a reload or "Give access")

// confirmNew asks the manager to confirm keys never confirmed before (one
// question for all of them); the server names the people, so nothing is
// sealed to a key the manager has not seen. Returns the confirmed user ids.
async function confirmNew(list, question) {
  if (!list.length) return new Set();
  const names = list.map((x) => x.email + " (" + x.fp + ")").join(", ");
  return (await confirmBox(question(names), t("Continue"), true)) ? new Set(list.map((x) => x.user_id)) : null;
}

export async function completePending(force) {
  const managed = [...C.S.vaults.values()].some((v) => v.kind === "shared" && v.rights === "manage" && v.key);
  if (!managed || !known || pendingBusy || (!force && Date.now() - pendingAt < 60000)) return 0; // no list: nothing is sealed
  pendingAt = Date.now();
  pendingBusy = true;
  try { return await sealPending(force); } finally { pendingBusy = false; }
}

async function sealPending(force) {
  if (force) declined.clear();
  let done = 0;
  let list = [];
  try { list = await api("GET", "/api/vaults/pending"); } catch (e) { return 0; }
  const todo = [];
  const fresh = new Map(); // user id → { user_id, email, fp }
  // one person has one key: with two of them in the list the question would
  // show only one
  const keyOf = new Map(), twice = new Set();
  for (const p of list) {
    if (keyOf.has(p.user_id) && keyOf.get(p.user_id) !== p.public_key) twice.add(p.user_id);
    keyOf.set(p.user_id, p.public_key);
  }
  for (const p of list) {
    const v = C.S.vaults.get(p.vault_id);
    if (!v || !v.key || v.needsRotation) continue; // a new key first
    if (v.kind !== "shared" || v.rights !== "manage") continue; // the server's list, not its word
    if (twice.has(p.user_id)) { warnings.set(p.user_id, p.email); continue; }
    const k = await keyCheck(personID(p.user_id), p.public_key, p.email);
    if (k.status === "changed") { warnings.set(p.user_id, p.email); continue; }
    if (k.status === "new") {
      if (declined.get(p.user_id) === k.fp) continue;
      fresh.set(p.user_id, { user_id: p.user_id, email: p.email, fp: k.fp });
    }
    todo.push([p, k]);
  }
  // A key never confirmed: the manager compares the fingerprint first
  // (the server could name anyone, also someone an administrator added).
  const ok = await confirmNew([...fresh.values()],
    (names) => t("These people get access to shared vaults you manage through their groups: %s. Each person sees the fingerprint of their key under My account; compare them before you continue. Give them access?", names));
  if (!ok) for (const x of fresh.values()) declined.set(x.user_id, x.fp);
  for (const [p, k] of todo) {
    if (k.status === "new" && !(ok && ok.has(p.user_id) && fresh.get(p.user_id).fp === k.fp)) continue;
    const v = C.S.vaults.get(p.vault_id);
    try {
      await api("PUT", "/api/vaults/" + p.vault_id + "/members", { user_id: p.user_id, wrapped_key: await sealFor(p.public_key, v.key, p.vault_id), rights: p.rights, group_id: p.group_id, key_version: v.keyVersion });
      await remember(p.user_id, p.email, k.fp);
      done++;
    } catch (e) { console.warn("pending access", e); }
  }
  return done;
}

// ---- a new vault key (after someone left)

// rotate makes a new key for a vault. gone is who was just taken out
// ({ user } or { service }): when the server still lists them, nothing is
// sealed, or the new key would go to the one it is made against.
export async function rotate(vaultID, gone) {
  await dropBroken(vaultID);
  rotatable(vaultID);
  needKnown();
  const { members, services } = await api("GET", "/api/vaults/" + vaultID + "/members");
  // (the same key under another number is the same person)
  if (gone && ((services || []).some((s) => s.id === gone.service || s.public_key === gone.key) || members.some((m) => m.user_id === gone.user || m.public_key === gone.key))) {
    throw new Error(t("The server still lists the one who was removed, so no new key was made. Reload the page and look at the members of the vault."));
  }
  const key = pz.random(32);
  // FullZit keys this manager never confirmed are compared first, too
  const servicesSealed = {};
  for (const s of services || []) {
    const k = await confirmService(s);
    if (!k) throw new Error(t("Stopped."));
    servicesSealed[s.id] = await sealFor(s.public_key, key, vaultID);
    await remember(serviceKey(s.id), s.name, k.fp);
  }
  const sealed = {};
  const checked = [];
  for (const m of members) {
    const k = await keyCheck(personID(m.user_id), m.public_key, m.email);
    if (k.status === "changed" && !(await confirmBox(t("The key of %s has changed since you confirmed it. Seal the vault to the new key anyway?", m.email), t("Continue"), true))) {
      throw new Error(t("Stopped."));
    }
    checked.push([m, k]);
  }
  // members whose key this manager never confirmed (added by another
  // manager, or named only by the server): confirmed before anything is sealed
  const mine = pz.b64u(C.S.keys.publicKey);
  const fresh = checked.filter(([m, k]) => k.status === "new" && m.public_key !== mine).map(([m, k]) => ({ user_id: m.user_id, email: m.email, fp: k.fp }));
  if (!(await confirmNew(fresh, (names) => t("You have not confirmed the keys of these members yet: %s. Each person sees the fingerprint of their key under My account; compare them before you continue. Seal the new vault key to them?", names)))) {
    throw new Error(t("Stopped."));
  }
  for (const [m, k] of checked) {
    sealed[m.user_id] = await sealFor(m.public_key, key, vaultID);
    await remember(m.user_id, m.email, k.fp);
  }
  // The questions above may have taken minutes: the items are fetched again
  // right before they are sealed, and each goes with the revision that was
  // sealed. One saved in between makes the server refuse (409): once more.
  for (let again = false; ; again = true) {
    await C.sync(C.S.revision);
    const { v, items } = rotatable(vaultID);
    const out = [];
    for (const it of items) {
      const data = await pz.sealJSON(key, it.data, pz.AAD.item(vaultID, it.id));
      // (written again an item can get longer, for example a number like 1e20)
      if (data.length > MAX_ITEM) throw new Error(t("%s is too large to be sealed with a new key. Shorten or delete it, then replace the key again.", String(it.data.name || "?").slice(0, 80)));
      out.push({ id: it.id, revision: it.revision, data });
    }
    try {
      await api("POST", "/api/vaults/" + vaultID + "/rotate", {
        key_version: v.keyVersion, data: await pz.seal(key, pz.utf8(v.name || ""), pz.AAD.vaultName(vaultID)), members: sealed, services: servicesSealed, items: out,
      });
      break;
    } catch (e) {
      if (again || e.status !== 409 || e.code !== "stale") throw e;
    }
  }
  await C.sync(0);
}

// MAX_ITEM is the longest sealed item the server takes (store.MaxItemData).
const MAX_ITEM = 96 * 1024;

// dropBroken: one damaged item, or one somebody made so on purpose, must not
// keep a vault from getting a new key. The manager may delete those. When
// nothing opens, the key is wrong and not the items: then nothing is offered.
async function dropBroken(vaultID) {
  const v = C.S.vaults.get(vaultID);
  if (!v || !v.key || v.rights !== "manage") return;
  const items = [...C.S.items.values()].filter((i) => i.vault_id === vaultID), broken = items.filter((i) => !i.data);
  if (!broken.length || broken.length === items.length) return;
  if (!(await confirmBox(t("Items of this vault that cannot be decrypted: %d. They are damaged, and nobody can read them. The vault gets a new key only without them. Delete them for good?", broken.length), t("Delete forever"), true))) return;
  for (const it of broken) {
    if (!it.deleted_at) await api("POST", "/api/items/" + it.id + "/trash");
    await api("DELETE", "/api/items/" + it.id);
  }
  await C.sync(0);
}

// rotatable returns a vault and its items when its key can be replaced:
// everything in it must open, or it would be lost with the old key.
function rotatable(vaultID) {
  const v = C.S.vaults.get(vaultID);
  if (!v || !v.key) throw new Error(t("This vault cannot be opened."));
  const items = [...C.S.items.values()].filter((i) => i.vault_id === vaultID);
  if (items.some((i) => !i.data)) throw new Error(t("Some items of this vault cannot be decrypted; the key cannot be replaced."));
  // the name is sealed again with the new key: a name that did not open would be lost
  if (v.nameBad) throw new Error(t("The name of this vault cannot be decrypted; the key cannot be replaced."));
  return { v, items };
}

// rotateBanner asks managers to replace the key of a vault that needs it.
export function rotateBanner(vaultID) {
  const v = C.S.vaults.get(vaultID);
  if (!v || !v.needsRotation || v.rights !== "manage") return null;
  const b = button(t("Replace the key now"), { class: "secondary sm", icon: "refresh", onclick: async () => {
    b.disabled = true;
    try { await rotate(vaultID); toast(t("The vault has a new key.")); C.render(); } catch (e) { toast(e.message, true); b.disabled = false; }
  } });
  return el("div", { class: "flash warn" }, icon("alert"), el("span", { text: t("Someone left this vault and still knows its key. Replace the key so that new items are safe from them.") }), b);
}

// ---- the vault dialog: members, groups, name

export async function openVault(vaultID) {
  const v = C.S.vaults.get(vaultID);
  if (!v) return;
  const manage = v.rights === "manage";
  const body = el("div", { class: "stack" }, el("p", { class: "busy" }, el("span", { class: "spinner" })));
  const d = C.dialog(vaultLabel(vaultID), body);
  d.classList.add("members");
  const refresh = async () => {
    let data, dir = [], groups = [], services = [];
    try {
      data = await api("GET", "/api/vaults/" + vaultID + "/members");
      if (manage) [dir, groups, services] = await Promise.all([api("GET", "/api/directory"), api("GET", "/api/groups"), api("GET", "/api/services")]);
    } catch (e) { body.replaceChildren(el("div", { class: "flash err" }, icon("alert"), el("span", { text: e.message }))); return; }
    // the vault as it is now: removing someone gave it a new key, and a
    // person added next must get that one
    body.replaceChildren(...(await vaultBody(vaultID, C.S.vaults.get(vaultID) || v, manage, data, dir, groups, services, refresh, d)).filter(Boolean));
  };
  await refresh();
}

// localDay is the day of a time here, as a date field takes it.
function localDay(d) {
  const two = (n) => String(n).padStart(2, "0");
  return String(d.getFullYear()).padStart(4, "0") + "-" + two(d.getMonth() + 1) + "-" + two(d.getDate());
}

function dateInput(value) {
  const inp = el("input", { type: "date", class: "narrow", "aria-label": t("Access until") });
  if (value) {
    inp.value = localDay(new Date(value));
    inp.title = new Date(value).toLocaleString(document.documentElement.lang || undefined, { dateStyle: "medium", timeStyle: "short" });
  }
  const next = new Date();
  next.setDate(next.getDate() + 1);
  inp.min = localDay(next);
  return inp;
}

// endOfDay turns a date field into the end of that day (local time). was: the
// end it was made from, which stays to the minute while the day is the same.
function endOfDay(inp, was) {
  if (!inp.value) return null;
  if (was && inp.value === localDay(new Date(was))) return was;
  const [y, m, dd] = inp.value.split("-").map(Number);
  return new Date(y, m - 1, dd, 23, 59, 59).toISOString();
}

// noEnd asks before an end is taken away (an empty date field).
async function noEnd(inp, was, name) {
  if (!was || inp.value) return true;
  if (await confirmBox(t("Remove the end of the access? %s then keeps it until somebody takes it away.", name), t("Remove the end"), true)) return true;
  inp.value = localDay(new Date(was));
  return false;
}

// rightsSelect shows rights as check boxes: connect and fill (every
// member), see passwords, add and change, manage. A higher one needs the
// lower ones, so checking one checks those below and clearing one clears
// those above. .value is the rights; "change" fires on every click.
const RIGHT_BOXES = [["use", "Connect and fill"], ["view", "See passwords"], ["edit", "Add and change"], ["manage", "Manage"]];

function rightsSelect(cur, disabled) {
  const box = el("span", { class: "rightsboxes", role: "group", "aria-label": t("Rights") });
  const at = Math.max(0, RIGHTS.indexOf(cur));
  const inputs = RIGHT_BOXES.map(([r, label], i) => {
    const c = el("input", { type: "checkbox", value: r, disabled: disabled || i === 0 });
    c.checked = i <= at;
    box.append(el("label", { class: "check", title: rightsLabel(r) }, c, t(label)));
    return c;
  });
  box.addEventListener("change", (ev) => {
    const i = inputs.indexOf(ev.target);
    if (i < 0) return;
    inputs.forEach((c, j) => { if (ev.target.checked ? j < i : j > i) c.checked = ev.target.checked; });
    inputs[0].checked = true;
  }, true);
  Object.defineProperty(box, "value", { get: () => RIGHTS[inputs.filter((c) => c.checked).length - 1] || "use" });
  return box;
}

// tempRights shows temporary rights (of an approved request); the boxes
// beside them show the rights that come back at their end.
function tempRights(m) {
  if (!m.rights_until || !m.base_rights) return null;
  return el("small", { class: "badge", text: t("now %s until %s", rightsLabel(m.rights), new Date(m.rights_until).toLocaleString(document.documentElement.lang || undefined, { dateStyle: "short", timeStyle: "short" })) });
}

async function vaultBody(vaultID, v, manage, data, dir, groups, services, refresh, dlg) {
  const S = C.S;
  const me = S.acct.email;
  const out = [];
  const guard = (fn) => async (ev) => {
    const b = ev && ev.currentTarget;
    if (b) b.disabled = true;
    try { await fn(); } catch (e) { toast(e instanceof ApiError || e instanceof Error ? e.message : String(e), true); } finally { if (b) b.disabled = false; }
  };
  const banner = rotateBanner(vaultID);
  if (banner) out.push(banner);
  for (const [id, email] of warnings) {
    if (data.members.some((m) => m.user_id === id) || manage) {
      out.push(el("div", { class: "flash err" }, icon("alert"), el("span", { text: t("The public key of %s has changed. Ask the person whether they set up their account again before you give access.", email) })));
    }
  }
  if (manage) {
    out.push(el("div", { class: "row" },
      button(t("Rename"), { class: "ghost sm", icon: "edit", onclick: guard(async () => {
        const name = await C.prompt1(t("Rename the vault"), t("Name"), v.name || "");
        if (!name || name === v.name) return;
        await api("PUT", "/api/vaults/" + vaultID, { data: await pz.seal(v.key, pz.utf8(name), pz.AAD.vaultName(vaultID)), key_version: v.keyVersion });
        await C.sync(0); dlg.close(); C.render();
      }) })));
  }
  // members
  const rows = [];
  for (const m of data.members) {
    const fp = await pz.fingerprint(pz.unb64u(m.public_key));
    const self = m.email === me;
    const viaGroup = m.group_id != null;
    // with temporary rights the boxes hold the rights that come back at
    // their end: saving keeps the temporary ones, "End now" ends them
    const temp = !!(m.rights_until && m.base_rights);
    const r = rightsSelect(temp ? m.base_rights : m.rights, !manage || viaGroup);
    const until = dateInput(m.expires_at);
    until.disabled = !manage || viaGroup;
    // seen: another manager may have changed it since this dialog was opened
    let seen = { rights: temp ? m.base_rights : m.rights, expires_at: m.expires_at || null };
    let turn = Promise.resolve(); // two quick clicks: one after the other
    const change = (more) => {
      const run = turn.then(async () => {
        const now = { rights: r.value, expires_at: endOfDay(until, m.expires_at) };
        await api("PUT", "/api/vaults/" + vaultID + "/members", Object.assign({ user_id: m.user_id, seen }, now, more));
        seen = now;
      });
      turn = run.catch(() => {});
      return run.then(async () => {
        toast(t("Saved."));
        await C.sync(0); C.render();
      }).finally(refresh); // (also after a refusal: what is there now)
    };
    const save = async () => { if (await noEnd(until, m.expires_at, m.email)) await change(); };
    r.addEventListener("change", guard(save));
    until.addEventListener("change", guard(save));
    const endTemp = temp && manage && !viaGroup && !self ? button(t("End now"), { class: "ghost sm", title: t("End the temporary rights now"), onclick: guard(async () => {
      if (!(await confirmBox(t("End the temporary rights of %s now? The person keeps: %s.", m.email, rightsLabel(r.value)), t("End now"), true))) return;
      await change({ end_temporary: true });
    }) }) : null;
    rows.push(el("tr", null,
      el("td", null, el("b", { text: m.email }), self ? el("small", { class: "muted", text: " (" + t("you") + ")" }) : null, m.disabled ? el("small", { class: "badge", text: t("disabled") }) : null,
        el("br"), el("small", { class: "muted mono", title: t("Fingerprint of the public key"), text: fp })),
      el("td", null, r, viaGroup ? el("small", { class: "muted", text: " " + t("through %s", m.group_name) }) : null, tempRights(m), endTemp),
      el("td", { class: "hide-sm" }, until),
      el("td", { class: "actions" }, manage && !self && !viaGroup ? button("", { class: "ghost sm", icon: "trash", aria: t("Remove"), title: t("Remove"), onclick: guard(async () => {
        if (!(await confirmBox(t("Remove %s from this vault? The vault then gets a new key.", m.email), t("Remove"), true))) return;
        await api("DELETE", "/api/vaults/" + vaultID + "/members/" + m.user_id);
        await C.sync(0);
        try { await rotate(vaultID, { user: m.user_id, key: m.public_key }); toast(t("Removed; the vault has a new key.")); } catch (e) { toast(e.message, true); }
        C.render(); await refresh();
      }) }) : null)));
  }
  out.push(el("h3", { text: t("Members") }), el("div", { class: "table-wrap" }, el("table", null,
    el("thead", null, el("tr", null, el("th", { text: t("Person") }), el("th", { text: t("Rights") }), el("th", { class: "hide-sm", text: t("Access until") }), el("th"))),
    el("tbody", null, ...rows))));
  out.push(el("p", { class: "small muted", text: t("Connect and fill: open connections, fill and copy, but not show passwords (every member may). See passwords: see everything. Add and change: also add and edit items. Manage: also members, groups and the vault itself. Anyone who can use an item can find out its password with some effort; do not rely on this against people with bad intent.") }));
  if (manage) {
    const members = new Set(data.members.map((m) => m.user_id));
    const pick = el("select", { "aria-label": t("Person") }, el("option", { value: "" }, t("Choose a person…")),
      ...dir.filter((u) => !members.has(u.id)).map((u) => el("option", { value: u.id }, u.email + (u.display_name ? " — " + u.display_name : ""))));
    const r = rightsSelect("view", false);
    const until = dateInput("");
    out.push(el("h3", { text: t("Add a person") }), el("div", { class: "row wrap" }, pick, r, until,
      button(t("Add"), { class: "primary sm", icon: "plus", onclick: guard(async () => {
        const u = dir.find((x) => String(x.id) === pick.value);
        if (!u) return;
        const k = await keyCheck(personID(u.id), u.public_key, u.email);
        const q = k.status === "changed"
          ? t("Warning: the key of %s is not the one you confirmed before. Fingerprint now: %s. Add the person anyway?", u.email, k.fp)
          : t("Fingerprint of %s: %s. The person sees it under My account. Add?", u.email, k.fp);
        if (!(await confirmBox(q, t("Add"), k.status === "changed"))) return;
        await api("PUT", "/api/vaults/" + vaultID + "/members", { user_id: u.id, wrapped_key: await sealFor(u.public_key, v.key, vaultID), rights: r.value, expires_at: endOfDay(until), key_version: v.keyVersion });
        await remember(u.id, u.email, k.fp);
        warnings.delete(u.id);
        toast(t("Added."));
        await refresh();
      }) })),
    el("p", { class: "small muted", text: t("An end date ends the access by itself (time-limited access); the vault then gets a new key the next time a manager opens it.") }));
    // groups
    const grows = data.groups.map((g) => {
      const gr = rightsSelect(g.rights, false);
      gr.addEventListener("change", guard(async () => { await api("PUT", "/api/vaults/" + vaultID + "/groups", { group_id: g.group_id, rights: gr.value }); await C.sync(0); await refresh(); }));
      return el("tr", null, el("td", null, el("b", { text: g.name }), el("small", { class: "muted", text: " · " + t("%d members", g.members) })), el("td", null, gr),
        el("td", { class: "actions" }, button("", { class: "ghost sm", icon: "trash", aria: t("Remove"), title: t("Remove"), onclick: guard(async () => {
          if (!(await confirmBox(t("Take the access of the group %s away? The vault then gets a new key.", g.name), t("Remove"), true))) return;
          await api("DELETE", "/api/vaults/" + vaultID + "/groups/" + g.group_id);
          await C.sync(0);
          try { await rotate(vaultID); } catch (e) { toast(e.message, true); }
          C.render(); await refresh();
        }) })));
    });
    const has = new Set(data.groups.map((g) => g.group_id));
    const gpick = el("select", { "aria-label": t("Group") }, el("option", { value: "" }, t("Choose a group…")),
      ...groups.filter((g) => !has.has(g.id)).map((g) => el("option", { value: g.id }, g.name + " (" + g.members + ")")));
    const gr = rightsSelect("view", false);
    out.push(el("h3", { text: t("Groups") }),
      grows.length ? el("div", { class: "table-wrap" }, el("table", null, el("tbody", null, ...grows))) : el("p", { class: "small muted", text: groups.length ? t("No group has access.") : t("There are no groups yet; administrators make them under Groups.") }),
      groups.length ? el("div", { class: "row wrap" }, gpick, gr, button(t("Give access"), { class: "secondary sm", icon: "plus", onclick: guard(async () => {
        if (!gpick.value) return;
        needKnown();
        await api("PUT", "/api/vaults/" + vaultID + "/groups", { group_id: Number(gpick.value), rights: gr.value });
        await C.sync(0);
        const n = await completePending(true);
        toast(t("Access given to %d people.", n));
        await refresh();
      }) })) : null);
  }
  out.push(...await serviceRows(vaultID, manage, data.services || [], services, guard, refresh));
  // leave or delete
  const foot = el("div", { class: "row vactions" });
  const mine = data.members.find((m) => m.email === me);
  // access through a group ends with the group (the server refuses to
  // take it away alone: the group would give it back)
  if (mine && mine.group_id != null) foot.append(el("small", { class: "muted", text: t("You have this vault through the group %s; an administrator can take you out of the group.", mine.group_name) }));
  else foot.append(button(t("Leave the vault"), { class: "ghost", icon: "back", onclick: guard(async () => {
    if (!(await confirmBox(t("Leave the vault %s? You lose access to its items.", vaultLabel(vaultID)), t("Leave"), true))) return;
    const myID = (data.members.find((m) => m.email === me) || {}).user_id;
    if (myID == null) throw new Error(t("Your membership was not found in this vault. Reload the page and try again."));
    await api("DELETE", "/api/vaults/" + vaultID + "/members/" + myID);
    dlg.close(); C.S.view = "all"; C.S.vault = ""; await C.sync(0); C.render();
  }) }));
  if (manage) {
    foot.append(button(t("Delete the vault"), { class: "danger", icon: "trash", onclick: guard(async () => {
      if (!(await confirmBox(t("Delete the vault %s with all its items for everyone? This cannot be undone.", vaultLabel(vaultID)), t("Delete"), true))) return;
      await api("DELETE", "/api/vaults/" + vaultID);
      dlg.close(); C.S.view = "all"; C.S.vault = ""; await C.sync(0); C.render();
    }) }));
  }
  out.push(foot);
  return out;
}
