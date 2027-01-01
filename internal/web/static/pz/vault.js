// The web vault. Everything is decrypted and encrypted here; the server
// gets sealed items only. Keys stay in memory (and, encrypted with a key of
// the server session, in this tab's session storage) until the vault locks.
import * as pz from "./crypto.js";
import {
  api, ApiError, t, el, icon, button, loadTexts, toast, confirmBox, copy, nextFrame,
  loadKeys, saveKeys, hasKeys, keysSince, extKnown, lockNow, clearKeys, unlockWithPassword, myAccount, touch, idleLeft, kdfWeaker, wireLogout, clearSoon, tellTabs, onTabs, safeFileType,
} from "./common.js";
import { generatorPanel } from "./genui.js";
import { detect, importEncrypted, exportEncrypted, exportCSV, inVault } from "./transfer.js";
import { authFor, strength, isFileID, fetchFile, dropFile, unsure } from "./common.js";
import { parse as totpParse, code as totpCode, address as totpAddress } from "./totp.js";
import { drawQR } from "./qr.js";

import { initSharing, loadKnown, completePending, createVault, openVault as openVaultDialog, rotateBanner, canEditVault, vaultLabel, openShareService } from "./sharing.js";
import { initSends, openSends, itemText } from "./sends.js";
import { initRequests, openRequests, refreshCount as refreshRequests } from "./requests.js";
import { initDocs, docField } from "./docs.js";
import { helloKeys, helloLabel, unlockWithHello } from "./hello.js";
import { tidyItem, vaultKeyState, vaultKeySeen, signIns, signInData, withSignIn, hasKey } from "./item.js";
import { sourceOf } from "./creds.js";
import { initCreds, loadChoices, forgetChoices, credentialsFor, sourceControls, sourceText, using, usedBy, tieSources, entering, linkedBy } from "./credui.js";
import { initSignIns, toolName, toolIcon, TOOLS, kindsOf, kindTag, kindIcon, signInTags, signInName, connectionsOf, sitesOf, usersOf, searchText, choices, loginControls, connectControls, keyControls, newPassword, keepsCode, moreSignIns } from "./signins.js";
import { initArrange, vaultGrid, holdRender, markBar, refreshMarks, clearMarks, clickItem, dragItem, dragFolder, dropPlace, moveDialog, popMenu, leaveArrange, isPicking, pick, itemBox, folderBox, mark, canMove } from "./arrange.js";
import { initBulk, cleanUp } from "./bulk.js";

// The largest sealed item the server takes (store.MaxItemData).
const MAX_ITEM_DATA = 96 << 10;

const root = document.getElementById("pz-vault");
const S = {
  keys: null,         // accountKey, privateKey, publicKey
  acct: null,         // /api/account
  vaults: new Map(),  // id → { key, rights, kind }
  kinds: new Map(),   // vault id → its kind, which never changes
  personal: "",       // the own vault: its key opened with the account key (sync)
  items: new Map(),   // id → { id, vault_id, revision, created_at, updated_at, deleted_at, data | null }
  folders: new Map(), // id → { revision, name }
  revision: 0,
  view: "vault",      // vault, folder, trash ("all": search results, jumps)
  kind: "",           // a kind of item shown in the list (KINDS key or "fav")
  open: new Set(),    // folders open in the list (loadFolders)
  cwd: "",            // the folder of the vault last opened in the list (new items go there)
  showing: false,     // the details dialog of the selected item is open
  qAll: false,        // search all vaults
  vault: "",          // the vault shown with view "vault"
  q: "",
  selected: "",
  editing: null,      // a draft while the editor is open
  only: null,         // { ids, title }: just these items are shown (Clean up)
};

const TYPES = {
  __proto__: null, // the type is a text from the item: "constructor" is none
  login: { label: "Login", icon: "key", plural: "Logins" },
  note: { label: "Secure note", icon: "note", plural: "Secure notes" },
  card: { label: "Card", icon: "card", plural: "Cards" },
  identity: { label: "Identity", icon: "user", plural: "Identities" },
  sshkey: { label: "SSH key", icon: "terminal", plural: "SSH keys" },
};

// ---- start, unlock, lock

async function start() {
  initSharing({ S, render, sync, dialog, prompt1 });
  initSends({ dialog, fmtDate });
  initRequests({ S, render, sync, dialog, fmtDate });
  initDocs({ S, sync, saveItem, render, canEditItem, fmtDate, dialog, prompt1 });
  initArrange({ S, showFolder, sync, render, saveItem, moveItem, movedText, canEditItem, isFolder, folderOf, folderPath, vaultFolders, itemName, avatar });
  initCreds({ S, itemName, hostOf, chosen: () => render() });
  initBulk({ S, showFolder, sync, render, saveItem, tieSources, itemOp, canEditItem, useOnly, isFolder, folderPath, vaultFolders, itemName, avatar, hostOf, showOnly,
    exportItems: (ids) => openExport(ids), markAll: (ids) => { pick(true); mark(ids); } });
  initSignIns({ S, sync, render, saveItem, canEditItem, itemOp, uploadFile, openFile, clearMarks, openGenerator, historyCount, fmtDate, itemName, safeHref, hostOf });
  await loadTexts();
  // signing out locks the extension too; its bridge needs this page a moment more
  wireLogout(async () => {
    if (!extHere) return;
    window.postMessage({ type: "pz-lock" }, location.origin);
    await new Promise((r) => setTimeout(r, 200));
  });
  let keys = null;
  if (hasKeys() && await lockedSince()) clearKeys();
  try { keys = await loadKeys(); } catch (e) { showFatal(e.message); return; }
  // one unlock: the PassZit extension of this browser may already be open
  if (!keys && (keys = await keysFromExtension())) await saveKeys(keys);
  // after a lock (the page loaded again) Windows Hello is offered, not asked
  let locked = false;
  try { locked = !!sessionStorage.getItem(LOCKED); sessionStorage.removeItem(LOCKED); } catch (e) { /* no storage */ }
  if (!keys) { showUnlock("", locked); return; }
  S.keys = keys;
  await openVault();
}

// ---- one unlock: this page and the PassZit extension of the browser share
// the unlocked keys (only on this server's own vault page, through the
// extension's bridge script); each side checks that the keys open this
// account before it uses them. Locking one locks the other. The extension
// hands its keys only to a vault tab it opened itself, or after the user
// allowed it in a PassZit window (askUser); a script on this page alone
// gets nothing.

// The extension tells when the user last locked it. Keys this tab kept from
// before that (it slept, or showed another site) are not used any more.
let extLocked = -1; // not told yet
window.addEventListener("message", (e) => {
  if (e.source !== window || e.origin !== location.origin || !e.data || e.data.type !== "pz-locked-at") return;
  extLocked = Number(e.data.at) || 0;
  if (S.keys && hasKeys() && lockedAfter()) lock(true, true); // (not while they are being saved)
});

const lockedAfter = () => extLocked > 0 && extLocked >= keysSince();

async function lockedSince() {
  if (!extKnown()) return false;
  for (let i = 0; i < 20 && extLocked < 0; i++) await new Promise((r) => setTimeout(r, 50));
  if (extLocked < 0) extKnown(false); // gone: nobody waits the next time
  return lockedAfter();
}
// a page the browser kept in memory starts anew
window.addEventListener("pageshow", (e) => { if (e.persisted && S.keys) location.reload(); });

let keysWait = null;
let extUnlocked = false; // the extension is unlocked, but gave no keys yet
window.addEventListener("message", (e) => {
  if (e.source !== window || e.origin !== location.origin || !e.data || e.data.type !== "pz-keys" || !keysWait) return;
  const done = keysWait;
  keysWait = null;
  done(e.data);
});

async function keysFromExtension(askUser) {
  for (let i = 0; i < 10 && !extHere; i++) await new Promise((r) => setTimeout(r, 100));
  if (!extHere) return null;
  const r = await new Promise((resolve) => {
    keysWait = resolve;
    window.postMessage({ type: "pz-keys-ask", email: root.dataset.email, ask: !!askUser }, location.origin);
    // the PassZit window waits for the user (at most two minutes)
    setTimeout(() => { if (keysWait === resolve) { keysWait = null; resolve(null); } }, askUser ? 130000 : 3000);
  });
  extUnlocked = !!(r && r.unlocked);
  const k = r && r.keys;
  if (!k || !k.a || !k.p || !k.u) return null;
  try {
    const acct = await api("GET", "/api/account");
    const keys = { accountKey: pz.unb64u(k.a), privateKey: pz.unb64u(k.p), publicKey: pz.unb64u(k.u) };
    const own = await pz.openPrivateKey(keys.accountKey, acct);
    if (pz.b64u(own.privateKey) !== k.p || pz.b64u(own.publicKey) !== k.u) return null;
    S.acct = acct;
    return keys;
  } catch (e) { return null; }
}

function shareKeys() {
  if (!extHere || !S.keys) return;
  window.postMessage({ type: "pz-keys-share", email: root.dataset.email, at: keysSince(),
    keys: { a: pz.b64u(S.keys.accountKey), p: pz.b64u(S.keys.privateKey), u: pz.b64u(S.keys.publicKey) } }, location.origin);
}

function showFatal(msg) {
  root.replaceChildren(el("div", { class: "flash err", role: "alert" }, icon("alert"), el("span", { text: msg })),
    button(t("Try again"), { icon: "refresh", onclick: () => location.reload() }));
}

function showUnlock(msg, locked) {
  stopTimers();
  const pw = el("input", { type: "password", name: "password", required: true, autocomplete: "current-password", "aria-label": t("Master password") });
  const err = el("div", { class: "flash err", role: "alert", hidden: !msg, text: msg || "" });
  const submit = button(t("Unlock"), { type: "submit", class: "primary", icon: "lock" });
  const form = el("form", { class: "stack" },
    el("label", null, t("Master password"), el("span", { class: "pwfield" }, pw,
      el("button", { type: "button", class: "iconbtn", "aria-label": t("Show the password"), onclick: () => { pw.type = pw.type === "password" ? "text" : "password"; } }, icon("eye")))),
    submit);
  form.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    err.hidden = true;
    submit.disabled = true;
    submit.classList.add("loading");
    await nextFrame();
    try {
      const acct = await myAccount();
      let opened;
      try {
        opened = await unlockWithPassword(acct, pw.value);
      } catch (e) {
        if (e instanceof ApiError) throw e;
        throw new Error(t("Wrong master password."));
      }
      S.keys = opened.keys;
      S.acct = acct;
      await saveKeys(S.keys);
      if (kdfWeaker(acct.kdf, acct.policy_kdf)) await upgradeKDF(acct, pw.value, opened.auth);
      pw.value = "";
      await openVault();
    } catch (e) {
      err.textContent = e.message;
      err.hidden = false;
      pw.select();
    } finally {
      submit.disabled = false;
      submit.classList.remove("loading");
    }
  });
  const hello = el("div", { class: "stack", hidden: true });
  // the PassZit extension of this browser is unlocked: it gives its keys
  // after the user allows it in its own window
  const ext = extUnlocked ? button(t("Unlock with the PassZit extension"), { type: "button", class: "secondary", icon: "key", onclick: async () => {
    err.hidden = true;
    ext.disabled = true;
    try {
      const keys = await keysFromExtension(true);
      if (!keys) throw new Error(t("The PassZit extension did not unlock the vault."));
      S.keys = keys;
      await saveKeys(keys);
      await openVault();
    } catch (e) {
      err.textContent = e.message;
      err.hidden = false;
    } finally {
      ext.disabled = false;
    }
  } }) : null;
  root.replaceChildren(el("section", { class: "panel unlock" },
    el("div", { class: "unlock-icon" }, icon("lock")),
    el("h1", { text: t("The vault is locked") }),
    el("p", { class: "muted", text: t("Enter your master password to unlock %s.", root.dataset.email) }),
    err, hello, form, ext));
  document.getElementById("pz-lock").hidden = true;
  pw.focus();
  offerHello(hello, err, !msg && !locked);
}

// offerHello adds the Windows Hello button when this device can unlock
// the vault with a passkey, and asks at once (not after a manual lock).
async function offerHello(box, err, ask) {
  const keys = await helloKeys();
  if (!keys.length || !box.isConnected) return;
  const go = button(helloLabel(), { type: "button", class: "primary", icon: "key" });
  const run = async () => {
    err.hidden = true;
    go.disabled = true;
    go.classList.add("loading");
    try {
      const accountKey = await unlockWithHello(keys);
      const acct = await api("GET", "/api/account");
      const { privateKey, publicKey } = await pz.openPrivateKey(accountKey, acct);
      S.keys = { accountKey, privateKey, publicKey };
      S.acct = acct;
      await saveKeys(S.keys);
      await openVault();
    } catch (e) {
      if (e.name !== "NotAllowedError" && e.name !== "AbortError") {
        err.textContent = e instanceof pz.DecryptError ? t("This passkey no longer unlocks the vault. Remove it under My account and set it up again.") : e.message;
        err.hidden = false;
      }
    } finally {
      go.disabled = false;
      go.classList.remove("loading");
    }
  };
  go.addEventListener("click", run);
  box.replaceChildren(go, el("p", { class: "small muted", text: t("or with the master password:") }));
  box.hidden = false;
  go.focus();
  if (ask && document.hasFocus()) run();
}

// upgradeKDF re-wraps the account key with the policy's stronger key
// derivation (same master password).
async function upgradeKDF(acct, password, currentAuth) {
  if (!kdfWeaker(acct.kdf, acct.policy_kdf)) return; // never to less memory or fewer passes
  try {
    const keys = await pz.rewrap(password, S.keys.accountKey, acct.policy_kdf);
    await api("POST", "/api/account/kdf", Object.assign({ current_auth: currentAuth }, keys));
  } catch (e) {
    console.warn("key derivation upgrade failed", e);
  }
}

// lock forgets everything decrypted: the dialogs (details, editor,
// documentation, …) close, and the page loads again, so nothing of the
// vault stays on the screen or in the memory of this tab. other: another
// tab locked already (the server knows). old: only the keys of this tab were
// from before a lock; the extension and other tabs may be unlocked anew.
const LOCKED = "pz.locked";
let locking = false;
async function lock(other, old) {
  if (locking) return;
  locking = true;
  clearSoon();
  wipeScreen();
  // (also when another page of PassZit locked or signed out: only this one
  // reaches the extension)
  if (extHere && !old) window.postMessage({ type: "pz-lock" }, location.origin);
  if (other) { clearKeys(); if (extHere) await new Promise((r) => setTimeout(r, 200)); } else { clearKeys(); tellTabs("lock"); await lockNow(); }
  try { sessionStorage.setItem(LOCKED, "1"); } catch (e) { /* the unlock then offers Windows Hello at once */ }
  location.reload();
}

function wipeScreen() {
  stopTimers();
  clearInterval(totpTimer); totpTimer = 0;
  S.keys = null;
  S.vaults.clear(); S.items.clear(); S.folders.clear();
  S.editing = null; S.showing = false; S.selected = "";
  curItem = null; detailDlg = null; editDlg = null;
  leaveArrange();
  forgetChoices();
  S.only = null;
  for (const d of document.querySelectorAll("dialog")) d.remove();
  root.replaceChildren();
}

onTabs((type, ext) => {
  if (type === "lock" && S.keys) lock(!ext);
  if (type === "activity" && S.keys) activity(true);
});

let lockTimer = 0, pollTimer = 0, toldTabs = 0;
const activity = (fromTab) => {
  // the computer slept past the time: locked, not kept open by this click
  if (S.keys && idleLeft() === 0) { lock(); return; }
  if (fromTab !== true) touch();
  clearTimeout(lockTimer);
  // 0: no automatic lock (until the browser closes or the user locks)
  const mins = +document.body.dataset.lock || 0;
  // another tab may have been used since: then for the time that is left
  const over = () => {
    const left = idleLeft();
    if (left > 0) lockTimer = setTimeout(over, left + 100); else if (S.keys) lock();
  };
  if (mins > 0) lockTimer = setTimeout(over, mins * 60 * 1000);
  // the other vault tabs stay open while this one is used (at most every 15 s)
  if (fromTab !== true && Date.now() - toldTabs > 15000) { toldTabs = Date.now(); tellTabs("activity"); }
};

function startTimers() {
  for (const ev of ["mousedown", "keydown", "touchstart", "wheel"]) document.addEventListener(ev, activity, { passive: true });
  activity();
  clearInterval(pollTimer);
  pollTimer = setInterval(poll, 30000);
}

function stopTimers() {
  clearTimeout(lockTimer);
  clearInterval(pollTimer);
}

// a computer that slept past the time: locked before anybody touches it
function wakeUp() { if (S.keys && idleLeft() === 0) lock(); }
document.addEventListener("visibilitychange", () => { if (document.hidden) return; wakeUp(); poll(); }); // what happened while nobody looked, at once
window.addEventListener("focus", wakeUp);

async function poll() {
  wakeUp();
  if (document.hidden || !S.keys || S.editing) return;
  try {
    const { revision } = await api("GET", "/api/revision");
    // after this page's own saves nothing is new: what is shown stays as it is
    if (revision > S.revision && await sync(S.revision)) render();
    if (await completePending(false)) { await sync(S.revision); render(); }
  } catch (e) { /* next time */ }
}

// ---- data

async function openVault() {
  root.replaceChildren(el("p", { class: "busy" }, el("span", { class: "spinner" }), el("span", { text: t("Opening the vault…") })));
  try {
    if (!S.acct) S.acct = await api("GET", "/api/account");
    loadFolders();
    await sync(0);
    // forget the folders that are gone
    const gone = [...S.open].filter((id) => !S.items.has(id));
    if (gone.length) setFolders(false, gone);
  } catch (e) {
    showFatal(e.message);
    return;
  }
  document.body.dataset.lock = S.acct.lock_minutes;
  document.body.dataset.clip = S.acct.clipboard_seconds;
  const lb = document.getElementById("pz-lock");
  lb.hidden = false;
  lb.onclick = () => lock();
  startTimers();
  render();
  shareKeys();
  // Shared vaults: confirmed keys, then access that groups give.
  loadChoices().catch((e) => console.warn("choices", e)); // asked for again when they are needed
  if (!(await loadKnown())) toast(t("The list of confirmed keys could not be loaded, so no key is sealed now. Reload the page and try again."), true);
  if (await completePending(true)) { await sync(S.revision); render(); }
  // folders of earlier versions move into the vaults
  await migrateFolders();
  // emergency contacts from before 0.9.11 hold more than they need
  await import("./emergency.js").then((m) => m.oldGrants())
    .then((old) => { if (old) toast(t("An emergency contact still holds your whole account key. Change that under My account → Emergency access."), true); })
    .catch((e) => console.warn("emergency access", e));
  connectExtension();
  // requests waiting for this user (the badge), or the link of a notice
  await refreshRequests();
  render();
  const query = new URLSearchParams(location.search);
  if (query.get("requests")) openRequests("");
  // FullZit links here after it was connected
  if (/^\d{1,15}$/.test(query.get("share") || "")) {
    history.replaceState(null, "", location.pathname);
    await openShareService(query.get("share"));
  }
}

// ---- "Connect with the web vault": the extension's popup opens
// /vault?connect=extension; this signed-in, unlocked page asks the user,
// makes a device token for the extension and hands it over through the
// extension's bridge (only on this server's vault page), then shares the
// unlocked keys (one unlock).

let linkWait = null;
window.addEventListener("message", (e) => {
  if (e.source !== window || e.origin !== location.origin || !e.data || !linkWait) return;
  if (e.data.type !== "pz-link-info" && e.data.type !== "pz-ext-linked") return;
  const done = linkWait;
  linkWait = null;
  done(e.data);
});

function askExtension(msg, ms) {
  return new Promise((resolve) => {
    linkWait = resolve;
    window.postMessage(msg, location.origin);
    setTimeout(() => { if (linkWait === resolve) { linkWait = null; resolve(null); } }, ms);
  });
}

async function connectExtension() {
  // a query, not a hash: it survives the sign-in (/login?next=…)
  if (new URLSearchParams(location.search).get("connect") !== "extension") return;
  history.replaceState(null, "", location.pathname);
  for (let i = 0; i < 20 && !extHere; i++) await new Promise((r) => setTimeout(r, 100));
  const info = extHere ? await askExtension({ type: "pz-link-ask" }, 3000) : null;
  if (!info) { toast(t("The PassZit extension does not answer on this page. Reload the extension and try again."), true); return; }
  if (!(await confirmBox(t("Connect the PassZit extension in this browser (%s) with %s?", info.device || "", root.dataset.email), t("Connect")))) return;
  let token = "";
  try {
    token = (await api("POST", "/api/ext/link", { device: info.device || "" })).token;
    // the extension may ask the user in its own window first
    const done = await askExtension({ type: "pz-ext-link", token, email: root.dataset.email }, 130000);
    if (!done || !done.ok) {
      // the extension could not take it: the unused token is signed out again
      fetch("/api/ext/logout", { method: "POST", credentials: "omit", headers: { Authorization: "Bearer " + token } }).catch(() => {});
      throw new Error((done && done.error) || t("The extension did not answer."));
    }
    shareKeys();
    toast(t("The extension is connected and unlocked."));
  } catch (e) {
    toast(e.message, true);
  }
}

async function sync(since) {
  const d = await api("GET", "/api/sync" + (since ? "?since=" + since : ""));
  const news = d.full || d.folders.length > 0 || d.removed.some((id) => S.items.has(id)) || d.items.some((it) => (S.items.get(it.id) || {}).revision !== it.revision);
  // A key changes only together with every item, and the server says "full"
  // then. Another key in a partial answer: everything is fetched again.
  const full = d.full || !since;
  if (!full && d.vaults.some((v) => { const o = S.vaults.get(v.id); return o && (o.wrapped !== v.wrapped_key || o.kind !== v.kind); })) return sync(0);
  // built apart and put in place at the end: a move that runs meanwhile
  // must not take what is not decrypted yet for deleted
  const fresh = full ? { items: new Map(), folders: new Map() } : S;
  // The vault list is always complete: vaults gained, lost, renamed or with a new key.
  const vaults = new Map();
  for (const v of d.vaults) {
    // a key is reused only while kind and wrapped key stay the same: a vault
    // the server first sent as shared (a key it could seal to our public
    // key) and then as personal is opened again, with the account key
    const old = S.vaults.get(v.id);
    let key = old && old.wrapped === v.wrapped_key && old.kind === v.kind ? old.key : null;
    // the own vault never becomes a shared one, nor the other way round:
    // saves would go to a key the server made
    if (!S.kinds.has(v.id)) S.kinds.set(v.id, v.kind);
    const swapped = S.kinds.get(v.id) !== v.kind;
    let older = false;
    try {
      if (!key && !swapped) {
        key = v.kind === "personal"
          ? await pz.open(S.keys.accountKey, v.wrapped_key, pz.AAD.vaultKey(v.id))
          : await pz.openSealed(S.keys.privateKey, S.keys.publicKey, v.wrapped_key, pz.AAD.vaultKey(v.id));
      }
    } catch (e) { console.warn("vault key", v.id, e); }
    if (key && v.kind === "shared") {
      older = await olderKey(v.id, v.key_version, key);
      if (older) key = null; // until the user accepts it (olderBanner)
      // accepted meanwhile, maybe in another tab: its items did not open yet
      else if (!full && old && old.older) return sync(0);
    }
    let name = "", nameBad = false;
    if (v.kind === "shared" && key && v.data) {
      try { name = pz.fromUtf8(await pz.open(key, v.data, pz.AAD.vaultName(v.id))); } catch (e) { name = "?"; nameBad = true; }
    }
    vaults.set(v.id, { key, older, rights: v.rights, kind: v.kind, wrapped: v.wrapped_key, name, nameBad, keyVersion: v.key_version, needsRotation: !!v.needs_rotation, expiresAt: v.expires_at || null });
  }
  S.vaults = vaults;
  // new items go to the own vault: the one vault marked personal whose key
  // opened with the account key; two of them (never so on a real server): none
  const own = [...vaults].filter(([, v]) => v.kind === "personal" && v.key).map(([id]) => id);
  S.personal = own.length === 1 ? own[0] : "";
  if (S.view === "vault" && !S.vaults.has(S.vault)) S.vault = personalVault();
  for (const [id, it] of S.items) if (!S.vaults.has(it.vault_id)) S.items.delete(id);
  for (const id of d.removed) { fresh.items.delete(id); fresh.folders.delete(id); }
  for (const f of d.folders) {
    if (!isFileID(f.id)) continue; // a made-up one, "" would fit every item without a folder
    let name = "?";
    try { name = pz.fromUtf8(await pz.open(S.keys.accountKey, f.data, pz.AAD.folder(f.id))); } catch (e) { /* damaged */ }
    fresh.folders.set(f.id, { revision: f.revision, name });
  }
  for (const it of d.items) { const x = await decryptItem(it); fresh.items.set(it.id, x); }
  for (const [id, it] of fresh.items) if (!S.vaults.has(it.vault_id)) fresh.items.delete(id);
  if (!S.keys) { S.items.clear(); S.folders.clear(); return false; } // locked meanwhile
  if (full) { S.items = fresh.items; S.folders = fresh.folders; }
  // a full sync replaced everything: what this page knew beyond it is gone
  S.revision = full ? d.revision : Math.max(S.revision, d.revision);
  return news;
}

// ownRevision takes note of a change this page made. S.revision says "all
// up to here is known", so it moves only when nothing lies in between: a
// change another device saved meanwhile has a lower number, and jumping
// over it would hide it for good. Otherwise the next poll fetches both.
function ownRevision(rev) {
  if (rev === S.revision + 1) S.revision = rev;
}

async function decryptItem(it) {
  const v = S.vaults.get(it.vault_id);
  let data = null;
  if (v && v.key) {
    try { data = tidyItem(await pz.openJSON(v.key, it.data, pz.AAD.item(it.vault_id, it.id))); } catch (e) { /* damaged */ }
  }
  return { id: it.id, vault_id: it.vault_id, revision: it.revision, created_at: it.created_at, updated_at: it.updated_at, deleted_at: it.deleted_at || null, data, key: v && v.key };
}

// ---- the newest key of each shared vault this browser saw

const seenKey = () => "pz-vault-keys:" + S.acct.email.toLowerCase();
function seenVaultKeys() {
  try { return JSON.parse(localStorage.getItem(seenKey())) || {}; } catch (e) { return {}; }
}
const keyHash = async (key) => pz.b64u(new Uint8Array(await crypto.subtle.digest("SHA-256", key))).slice(0, 22);

// olderKey tells whether a vault came with an earlier key than before, and
// remembers a newer one.
async function olderKey(id, version, key) {
  const seen = seenVaultKeys(), h = await keyHash(key);
  const state = vaultKeyState(seen[id], version, h);
  if (state === "new") {
    seen[id] = vaultKeySeen(seen[id], version, h);
    try { localStorage.setItem(seenKey(), JSON.stringify(seen)); } catch (e) { /* private window: not remembered */ }
  }
  return state === "old";
}

// olderBanner stands above a vault whose earlier key came back.
function olderBanner(id) {
  const v = S.vaults.get(id);
  if (!v || !v.older) return null;
  const b = button(t("Use it anyway"), { class: "secondary sm", onclick: async () => {
    if (!(await confirmBox(t("Did your administrator restore a backup of PassZit? Only then an earlier key is right. Otherwise somebody who knows the old key could read what you save from now on."), t("Use it anyway"), true))) return;
    const seen = seenVaultKeys();
    delete seen[id];
    try { localStorage.setItem(seenKey(), JSON.stringify(seen)); } catch (e) { /* not kept */ }
    try { await sync(0); render(); } catch (e) { toast(e.message, true); }
  } });
  return el("div", { class: "flash warn" }, icon("alert"), el("span", { text: t("This vault came back with an earlier key than this browser saw before, so it stays closed.") }), b);
}

function personalVault() {
  return S.personal;
}

async function saveItem(item, data) {
  const vaultID = item.vault_id || personalVault();
  const v = S.vaults.get(vaultID);
  if (!v || !v.key) throw new Error(t("This vault cannot be opened."));
  data = tieSources(data, vaultID);
  // opened with another key than the vault has now: it goes to nobody
  // who did not have it
  if (item.id && item.key !== v.key) throw new Error(t("This was changed on another device in the meantime. Reload and try again."));
  const id = item.id || item.newID || pz.uuid();
  const sealed = await pz.sealJSON(v.key, data, pz.AAD.item(vaultID, id));
  const res = await api("PUT", "/api/items/" + id, { vault_id: vaultID, data: sealed, revision: item.revision || 0, key_version: v.keyVersion });
  const now = new Date().toISOString();
  const saved = { id, vault_id: vaultID, revision: res.revision, created_at: item.created_at || now, updated_at: now, deleted_at: null, data, key: v.key };
  S.items.set(id, saved);
  ownRevision(res.revision);
  return saved;
}

// moveItem seals an item with the key of another vault and moves it there
// (its files go with it).
let unlinked = 0; // items that lost a link to credentials on the way
// movedText is what to say after a move.
function movedText(text) {
  const n = unlinked;
  unlinked = 0;
  return n ? text + " " + t("A link to other credentials did not come along: PassZit asks which ones to use.") : text;
}
const cameFrom = new Map(); // item id → the vault this page moved it out of
async function moveItem(item, toVault, data) {
  const v = S.vaults.get(toVault);
  if (!v || !v.key) throw new Error(t("This vault cannot be opened."));
  const fit = entering(data, toVault, item.vault_id, item.data, cameFrom);
  if (JSON.stringify(fit) !== JSON.stringify(data)) unlinked++;
  data = tieSources(fit, toVault);
  const sealed = await pz.sealJSON(v.key, data, pz.AAD.item(toVault, item.id));
  const res = await api("POST", "/api/items/" + item.id + "/move", { vault_id: toVault, data: sealed, revision: item.revision, key_version: v.keyVersion });
  cameFrom.set(item.id, item.vault_id);
  const saved = Object.assign({}, item, { vault_id: toVault, revision: res.revision, updated_at: new Date().toISOString(), data, key: v.key });
  S.items.set(item.id, saved);
  ownRevision(res.revision);
  return saved;
}

async function itemOp(id, op) {
  const path = "/api/items/" + id + (op === "purge" ? "" : "/" + op);
  const res = await api(op === "purge" ? "DELETE" : "POST", path);
  ownRevision(res.revision);
  const it = S.items.get(id);
  if (op === "purge") { S.items.delete(id); return; }
  if (it) it.deleted_at = op === "trash" ? new Date().toISOString() : null;
  // The server moves the item whatever its content is by now. Only when
  // nothing lies in between is the content here the current one; otherwise
  // it is fetched, and until then the old revision stays, so a save is
  // refused instead of overwriting another device's change.
  if (S.revision >= res.revision) { if (it) it.revision = res.revision; } else await sync(S.revision).catch(() => {});
}

// ---- folders inside a vault: items of type "folder" ({ name, parent }),
// sealed with the vault key like every item, so all members of the vault
// see them; an item names its folder in data.folder. Folders can be nested
// (a customer, then its sites).

function isFolder(it) { return !!(it && it.data && it.data.type === "folder"); }

function vaultFolders(vaultID) {
  return [...S.items.values()].filter((it) => isFolder(it) && !it.deleted_at && it.vault_id === vaultID);
}

// folderOf is the folder item an item is in (null: the top of its vault).
function folderOf(it) {
  const f = it && it.data && it.data.folder ? S.items.get(it.data.folder) : null;
  return f && isFolder(f) && !f.deleted_at && f.vault_id === it.vault_id ? f : null;
}

// folderPath is "Customer / Site" for a folder item (or "").
function folderPath(f) {
  const names = [], seen = new Set();
  for (let i = 0; f && i < 20 && !seen.has(f.id); i++) {
    seen.add(f.id);
    names.unshift(f.data.name || "?");
    f = folderOf({ vault_id: f.vault_id, data: { folder: f.data.parent } });
  }
  return names.join(" / ");
}

function byName(a, b) { return itemName(a).localeCompare(itemName(b), undefined, { sensitivity: "base" }); }

// FOLDER_KINDS are what a folder stands for; each shows its own icon.
const FOLDER_KINDS = [
  { key: "folder", label: "Folder", icon: "" },
  { key: "customer", label: "Customer", icon: "briefcase" },
  { key: "site", label: "Site", icon: "pin" },
  { key: "branch", label: "Branch office", icon: "building" },
  { key: "department", label: "Department", icon: "users" },
  { key: "datacenter", label: "Data center", icon: "server" },
  { key: "network", label: "Network", icon: "network" },
  { key: "project", label: "Project", icon: "flag" },
];

// folderIcon is the amber folder with the icon of its kind on it.
function folderIcon(f) { return "folder:" + folderKind(f).icon; }

function folderKind(f) { return FOLDER_KINDS.find((k) => k.key === (f && f.data && f.data.kind)) || FOLDER_KINDS[0]; }

// folderDialog asks for the name and the kind of a folder.
function folderDialog(title, name, kind) {
  return new Promise((resolve) => {
    const inp = el("input", { value: name, maxlength: 100, required: true });
    const kinds = el("div", { class: "fkinds", role: "radiogroup", "aria-label": t("Kind") }, ...FOLDER_KINDS.map((k) =>
      el("label", { class: "fkind" }, el("input", { type: "radio", name: "fkind", value: k.key, checked: k.key === kind }), icon("folder:" + k.icon), el("span", { text: t(k.label) }))));
    const f = el("form", { method: "dialog", class: "stack" }, el("h2", { text: title }), el("label", null, t("Name"), inp),
      el("div", null, el("label", { text: t("Kind") }), kinds),
      el("div", { class: "row end" }, button(t("Cancel"), { class: "ghost", onclick: () => { d.close(); } }), button(t("Save"), { type: "submit", class: "primary" })));
    const d = el("dialog", { class: "dlg" }, f);
    let result = null;
    f.addEventListener("submit", () => { result = { name: inp.value.trim(), kind: (kinds.querySelector("input:checked") || {}).value || "folder" }; });
    d.addEventListener("close", () => { d.remove(); resolve(result && result.name ? result : null); });
    document.body.append(d);
    d.showModal();
    inp.focus();
  });
}

// ---- which folders are open: all are closed until the user opens them. This
// browser remembers it for the account, after a lock and a sign-out too: only
// the random ids of the folders, no names. It never goes to the server.

const FOLDERS = "pz.folders:", MAX_OPEN = 2000;

function loadFolders() {
  let list = null;
  try { list = JSON.parse(localStorage.getItem(FOLDERS + S.acct.email.toLowerCase())); } catch (e) { /* none */ }
  S.open = new Set(Array.isArray(list) ? list.filter(isFileID).slice(-MAX_OPEN) : []);
}

function setFolders(open, ids) {
  for (const id of ids) { S.open.delete(id); if (open) S.open.add(id); }
  try { localStorage.setItem(FOLDERS + S.acct.email.toLowerCase(), JSON.stringify([...S.open].slice(-MAX_OPEN))); } catch (e) { /* only for this page */ }
}

// showFolder opens a folder and the ones above it, so that what was put into
// it can be seen.
function showFolder(id) {
  const ids = [];
  for (let f = S.items.get(id); f && f.data && !ids.includes(f.id); f = S.items.get(f.data.parent)) ids.push(f.id);
  if (ids.some((x) => !S.open.has(x))) setFolders(true, ids);
}

async function newVaultFolder(vaultID, parent) {
  // below a customer the usual next level is a site
  const up = parent ? S.items.get(parent) : null;
  const r = await folderDialog(t("New folder"), "", up && folderKind(up).key === "customer" ? "site" : "folder");
  if (!r) return;
  try {
    const f = await saveItem({ vault_id: vaultID }, { type: "folder", name: r.name, kind: r.kind, parent: parent || "" });
    showFolder(f.id);
    S.cwd = f.id;
    render();
  } catch (e) { toast(e.message, true); }
}

async function editVaultFolder(f) {
  const r = await folderDialog(t("Edit the folder"), f.data.name, folderKind(f).key);
  if (!r || (r.name === f.data.name && r.kind === folderKind(f).key)) return;
  try { await saveItem(f, Object.assign({}, f.data, { name: r.name, kind: r.kind })); render(); } catch (e) { toast(e.message, true); }
}

// deleteVaultFolder moves what the folder holds one level up and puts the
// folder into the trash.
async function deleteVaultFolder(f) {
  const inside = [...S.items.values()].filter((it) => !it.deleted_at && it.vault_id === f.vault_id && it.data &&
    (isFolder(it) ? it.data.parent === f.id : it.data.folder === f.id));
  const q = inside.length
    ? t("Delete the folder %s? The %d items and folders in it move to the folder above.", f.data.name, inside.length)
    : t("Delete the folder %s?", f.data.name);
  if (!(await confirmBox(q, t("Delete"), true))) return;
  try {
    const up = f.data.parent || "";
    for (const it of inside) {
      await saveItem(it, Object.assign({}, it.data, isFolder(it) ? { parent: up } : { folder: up }));
    }
    await itemOp(f.id, "trash");
    if (S.cwd === f.id) S.cwd = up;
    render();
  } catch (e) { toast(e.message, true); }
}

// migrateFolders moves the folders of earlier versions (one list per user)
// into the vaults: a folder per vault with the same name, and the items
// into it. Items of vaults this user may not change stay where they are.
let migrating = false;
async function migrateFolders() {
  if (migrating || !S.folders.size) return;
  migrating = true;
  try {
    for (const [fid, f] of [...S.folders.entries()]) {
      const items = [...S.items.values()].filter((it) => !it.deleted_at && it.data && !isFolder(it) && it.data.folder === fid);
      const vaults = new Set(items.map((it) => it.vault_id).filter((v) => canEditVault(v)));
      if (!items.length) vaults.add(personalVault());
      let left = items.length;
      for (const v of vaults) {
        const nf = await saveItem({ vault_id: v }, { type: "folder", name: f.name, parent: "" });
        for (const it of items.filter((x) => x.vault_id === v)) {
          await saveItem(it, Object.assign({}, it.data, { folder: nf.id }));
          left--;
        }
      }
      if (!left) {
        const res = await api("DELETE", "/api/folders/" + fid);
        ownRevision(res.revision);
        S.folders.delete(fid);
      }
    }
  } catch (e) {
    toast(e.message, true);
  } finally {
    migrating = false;
    render();
  }
}

// ---- rendering

function itemName(it) { return it.data ? it.data.name || t("(no name)") : t("(cannot be decrypted)"); }

// searching reports whether the list shows search or kind results (a flat
// list) instead of the vault's folder tree.
function searching() { return !!(S.q.trim() || S.kind || S.only); }

// showOnly shows just these items of a vault (what "Clean up" found).
function showOnly(vault, ids, title) {
  clearMarks();
  Object.assign(S, { view: "vault", vault, kind: "", q: "", cwd: "", selected: "", only: { ids: new Set(ids), title } });
  render();
}

function visibleItems() {
  const q = S.q.trim().toLowerCase();
  const everywhere = q && S.qAll;
  const out = [];
  for (const it of S.items.values()) {
    if (isFolder(it)) continue;
    const d = it.data;
    const trashed = !!it.deleted_at;
    if (S.view === "trash" ? !trashed : trashed) continue;
    if (S.view === "vault" && !everywhere && it.vault_id !== S.vault) continue;
    if (S.only && S.view === "vault" && !S.only.ids.has(it.id)) continue;
    if (d) {
      if (S.kind === "fav" ? !d.favorite : S.kind && !kindsOf(d).includes(S.kind)) continue;
      if (q && !searchText(d, useOnly(it)).includes(q)) continue;
    } else if (q || S.kind) continue; // what cannot be opened fits no search
    out.push(it);
  }
  return out.sort(byName);
}

function render() {
  if (!S.keys || holdRender()) return;
  vaultGrid(root, renderFilters(), renderList());
  syncDetails();
  syncEditor();
}

// The details of an item (fields, files, history, actions) open in a
// dialog over the list; they are built again on every render.
let detailDlg = null;
function syncDetails() {
  const it = S.showing ? S.items.get(S.selected) : null;
  if (!it) {
    S.showing = false;
    if (detailDlg) { const d = detailDlg; detailDlg = null; d.close(); }
    return;
  }
  if (!detailDlg) {
    const d = el("dialog", { class: "dlg wide vdetaildlg" });
    d.addEventListener("close", () => {
      d.remove();
      if (detailDlg !== d) return;
      detailDlg = null;
      if (S.showing) { S.showing = false; render(); }
    });
    document.body.append(d);
    d.showModal();
    detailDlg = d;
  }
  detailDlg.replaceChildren(el("div", { class: "row end" },
    el("button", { type: "button", class: "iconbtn", "aria-label": t("Close"), title: t("Close"), onclick: () => { S.showing = false; render(); } }, icon("x"))),
  el("div", { id: "vdetail" }, renderDetail()));
}

function showDetails(it) { S.selected = it.id; S.showing = true; render(); }

// ---- opening an item (double click): a website in a new tab, a device
// through the PassZit extension and the launcher, anything else shows
// its details

let extHere = false;
let extSignIns = false; // the extension opens the further sign-ins of an item (0.9.10)
let extCreds = false; // … with credentials from elsewhere, and keys among them (0.9.11)
const extWaits = new Map();
window.addEventListener("message", (e) => {
  if (e.source !== window || e.origin !== location.origin || !e.data) return;
  if (e.data.type === "pz-ext-here") { extHere = true; if (e.data.locks === true) extKnown(true); extSignIns = e.data.signIns === true; extCreds = e.data.creds === true; }
  const wait = e.data.sign ? e.data.id + "#" + e.data.sign : e.data.id;
  if (e.data.type === "pz-connect-result" && extWaits.has(wait)) {
    const done = extWaits.get(wait);
    extWaits.delete(wait);
    done(e.data);
  }
});
window.postMessage({ type: "pz-ext-ping" }, location.origin);

// connectItem opens a connection of an item: the one of its sign-in sign
// ("": the main one).
async function connectItem(it, sign, again) {
  let d = signInData(it.data, sign) || {};
  if (!extHere) {
    toast(t("To open connections from here, install the PassZit extension and the launcher (Launcher in the menu)."), true);
    return;
  }
  // an older extension knows the main sign-in only, and must not open the
  // device with that
  // (and 0.9.10 neither a key among several sign-ins nor credentials from
  // elsewhere)
  const newer = sourceOf(d) || (sign && hasKey(d));
  if (newer ? !extCreds : sign && !extSignIns) {
    toast(t("This sign-in needs the PassZit extension %s or later. Update the extension; until then copy the password from here.", newer ? "0.9.11" : "0.9.10"), true);
    return;
  }
  let use = "", creds = null;
  if (sourceOf(d)) {
    creds = await credentialsFor(it, sign, again);
    if (!creds) return;
    d = creds.view;
    use = creds.from.ref;
  }
  const wait = sign ? it.id + "#" + sign : it.id;
  // the extension asks the user in its own window first (up to two minutes)
  const r = await new Promise((resolve) => {
    extWaits.set(wait, resolve);
    window.postMessage(sign || use ? { type: "pz-connect-signin", id: it.id, sign, use } : { type: "pz-connect", id: it.id }, location.origin);
    setTimeout(() => { if (extWaits.delete(wait)) resolve({ ok: false, error: t("The PassZit extension does not answer. Is it unlocked?") }); }, 130000);
  });
  if (!r.ok) { toast(r.error || t("The connection could not be opened."), true); return; }
  // extension 0.9.7 and later answer onClipboard, 0.9.6 and older copy + value
  const what = r.onClipboard || r.copy;
  if (what) {
    // the extension puts the password on the clipboard itself (the page
    // never gets it from there); where it could not, this tab copies its own
    if (!r.copied) await copy(what === "password" ? (d.login && d.login.password) || "" : (d.ssh && d.ssh.passphrase) || "", true);
    toast(what === "password" ? t("The password is on the clipboard for the login prompt (cleared in %d seconds).", Math.max(r.clip || 30, 30)) : t("The key's passphrase is on the clipboard (cleared in %d seconds).", Math.max(r.clip || 30, 30)));
  } else {
    toast(t("Opening %s…", (d.connect || {}).host || itemName(it)));
  }
}

function openItem(it) {
  const d = it.data;
  if (!d || it.deleted_at) { showDetails(it); return; }
  const con = connectionsOf(d)[0], site = sitesOf(d)[0];
  if (con) { connectItem(it, con.id); return; }
  if (site) { window.open(site.href, "_blank", "noopener,noreferrer"); return; }
  showDetails(it);
}

// The editor (and the choice of a new item's kind) opens in a dialog over
// the vault; it is built again only when a new edit starts, so a render
// meanwhile keeps what was typed. Closing it ends the edit.
let editDlg = null;
function syncEditor() {
  if (!S.editing) {
    if (editDlg) { const d = editDlg; editDlg = null; d.close(); }
    return;
  }
  if (!editDlg) {
    const d = el("dialog", { class: "dlg wide veditdlg" });
    d.addEventListener("close", () => {
      d.remove();
      if (editDlg !== d) return;
      editDlg = null;
      if (S.editing) { S.editing = null; render(); }
    });
    document.body.append(d);
    d.showModal();
    editDlg = d;
  }
  if (editDlg.pzFor !== S.editing) {
    editDlg.pzFor = S.editing;
    editDlg.replaceChildren(S.editing.choose ? renderChooser() : renderEditor());
  }
}

function count(view, vaultID) {
  let n = 0;
  for (const it of S.items.values()) {
    if (isFolder(it)) continue;
    if (view === "trash") { if (it.deleted_at) n++; continue; }
    if (it.deleted_at) continue;
    if (view === "vault") { if (it.vault_id === vaultID) n++; continue; }
    n++;
  }
  return n;
}

function renderFilters() {
  const link = (view, label, ic, vaultID) => {
    const on = S.view === view && (view !== "vault" || S.vault === vaultID);
    return el("a", { href: "#", class: on ? "on" : "", title: label, onclick: (ev) => {
      ev.preventDefault(); clearMarks(); S.only = null; S.view = view; if (vaultID) S.vault = vaultID; S.kind = ""; S.cwd = ""; S.selected = ""; S.editing = null; render();
    } }, icon(ic), el("span", { text: label }), el("small", { text: String(count(view, vaultID)) }));
  };
  const nav = el("nav", { class: "vfilters", "aria-label": t("Filters") });
  // the personal vault, then the team vaults by name (a new one appears
  // among them)
  const vaultLink = (id, v) => {
    const a = link("vault", vaultLabel(id), v.kind === "personal" ? "a-vault" : "a-team", id);
    if (v.needsRotation && v.rights === "manage") a.append(el("span", { class: "dot warn", title: t("Needs a new key") }));
    dropPlace(a, () => ({ vault: id, folder: "", mark: a }));
    return a;
  };
  const all = [...S.vaults.entries()];
  for (const [id, v] of all.filter(([, x]) => x.kind === "personal")) nav.append(vaultLink(id, v));
  const canCreate = !S.acct.shared_admins_only || S.acct.role === "admin";
  const teams = all.filter(([, x]) => x.kind !== "personal").sort((a, b) => vaultLabel(a[0]).localeCompare(vaultLabel(b[0]), undefined, { sensitivity: "base" }));
  if (teams.length || canCreate) {
    nav.append(el("span", { class: "navlabel" }, t("Team vaults"), canCreate
      ? el("button", { type: "button", class: "iconbtn sm", title: t("New shared vault"), "aria-label": t("New shared vault"), onclick: createVault }, icon("plus")) : null));
  }
  for (const [id, v] of teams) nav.append(vaultLink(id, v));
  if (!teams.length && canCreate) nav.append(el("a", { href: "#", class: "muted", title: t("New shared vault"), onclick: (ev) => { ev.preventDefault(); createVault(); } }, icon("plus"), el("span", { text: t("New shared vault") })));
  nav.append(...[el("span", { class: "navlabel brk" }), link("trash", t("Trash"), "a-trash"),
    el("span", { class: "navlabel", text: t("Tools") }),
    el("a", { href: "#", title: t("Password health"), onclick: (ev) => { ev.preventDefault(); openHealth(); } }, icon("a-health"), el("span", { text: t("Password health") })),
    el("a", { href: "#", title: t("Access requests"), onclick: (ev) => { ev.preventDefault(); openRequests(""); } }, icon("a-requests"), el("span", { text: t("Access requests") }),
      S.requestsWaiting ? el("small", { class: "badge warn", title: t("Waiting for your decision"), text: String(S.requestsWaiting) }) : null),
    S.acct.no_sends ? null : el("a", { href: "#", title: t("Secret links"), onclick: (ev) => { ev.preventDefault(); openSends(""); } }, icon("a-link"), el("span", { text: t("Secret links") })),
    el("a", { href: "#", title: t("Clean up"), onclick: (ev) => { ev.preventDefault(); cleanUp(); } }, icon("a-clean"), el("span", { text: t("Clean up") })),
    el("a", { href: "#", title: t("Import"), onclick: (ev) => { ev.preventDefault(); openImport(); } }, icon("a-import"), el("span", { text: t("Import") })),
    S.acct.no_export ? null : el("a", { href: "#", title: t("Export"), onclick: (ev) => { ev.preventDefault(); openExport(); } }, icon("a-export"), el("span", { text: t("Export") }))].filter(Boolean));
  return nav;
}

// prompt1 asks for one line of text in a dialog.
function prompt1(title, label, value) {
  return new Promise((resolve) => {
    const inp = el("input", { value, maxlength: 100, required: true });
    const f = el("form", { method: "dialog", class: "stack" }, el("h2", { text: title }), el("label", null, label, inp),
      el("div", { class: "row end" }, button(t("Cancel"), { class: "ghost", onclick: () => { d.close(); } }), button(t("Save"), { type: "submit", class: "primary" })));
    const d = el("dialog", { class: "dlg" }, f);
    let result = null;
    f.addEventListener("submit", () => { result = inp.value.trim(); });
    d.addEventListener("close", () => { d.remove(); resolve(result); });
    document.body.append(d);
    d.showModal();
    inp.focus();
  });
}

function renderList() {
  const search = el("input", { type: "search", value: S.q, placeholder: S.qAll ? t("Search all vaults") : t("Search the vault"), "aria-label": t("Search the vault"), class: "vsearch" });
  const refresh = () => {
    const list = document.getElementById("vlist-items");
    if (list) list.replaceChildren(...listRows());
    refreshMarks();
  };
  search.addEventListener("input", () => { S.q = search.value; refresh(); });
  const scope = el("button", { type: "button", class: "iconbtn sm" + (S.qAll ? " on" : ""), "aria-pressed": String(!!S.qAll),
    title: t("Search all vaults"), "aria-label": t("Search all vaults"), onclick: () => {
      S.qAll = !S.qAll;
      scope.classList.toggle("on", S.qAll);
      scope.setAttribute("aria-pressed", String(S.qAll));
      search.placeholder = S.qAll ? t("Search all vaults") : t("Search the vault");
      refresh();
    } }, icon("layers"));
  const head = el("div", { class: "vlist-head" }, el("div", { class: "searchfield" }, icon("search"), search, S.view === "vault" ? scope : null));
  const editable = S.view === "vault" && canEditVault(S.vault);
  if (editable) head.append(button(t("New item"), { class: "primary", icon: "plus", onclick: () => startEdit(null) }));
  const title = S.view === "trash" ? t("Trash") : S.view === "vault" ? vaultLabel(S.vault) : t("All items");
  const tools = el("div", { class: "vlist-title" }, el("h2", { text: title }));
  const actions = el("span", { class: "row" });
  if (editable) actions.append(button("", { class: "ghost sm", icon: "folder:plus", aria: t("New folder"), title: t("New folder"), onclick: () => newVaultFolder(S.vault, S.cwd) }));
  if (S.view === "vault" && (S.vaults.get(S.vault) || {}).kind === "shared") {
    const v = S.vaults.get(S.vault);
    actions.append(...[el("small", { class: "muted", text: rightsText(v.rights) }),
      v.rights !== "manage" ? button("", { class: "ghost sm", icon: "key", aria: t("Ask for more rights"), title: t("Ask for more rights"), onclick: () => openRequests(S.vault) }) : null,
      button("", { class: "ghost sm", icon: "sliders", aria: t("Members and settings"), title: t("Members and settings"), onclick: () => openVaultDialog(S.vault) })].filter(Boolean));
  }
  const all = S.view === "vault" ? vaultFolders(S.vault).map((f) => f.id) : [];
  if (all.length) {
    const any = all.some((id) => S.open.has(id)), what = any ? t("Close all folders") : t("Open all folders");
    actions.append(button("", { class: "ghost sm foldall", icon: any ? "foldin" : "foldout", aria: what, title: what, onclick: () => { setFolders(!any, all); render(); } }));
  }
  if (S.view === "trash" || editable) {
    actions.append(button(t("Select"), { class: "sm " + (isPicking() ? "primary" : "ghost"), icon: "checks", title: t("Select several items"), onclick: () => pick(!isPicking()) }));
    actions.lastChild.setAttribute("aria-pressed", String(isPicking()));
  }
  tools.append(actions);
  if (S.view === "trash") tools.append(el("small", { class: "muted", text: t("Items in the trash are deleted after %d days.", S.acct.trash_days || 30) }));
  const banner = S.view === "vault" ? olderBanner(S.vault) || rotateBanner(S.vault) : null;
  const ul = el("ul", { class: "vitems", id: "vlist-items" }, ...listRows());
  // dropped on a folder or on an item in it: into that folder; anywhere
  // else in the list: to the top of the vault. A search result shows no
  // places, so nothing can be dropped there.
  dropPlace(ul, (ev) => {
    if (S.view !== "vault" || searching()) return null;
    const li = ev.target.closest ? ev.target.closest("li[data-in]") : null;
    const folder = li ? li.dataset.in : "";
    const row = folder ? [...ul.children].find((x) => x.dataset.folder === folder) : null;
    return { vault: S.vault, folder, mark: row || ul };
  });
  if (S.view === "vault") dropPlace(tools, () => ({ vault: S.vault, folder: "", mark: tools }));
  const only = S.only && S.view === "vault" ? el("div", { class: "vonly" }, icon("filter"), el("span", { text: t("Shown: %s", S.only.title) }), button(t("Show everything"), { class: "ghost sm", icon: "x", onclick: () => { S.only = null; clearMarks(); render(); } })) : null;
  return el("section", { class: "vlist panel" }, head, tools, banner, S.view === "trash" ? null : kindBar(), only, ...markBar(), ul);
}

// kindOf is the kind that gives an item its icon.
function kindOf(d) { return kindsOf(d)[0] || ""; }

// kindBar shows what the vault holds: one chip per kind with its count; a
// chip shows only that kind.
function kindBar() {
  const counts = new Map();
  let all = 0, fav = 0;
  for (const it of S.items.values()) {
    if (it.deleted_at || !it.data || isFolder(it)) continue;
    if (S.view === "vault" && it.vault_id !== S.vault) continue;
    all++;
    if (it.data.favorite) fav++;
    for (const k of kindsOf(it.data)) counts.set(k, (counts.get(k) || 0) + 1);
  }
  const PLURAL = { web: t("Websites"), cred: t("Credentials"), rdp: "RDP", ssh: "SSH", winscp: "WinSCP", winbox: "WinBox", vnc: "VNC", telnet: "Telnet", sshkey: t("SSH keys"), note: t("Secure notes"), card: t("Cards"), identity: t("Identities") };
  const chip = (key, label, ic, n) => el("button", { type: "button", class: "kchip" + (S.kind === key ? " on" : ""), "aria-pressed": String(S.kind === key), dataset: { kind: key },
    onclick: () => { clearMarks(); S.kind = S.kind === key && key ? "" : key; S.selected = ""; S.editing = null; render(); } },
    ic ? icon(ic) : null, el("span", { text: label }), el("small", { text: String(n) }));
  const bar = el("div", { class: "kindbar", role: "toolbar", "aria-label": t("Kinds of items") }, chip("", t("All"), "", all));
  if (fav) bar.append(chip("fav", t("Favorites"), "star", fav));
  for (const k of KINDS.map((x) => x.key)) if (counts.get(k)) bar.append(chip(k, PLURAL[k], kindIcon(k), counts.get(k)));
  return bar;
}

// tagsOf are the tags beside the name: everything the item holds. Of many
// kinds the first ones are shown, the others are named in the last tag.
function tagsOf(d) {
  const kinds = kindsOf(d), SHOW = 4;
  if (kinds.length <= SHOW) return kinds.map(kindTag);
  const rest = kinds.slice(SHOW - 1);
  return [...kinds.slice(0, SHOW - 1).map(kindTag), el("span", { class: "vtag more", title: rest.map((k) => kindTag(k).textContent).join(", "), text: "+" + rest.length })];
}

// itemRow is the line of an item. One that cannot be drawn (its content is
// written by others) does not take the list with it.
function itemRow(it, depth, extra) {
  try { return drawRow(it, depth, extra); } catch (e) { return drawRow(Object.assign({}, it, { data: null }), depth, extra); }
}

function drawRow(it, depth, extra) {
  const d = it.data || {};
  const kind = kindOf(d);
  const sub = [subtitle(d), extra].filter(Boolean).join(" · ");
  const rowBtn = (ic, label, fn, menu) => {
    const b = el("button", { type: "button", class: "iconbtn sm", title: label, "aria-label": label,
      onclick: (ev) => { ev.preventDefault(); ev.stopPropagation(); fn(ev.currentTarget); }, ondblclick: (ev) => ev.stopPropagation() }, icon(ic));
    if (menu) { b.setAttribute("aria-haspopup", "menu"); b.setAttribute("aria-expanded", "false"); }
    return b;
  };
  const acts = el("span", { class: "vacts" });
  if (it.data && !it.deleted_at) {
    // its connections: one button for each program
    const cons = connectionsOf(d);
    for (const tool of new Set(cons.map((s) => s.data.connect.tool))) {
      const of = cons.filter((s) => s.data.connect.tool === tool), label = t("Connect with %s", toolName(tool));
      const b = rowBtn(kindIcon(tool), label, of.length === 1 ? () => connectItem(it, of[0].id) : (btn) => popMenu(btn, label, choices(of, (s) => connectItem(it, s.id))), of.length > 1);
      if (of.length > 1) b.append(el("small", { text: String(of.length) }));
      acts.append(b);
    }
    // its websites, also of a device: one opens at once, several are listed
    const sites = sitesOf(d);
    if (sites.length === 1) acts.append(rowBtn(kindIcon("web"), t("Open the website"), () => window.open(sites[0].href, "_blank", "noopener,noreferrer")));
    else if (sites.length) {
      const users = new Set(sites.map((x) => x.user)).size > 1;
      const b = rowBtn(kindIcon("web"), t("Open one of %d websites", sites.length), (btn) => popMenu(btn, t("Open the website"), sites.map((x) => ({ href: x.href, text: x.text, sub: users ? x.user : "" }))), true);
      b.append(el("small", { text: String(sites.length) }));
      acts.append(b);
    }
    // a secret of an item with several sign-ins: which one is asked
    const all = signIns(d).filter((s) => s.data.login);
    const copyBtn = (ic, label, key, done) => {
      const of = all.filter((s) => s.data.login[key] || (key === "totp" ? codeFrom(it, s) : sourceOf(s.data)));
      if (!of.length) return;
      const one = of.length === 1 || (!of.some((s) => sourceOf(s.data)) && new Set(of.map((s) => s.data.login[key])).size === 1);
      acts.append(rowBtn(ic, label, one ? () => done(of[0]) : (btn) => popMenu(btn, label, choices(of, done)), !one));
    };
    copyBtn("a-user", t("Copy the user name"), "username", (s) => copyOf(it, s.id, "username"));
    copyBtn("a-key", t("Copy the password"), "password", (s) => copyOf(it, s.id, "password"));
    copyBtn("a-code", t("Copy the one-time code"), "totp", (s) => copyCode(it, s.id));
    if (canEditItem(it)) acts.append(rowBtn("a-edit", t("Edit"), () => { S.selected = it.id; startEdit(it); }));
  }
  acts.append(rowBtn("a-more", t("Details"), () => showDetails(it)));
  const a = el("a", { href: "#", class: it.id === S.selected ? "on" : "", title: t("Double-click to open"),
    onclick: (ev) => {
      ev.preventDefault();
      if (ev.target.closest(".vbox")) return;
      if (clickItem(ev, it.id)) return;
      // select without rebuilding the list, so a double click stays on this row
      S.selected = it.id; S.cwd = d.folder || "";
      for (const x of document.querySelectorAll("#vlist-items a.on")) x.classList.remove("on");
      ev.currentTarget.classList.add("on");
    },
    ondblclick: (ev) => { ev.preventDefault(); if (!ev.ctrlKey && !ev.metaKey && !ev.shiftKey && !isPicking()) openItem(it); },
    onkeydown: (ev) => {
      if (ev.target !== ev.currentTarget) return; // a button of the row
      if (ev.key === "Enter") { ev.preventDefault(); openItem(it); }
      if (ev.key === " ") { ev.preventDefault(); clickItem({ ctrlKey: true }, it.id); }
    } },
    itemBox(it), avatar(it, ""),
    el("span", { class: "vname" }, el("span", { class: "vtitle" }, el("b", { text: itemName(it), title: itemName(it) }), ...tagsOf(d),
      d.favorite ? el("span", { class: "vfav", title: t("Favorite") }, icon("star")) : null), el("small", { text: sub })),
    acts);
  if (depth) a.style.setProperty("--depth", String(depth));
  dragItem(a, it, kindIcon(kind));
  const inside = folderOf(it);
  return el("li", { dataset: { item: it.id, in: inside ? inside.id : "" } }, a);
}

function listRows() {
  const items = visibleItems();
  // search, a kind or the trash: a flat list that says where each item is
  if (S.view !== "vault" || searching()) {
    if (!items.length) return [el("li", { class: "empty" }, S.q ? t("Nothing found.") : S.view === "trash" ? t("The trash is empty.") : t("Nothing found."))];
    return items.map((it) => {
      const f = folderOf(it);
      const where = [S.qAll || S.view !== "vault" ? vaultLabel(it.vault_id) : "", f ? folderPath(f) : ""].filter(Boolean).join(" / ");
      return itemRow(it, 0, where);
    });
  }
  // the vault as a tree: folders (closed ones keep their contents hidden),
  // then the items at each level
  const folders = vaultFolders(S.vault);
  if (!items.length && !folders.length) return [el("li", { class: "empty" }, t("No items yet. Add your first login with New item."))];
  const ids = new Set(folders.map((f) => f.id));
  const kids = new Map(), inside = new Map();
  // two members who move folders into each other at the same time make a
  // circle: its folders are shown at the top, where they can be moved again
  const parentOf = new Map(folders.map((f) => [f.id, f.data.parent]));
  const inCircle = (id) => {
    const seen = new Set();
    for (let p = parentOf.get(id); ids.has(p) && !seen.has(p); p = parentOf.get(p)) {
      if (p === id) return true;
      seen.add(p);
    }
    return false;
  };
  for (const f of folders) {
    const p = ids.has(f.data.parent) && !inCircle(f.id) ? f.data.parent : "";
    if (!kids.has(p)) kids.set(p, []);
    kids.get(p).push(f);
  }
  for (const it of items) {
    const p = it.data && ids.has(it.data.folder) ? it.data.folder : "";
    if (!inside.has(p)) inside.set(p, []);
    inside.get(p).push(it);
  }
  const total = (fid, seen) => {
    if (seen.has(fid)) return 0;
    seen.add(fid);
    return (inside.get(fid) || []).length + (kids.get(fid) || []).reduce((n, f) => n + total(f.id, seen), 0);
  };
  const editable = canEditVault(S.vault);
  const out = [];
  const walk = (parent, depth, seen) => {
    for (const f of (kids.get(parent) || []).sort(byName)) {
      if (seen.has(f.id)) continue;
      seen.add(f.id);
      const closed = !S.open.has(f.id);
      const open = () => {
        if (S.cwd === f.id || closed) setFolders(closed, [f.id]);
        S.cwd = f.id;
        render();
      };
      // not a <button>: Firefox does not drag those
      const btn = el("div", { role: "button", tabindex: "0", class: "vfolder" + (S.cwd === f.id ? " on" : ""), "aria-expanded": String(!closed), onclick: open,
        onkeydown: (ev) => { if (ev.key === "Enter" || ev.key === " ") { ev.preventDefault(); open(); } } }, icon(closed ? "chevr" : "chevd"), el("span", { class: "vicon", title: t(folderKind(f).label) }, icon(folderIcon(f))), el("span", { class: "vfname", text: f.data.name || "?" }), el("small", { text: String(total(f.id, new Set())) }));
      // beside the button, not in it: screen readers do not look into one
      const box = folderBox(f);
      if (box) { box.style.setProperty("--depth", String(depth)); btn.classList.add("boxed"); } else if (depth) btn.style.setProperty("--depth", String(depth));
      dragFolder(btn, f, folderIcon(f));
      const acts = editable ? el("span", { class: "vfacts" },
        button("", { class: "ghost sm", icon: "folder:plus", aria: t("New folder in %s", f.data.name), title: t("New folder in %s", f.data.name), onclick: () => newVaultFolder(S.vault, f.id) }),
        button("", { class: "ghost sm", icon: "folder:move", aria: t("Move the folder"), title: t("Move the folder"), onclick: () => moveDialog({ items: [], folder: f.id }) }),
        button("", { class: "ghost sm", icon: "a-edit", aria: t("Edit the folder"), title: t("Edit the folder"), onclick: () => editVaultFolder(f) }),
        button("", { class: "ghost sm", icon: "a-trash", aria: t("Delete the folder"), title: t("Delete the folder"), onclick: () => deleteVaultFolder(f) })) : null;
      out.push(el("li", { class: "vgroup", dataset: { folder: f.id, in: f.id } }, box, btn, acts));
      if (!closed) walk(f.id, depth + 1, seen);
    }
    for (const it of inside.get(parent) || []) out.push(itemRow(it, depth, ""));
  };
  walk("", 0, new Set());
  return out;
}

// subtitle is the second line of an item in the list.
function subtitle(d) {
  if (d.type === "login") return usersOf(d).join(", ") || signIns(d).map((s) => s.data.label).filter(Boolean).join(", ") || (connectionsOf(d)[0] || { data: { connect: {} } }).data.connect.host || hostOf((sitesOf(d)[0] || {}).text);
  if (d.type === "card" && d.card) return [d.card.brand, d.card.number ? "•••• " + d.card.number.replace(/\D/g, "").slice(-4) : ""].filter(Boolean).join(" ");
  if (d.type === "identity" && d.identity) return [d.identity.first, d.identity.last].filter(Boolean).join(" ") || d.identity.email || "";
  if (d.type === "sshkey" && d.ssh) return (d.ssh.fingerprint || "").slice(0, 24);
  return t(TYPES[d.type] ? TYPES[d.type].label : "Item");
}

function avatar(it, cls) {
  const d = it.data || {}, k = kindOf(d);
  return el("span", { class: "vicon" + (cls ? " " + cls : ""), dataset: { type: d.type || "", kind: k } }, icon(isFolder(it) ? folderIcon(it) : kindIcon(k)));
}

// webAddress is a website of an item as a full address: "nas:8443" is a host
// with a port, no scheme.
function webAddress(u) { return /^[a-z][a-z0-9+.-]*:(?!\d+(?:[/?#]|$))/i.test(u) ? u : "https://" + u; }

function hostOf(u) {
  if (!u) return "";
  try { return new URL(webAddress(u)).host || u; } catch (e) { return u; }
}

function safeHref(u) {
  if (!u) return null;
  try {
    const p = new URL(webAddress(u));
    return p.protocol === "https:" || p.protocol === "http:" ? p.href : null;
  } catch (e) { return null; }
}

// ---- detail

let noShow = false; // "use" rights: secrets may be copied or filled, not shown

function renderDetail() {
  const it = S.items.get(S.selected);
  noShow = !!it && useOnly(it);
  curItem = it || null;
  if (!it) {
    return el("div", { class: "empty" }, icon("lock"), el("p", { text: t("Choose an item, or add a new one.") }),
      el("p", { class: "small muted", text: t("%d items · encrypted in your browser", count("all")) }));
  }
  const d = it.data;
  const back = button(t("Back"), { class: "ghost sm vback", icon: "back", onclick: () => { S.selected = ""; render(); } });
  if (!d) {
    return el("div", null, back, el("div", { class: "flash err" }, icon("alert"), el("span", { text: t("This item cannot be decrypted. It may be damaged.") })),
      itemActions(it));
  }
  const rows = [];
  const signs = d.type === "login" ? signIns(d) : [], many = signs.length > 1;
  if (many) rows.push(...signs.map((s) => signInBlock(it, s)));
  else if (signs.length) rows.push(...(sourceOf(signs[0].data) ? [sourceField(it, signs[0])] : []), ...signInFields(signs[0].data));
  if (d.type === "card" && d.card) {
    const c = d.card;
    if (c.holder) rows.push(field(t("Cardholder"), c.holder, { copy: true }));
    if (c.number) rows.push(field(t("Card number"), c.number, { copy: true, secret: true, mono: true }));
    if (c.expMonth || c.expYear) rows.push(field(t("Valid until"), (c.expMonth || "??") + "/" + (c.expYear || "????"), { copy: true }));
    if (c.code) rows.push(field(t("Security code"), c.code, { copy: true, secret: true, mono: true }));
  }
  if (d.type === "identity" && d.identity) {
    const p = d.identity;
    const nameLine = [p.title, p.first, p.middle, p.last].filter(Boolean).join(" ");
    if (nameLine) rows.push(field(t("Name"), nameLine, { copy: true }));
    for (const [k, label] of [["company", t("Company")], ["email", t("E-mail address")], ["phone", t("Phone")], ["username", t("User name")]]) if (p[k]) rows.push(field(label, p[k], { copy: true }));
    const addr = [p.address1, p.address2, [p.postal, p.city].filter(Boolean).join(" "), p.state, p.country].filter(Boolean).join("\n");
    if (addr) rows.push(el("div", { class: "vfield" }, el("label", { text: t("Address") }), el("pre", { class: "vnotes", text: addr })));
  }
  if (d.type === "sshkey" && d.ssh) rows.push(...keyFields(d.ssh));
  for (const f of d.fields || []) rows.push(field(f.name || t("Field"), f.value, { copy: true, secret: f.hidden }));
  // a passkey the browser extension saved (its private key stays hidden)
  if (d.passkey) rows.push(field(t("Passkey"), [d.passkey.userName, d.passkey.rpId].filter(Boolean).join(" · ") + (d.passkey.created ? " · " + t("Created %s", fmtDate(d.passkey.created)) : ""), { copy: false }));
  for (const s of many ? [] : connectionsOf(d)) {
    const c = s.data.connect;
    rows.push(field(t("Remote connection"), (toolName(c.tool)) + " · " + (c.user ? c.user + "@" : "") + c.host + (c.port ? ":" + c.port : ""), { copy: false }));
  }
  if (d.notes) rows.push(el("div", { class: "vfield" }, el("label", { text: t("Notes") }), noShow ? el("p", { class: "small muted", text: t("Hidden: you may use this item, not read it.") }) : el("pre", { class: "vnotes", text: d.notes })));
  rows.push(docField(it, noShow));
  const folder = folderOf(it);
  const meta = el("p", { class: "small muted" },
    t("Changed %s", fmtDate(it.updated_at)), " · ", t("Created %s", fmtDate(it.created_at)),
    many ? "" : changedText(((signs[0] || {}).data || d)));
  const hist = signs.length === 1 ? historyBlock(it, signs[0]) : null;
  return el("div", { class: "vview" }, back,
    el("div", { class: "vview-head" },
      avatar(it, "lg"),
      el("div", null, el("h2", { text: itemName(it) }), el("small", { class: "muted" }, kindsOf(d).length > 1 ? el("span", { class: "vtags" }, ...kindsOf(d).map(kindTag)) : t((KINDS.find((k) => k.key === kindOf(d)) || TYPES[d.type] || { label: "Item" }).label), folder ? " · " + folderPath(folder) : "",
        (S.vaults.get(it.vault_id) || {}).kind === "shared" ? " · " + vaultLabel(it.vault_id) : "")),
      it.deleted_at || !canEditItem(it) ? null : el("button", { type: "button", class: "iconbtn" + (d.favorite ? " fav-on" : ""), title: t("Favorite"), "aria-pressed": d.favorite ? "true" : "false", onclick: () => toggleFav(it) }, icon("star"))),
    it.deleted_at ? el("div", { class: "flash warn" }, icon("trash"), el("span", { text: t("In the trash since %s.", fmtDate(it.deleted_at)) })) : null,
    ...rows, noShow ? null : attachmentsBlock(it), hist, accessLog(it), meta, itemActions(it));
}

function keyFields(k) {
  const rows = [];
  if (k.publicKey) rows.push(field(t("Public key"), k.publicKey, { copy: true, mono: true }));
  if (k.fingerprint) rows.push(field(t("Fingerprint"), k.fingerprint, { copy: true, mono: true }));
  if (k.privateKey) rows.push(field(t("Private key"), k.privateKey, { copy: true, secret: true, mono: true }));
  if (k.passphrase) rows.push(field(t("Passphrase of the key"), k.passphrase, { copy: true, secret: true }));
  return rows;
}

// copyOf copies the user name or password of a sign-in; for one that holds
// none, those the user takes for it.
async function copyOf(it, sign, what) {
  const c = await credentialsFor(it, sign);
  if (!c) return;
  const v = c.view.login || {};
  if (!v[what]) { toast(what === "password" ? t("These credentials have no password.") : t("These credentials have no user name."), true); return; }
  if (what === "password") { reportUse(it, "copy"); if (c.from) reportUse(c.from.it, "copy"); }
  copy(v[what], what === "password");
}

let anyCode = null;
// codeFrom tells whether the credentials a sign-in takes from elsewhere come
// with an authenticator key, as far as that is known before a question.
function codeFrom(it, s) {
  const src = sourceOf(s.data);
  if (!src) return false;
  const has = (d) => !!(d.login && d.login.totp) && !(d.ssh && d.ssh.privateKey);
  const f = usedBy(it, s.id, s.data);
  if (f) return has(f.data);
  // not chosen yet: any of the own entries may be the one
  if (src.kind !== "personal") return false;
  if (anyCode === null) {
    anyCode = [...S.items.values()].some((x) => x.data && !x.deleted_at && x.data.type === "login" && signIns(x.data).some((y) => has(y.data)));
    setTimeout(() => { anyCode = null; }, 0); // (once for all rows drawn together)
  }
  return anyCode;
}

// copyCode copies the current one-time code of a sign-in.
async function copyCode(it, sign) {
  const c = await credentialsFor(it, sign);
  if (!c) return;
  const key = (c.view.login || {}).totp;
  if (!key) { toast(t("These credentials have no authenticator key."), true); return; }
  let cfg = null;
  try { cfg = totpParse(key); } catch (e) { /* below */ }
  if (!cfg) { toast(t("Invalid authenticator key"), true); return; }
  const now = await totpCode(cfg);
  reportUse(it, "copy");
  if (c.from) reportUse(c.from.it, "copy");
  if (await copy(now.value, false, true)) toast(t("The code is copied. It is valid for %d more seconds.", now.remaining));
}

// sourceField says where the credentials of a sign-in come from and which
// ones the user took.
function sourceField(it, s) {
  const mine = using(it, s.id, s.data), src = sourceOf(s.data);
  const linked = src.kind === "item" ? S.items.get(src.item) : null;
  return el("div", { class: "vfield" }, el("label", { text: t("Credentials") }),
    el("div", { class: "vline" }, el("span", { class: "vvalue" }, sourceText(s.data), mine && mine !== sourceText(s.data) ? el("small", { class: "muted", text: " · " + t("you use %s", mine) }) : null),
      it.deleted_at ? null : el("span", { class: "vtools" },
        el("button", { type: "button", class: "iconbtn sm", title: t("Copy the user name"), "aria-label": t("Copy the user name"), onclick: () => copyOf(it, s.id, "username") }, icon("user")),
        el("button", { type: "button", class: "iconbtn sm", title: t("Copy the password"), "aria-label": t("Copy the password"), onclick: () => copyOf(it, s.id, "password") }, icon("copy")),
        codeFrom(it, s) ? el("button", { type: "button", class: "iconbtn sm", title: t("Copy the one-time code"), "aria-label": t("Copy the one-time code"), onclick: () => copyCode(it, s.id) }, icon("clock")) : null,
        linked && linked.data && !linked.deleted_at ? el("button", { type: "button", class: "iconbtn sm", title: t("Open these credentials"), "aria-label": t("Open these credentials"), onclick: () => showDetails(linked) }, icon("external")) : null,
        button(t("Use others…"), { class: "ghost sm", onclick: async () => { if (await credentialsFor(it, s.id, true)) render(); } }))));
}

// signInFields are the rows of one sign-in: user name, password, websites
// and one-time code.
function signInFields(v) {
  const l = v.login || {}, rows = [];
  if (l.username) rows.push(field(t("User name"), l.username, { copy: true }));
  if (l.password) rows.push(field(t("Password"), l.password, { copy: true, secret: true, mono: true }));
  for (const u of l.urls || []) rows.push(urlField(u));
  if (l.totp) rows.push(totpField(l.totp, l.username));
  return rows;
}

// signInBlock is one of several sign-ins of an item in its details.
function signInBlock(it, s) {
  const v = s.data, c = v.connect && v.connect.tool ? v.connect : null;
  const l = v.login || {}, href = safeHref((l.urls || []).find((u) => safeHref(u)));
  const head = el("div", { class: "row vsignhead" }, el("span", { class: "row vtags" }, ...signInTags(v)), el("b", { text: signInName(v) }));
  if (!it.deleted_at) {
    if (c) head.append(button(t("Connect with %s", toolName(c.tool)), { class: "secondary sm", icon: toolIcon(c.tool), onclick: () => connectItem(it, s.id) }));
    if (href) head.append(button(t("Open the website"), { class: "secondary sm", icon: "globe", onclick: () => window.open(href, "_blank", "noopener,noreferrer") }));
  }
  const changed = changedText(v).replace(/^ · /, "");
  return el("section", { class: "vsign", "aria-label": signInName(v) }, head,
    c ? field(t("Address"), c.host + (c.port ? ":" + c.port : ""), { copy: true }) : null, sourceOf(v) ? sourceField(it, s) : null, ...signInFields(v), ...(hasKey(v) ? keyFields(v.ssh) : []), historyBlock(it, s),
    changed ? el("small", { class: "muted", text: changed }) : null);
}

function changedText(v) {
  return v.passwordChanged ? " · " + t("Password changed %s", fmtDate(v.passwordChanged)) + (v.passwordChangedBy ? " " + t("by %s", v.passwordChangedBy) : "") : "";
}

// historyBlock lists the former passwords of a sign-in.
function historyBlock(it, s) {
  const list = s.data.history || [];
  if (noShow || !list.length) return null;
  return el("details", { class: "vhist" }, el("summary", { text: t("Password history (%d)", list.length) }),
    el("ul", null, ...list.slice().reverse().map((h) => el("li", null, el("code", { class: "mono", text: "••••••••" }),
      el("small", { class: "muted", text: " " + t("until %s", fmtDate(h.changed)) + (h.by ? " · " + t("changed by %s", h.by) : "") + " " }),
      button("", { class: "ghost sm", icon: "eye", aria: t("Show"), onclick: (ev) => {
        const c = ev.currentTarget.parentElement.querySelector("code");
        if (c.textContent === "••••••••") reportUse(it, "show");
        c.textContent = c.textContent === "••••••••" ? h.password : "••••••••";
      } }),
      button("", { class: "ghost sm", icon: "copy", aria: t("Copy"), onclick: () => { reportUse(it, "copy"); copy(h.password, true); } }),
      !it.deleted_at && canEditItem(it) ? button("", { class: "ghost sm", icon: "restore", aria: t("Restore"), title: t("Make it the current password again"), onclick: () => restorePassword(it, s.id, h) }) : null))));
}

function itemActions(it) {
  const signs = it.data && it.data.type === "login" ? signIns(it.data) : [];
  // of several sign-ins one goes out, or all when the user says so
  const send = !it.deleted_at && it.data && !useOnly(it) && !S.acct.no_sends
    ? button(t("Send a copy"), { class: "ghost", icon: "link", onclick: (ev) => {
      const out = (d) => { reportUse(it, "copy"); openSends(itemText(d)); };
      if (signs.length < 2) { out(it.data); return; }
      popMenu(ev.currentTarget, t("Send a copy"), [...choices(signs, (s) => out(Object.assign({}, s.data, { logins: undefined }))), { text: t("All sign-ins"), onclick: () => out(it.data) }]);
    } }) : null;
  // a copy shows everything in the editor: not of items that are only used
  const dup = !it.deleted_at && it.data && !useOnly(it) && (canEditItem(it) || personalVault())
    ? button(t("Duplicate"), { class: "ghost", icon: "copy", onclick: () => { reportUse(it, "copy"); startCopy(it); } }) : null;
  if (!canEditItem(it)) return send || dup ? el("div", { class: "row vactions" }, dup, send) : null;
  if (it.deleted_at) {
    return el("div", { class: "row vactions" },
      button(t("Restore"), { class: "primary", icon: "restore", onclick: () => act(it, "restore", t("Restored.")) }),
      button(t("Delete forever"), { class: "danger", icon: "trash", onclick: async () => {
        if (await confirmBox(t("Delete %s for good? This cannot be undone.", itemName(it)), t("Delete forever"), true)) act(it, "purge", t("Deleted."));
      } }));
  }
  return el("div", { class: "row vactions" },
    it.data ? button(t("Edit"), { class: "primary", icon: "edit", onclick: () => startEdit(it) }) : null,
    dup,
    it.data ? button(t("Move to…"), { class: "ghost", icon: "move", onclick: () => moveDialog({ items: [it.id] }) }) : null,
    send,
    button(t("Move to the trash"), { class: "ghost", icon: "trash", onclick: async () => {
      const used = linkedBy(new Set([it.id]));
      if (used.length && !(await confirmBox(t("%d other items take their credentials from these: %s", used.length, used.slice(0, 5).map(itemName).join(", ") + (used.length > 5 ? " …" : "")), t("Move to the trash"), true))) return;
      act(it, "trash", t("Moved to the trash."));
    } }));
}

async function act(it, op, msg) {
  try {
    await itemOp(it.id, op);
    if (op === "purge" || op === "trash" || op === "restore") S.selected = "";
    toast(msg);
    render();
  } catch (e) { toast(e.message, true); }
}

// historyCount: how many former passwords an item keeps (the vault policy).
function historyCount() { return Math.max(1, Math.min(100, S.acct.history_count || 10)); }

// restorePassword makes a former password the current one again; the
// current one goes into the history, so nothing is lost.
async function restorePassword(it, sign, h) {
  if (!(await confirmBox(t("Make this former password (from %s) the current one again? The current password is kept in the history.", fmtDate(h.changed)), t("Restore")))) return;
  const v = signInData(it.data, sign);
  const now = new Date().toISOString();
  const history = (v.history || []).filter((x) => x !== h);
  if (v.login && v.login.password) history.push({ password: v.login.password, changed: now, by: S.acct.email });
  const data = withSignIn(it.data, sign, Object.assign({}, v, { login: Object.assign({}, v.login, { password: h.password }), history: history.slice(-historyCount()), passwordChanged: now, passwordChangedBy: S.acct.email }));
  try {
    const saved = await saveItem(it, data);
    reportUse(saved, "restored");
    toast(t("The former password is the current one again."));
    render();
  } catch (e) { toast(e.message, true); }
}

async function toggleFav(it) {
  const data = Object.assign({}, it.data, { favorite: !it.data.favorite });
  try { await saveItem(it, data); render(); } catch (e) { toast(e.message, true); }
}

function fmtDate(s) {
  if (!s) return "—";
  const d = new Date(s);
  return isNaN(d) ? "—" : d.toLocaleString(document.documentElement.lang || undefined, { dateStyle: "medium", timeStyle: "short" });
}

function field(label, value, o) {
  const opt = o || {};
  const v = el(opt.mono || opt.secret ? "code" : "span", { class: "vvalue" + (opt.mono || opt.secret ? " mono" : ""), text: opt.secret ? "••••••••••" : value });
  const tools = el("span", { class: "vtools" });
  const item = curItem;
  if (opt.secret && !noShow) {
    tools.append(el("button", { type: "button", class: "iconbtn sm", title: t("Show"), "aria-label": t("Show"), onclick: (ev) => {
      const shown = v.textContent !== "••••••••••";
      if (!shown) reportUse(item, "show");
      v.textContent = shown ? "••••••••••" : value;
      ev.currentTarget.replaceChildren(icon(shown ? "eye" : "eyeoff"));
    } }, icon("eye")));
  }
  if (opt.copy) tools.append(el("button", { type: "button", class: "iconbtn sm", title: t("Copy"), "aria-label": t("Copy") + " " + label, onclick: () => { if (opt.secret) reportUse(item, "copy"); copy(value, !!opt.secret); } }, icon("copy")));
  return el("div", { class: "vfield" }, el("label", { text: label }), el("div", { class: "vline" }, v, tools));
}

function urlField(u) {
  const href = safeHref(u);
  const tools = el("span", { class: "vtools" });
  if (href) tools.append(el("a", { class: "iconbtn sm", href, target: "_blank", rel: "noopener noreferrer", title: t("Open"), "aria-label": t("Open") }, icon("external")));
  tools.append(el("button", { type: "button", class: "iconbtn sm", title: t("Copy"), "aria-label": t("Copy"), onclick: () => copy(u, false) }, icon("copy")));
  return el("div", { class: "vfield" }, el("label", { text: t("Website") }), el("div", { class: "vline" }, el("span", { class: "vvalue ellipsis", text: u }), tools));
}

// totpField shows the current one-time code; one timer refreshes all shown codes.
let totpTimer = 0;
function totpField(secret, user) {
  const item = curItem;
  let cfg = null;
  try { cfg = totpParse(secret); } catch (e) { /* shown as invalid */ }
  const v = el("code", { class: "vvalue mono totp", text: cfg ? "······" : t("Invalid authenticator key") });
  const left = el("small", { class: "muted" });
  const box = el("div", { class: "vfield" }, el("label", { text: t("One-time code") }), el("div", { class: "vline" }, v, left,
    el("span", { class: "vtools" }, el("button", { type: "button", class: "iconbtn sm", title: t("Copy"), "aria-label": t("Copy"), onclick: async () => { if (cfg) { reportUse(item, "copy"); copy((await totpCode(cfg)).value, false); } } }, icon("copy")),
      cfg && !noShow && item && !item.deleted_at ? el("button", { type: "button", class: "iconbtn sm", title: t("Add to another phone"), "aria-label": t("Add to another phone"), onclick: () => showKeyQR(item, cfg, user) }, icon("qr")) : null)));
  if (cfg) {
    box.pzTotp = async () => {
      const c = await totpCode(cfg);
      v.textContent = c.value.length === 6 ? c.value.slice(0, 3) + " " + c.value.slice(3) : c.value;
      left.textContent = c.remaining + " s";
      v.classList.toggle("ending", c.remaining <= 5);
    };
    box.pzTotp();
    if (!totpTimer) {
      totpTimer = setInterval(() => {
        const shown = [...document.querySelectorAll(".vfield")].filter((f) => f.pzTotp);
        if (!shown.length) { clearInterval(totpTimer); totpTimer = 0; return; }
        for (const f of shown) f.pzTotp();
      }, 1000);
    }
  }
  return box;
}

// showKeyQR shows the authenticator key as a QR code, so that another phone
// can make the same codes. It is the secret itself: for those who may see it.
async function showKeyQR(it, cfg, user) {
  const box = el("div", { class: "enroll-qr" }, el("p", { class: "muted", text: t("Loading…") }));
  const d = el("dialog", { class: "dlg" },
    el("div", { class: "row spread" }, el("h2", { text: t("Add to another phone") }), el("button", { type: "button", class: "iconbtn", title: t("Close"), "aria-label": t("Close"), onclick: () => d.close() }, icon("x"))),
    el("p", { class: "muted", text: t("Scan this with the authenticator app of the other phone. Both then show the same codes. Whoever sees this picture can make the codes too.") }),
    el("div", { class: "enroll" }, box,
      el("div", null, el("p", { class: "small muted", text: t("Or enter this key by hand:") }), el("p", null, el("code", { class: "secret", text: cfg.secret.replace(/(.{4})/g, "$1 ").trim() })),
        button(t("Copy the key"), { class: "secondary sm", icon: "copy", onclick: () => { reportUse(it, "copy"); copy(cfg.secret, true); } }))),
    cfg.digits !== 6 || cfg.period !== 30 || cfg.algorithm !== "SHA-1" ? el("p", { class: "small muted", text: t("%d digits, a new code every %d seconds, %s", cfg.digits, cfg.period, cfg.algorithm) }) : null);
  d.addEventListener("close", () => d.remove());
  document.body.append(d);
  d.showModal();
  reportUse(it, "show");
  try { box.replaceChildren(await drawQR(totpAddress(cfg, itemName(it), user))); } catch (e) { box.replaceChildren(el("p", { class: "small muted", text: t("The QR code could not be made. Enter the key by hand.") })); }
}

// ---- editor

// KINDS are the choices for a new item: the type and, for devices, the
// program that opens the connection.
const KINDS = [
  { key: "web", label: "Website login", hint: "User name and password of a website", icon: "globe", type: "login" },
  { key: "cred", label: "Credentials", hint: "User name and password without a website", icon: "idcard", type: "login" },
  { key: "rdp", label: "Remote Desktop (RDP)", hint: "Windows computers and servers", icon: "monitor", type: "login", tool: "rdp" },
  { key: "ssh", label: "SSH with a password", hint: "Linux servers, switches and routers", icon: "terminal", type: "login", tool: "ssh" },
  { key: "sshkey", label: "SSH key", hint: "A key pair for SSH sign-in", icon: "key", type: "sshkey", tool: "ssh" },
  { key: "winbox", label: "WinBox (MikroTik)", hint: "MikroTik routers and switches", icon: "router", type: "login", tool: "winbox" },
  { key: "winscp", label: "WinSCP (SFTP)", hint: "Files on servers over SFTP", icon: "folderopen", type: "login", tool: "winscp" },
  { key: "vnc", label: "VNC", hint: "Screens of computers with a VNC server", icon: "screens", type: "login", tool: "vnc" },
  { key: "telnet", label: "Telnet", hint: "Older switches and devices", icon: "plug", type: "login", tool: "telnet" },
  { key: "note", label: "Secure note", hint: "Encrypted text", icon: "note", type: "note" },
  { key: "card", label: "Card", hint: "Payment card", icon: "card", type: "card" },
  { key: "identity", label: "Identity", hint: "Name, address and contact details", icon: "user", type: "identity" },
];

// startEdit opens the editor; a new item first asks what kind it is
// (kind: one of KINDS), except in the list of one type.
function startEdit(it, kind) {
  if (!it && !kind) {
    const k = KINDS.find((x) => x.key === S.kind);
    if (!k) { S.editing = { choose: true }; render(); return; }
    kind = k;
  }
  const base = it && it.data ? JSON.parse(JSON.stringify(it.data)) : { type: kind.type, name: "", login: { username: "", password: "", urls: [""] }, notes: "", fields: [], favorite: false, folder: !it && S.view === "vault" && S.cwd && (S.items.get(S.cwd) || {}).vault_id === S.vault ? S.cwd : "" };
  if (!it && kind.tool) base.connect = { tool: kind.tool, host: "", port: 0 };
  if (!base.login) base.login = { username: "", password: "", urls: [""] };
  if (!base.login.urls || !base.login.urls.length) base.login.urls = [""];
  S.editing = { item: it, data: base };
  render();
  const first = document.querySelector(base.connect && base.connect.tool && !it ? ".veditdlg input[name=connect_host]" : ".veditdlg input[name=name]");
  if (first) setTimeout(() => first.focus(), 0);
}

// startCopy opens the editor with the data of an item for a new one;
// nothing is saved before the user says so. Its former passwords stay
// behind, and so do its passkey (a website knows one key) and the automatic
// change of the password: two items would change the same device.
function startCopy(it) {
  const data = JSON.parse(JSON.stringify(it.data));
  const files = (data.attachments || []).filter((f) => !f.doc && isFileID(f.id));
  const left = [data.passkey ? t("the passkey") : "", data.doc ? t("the documentation") : "",
    data.rotation || (data.logins || []).some((e) => e.rotation) ? t("the automatic change of the password") : ""].filter(Boolean);
  for (const k of ["passkey", "doc", "attachments", "rotation"]) delete data[k];
  data.history = [];
  for (const e of data.logins || []) { delete e.rotation; e.history = []; }
  data.name = t("%s (copy)", (data.name || "").slice(0, 180));
  if (!data.login) data.login = { username: "", password: "", urls: [""] };
  S.showing = false;
  S.editing = { item: null, data, copyOf: { it, files, left } };
  render();
  const name = document.querySelector(".veditdlg input[name=name]");
  if (name) setTimeout(() => { name.focus(); name.select(); }, 0);
}

function renderChooser() {
  return el("div", { class: "stack" },
    el("h2", { text: t("New item") }),
    el("p", { class: "muted", text: t("What do you want to save?") }),
    el("div", { class: "kinds" }, ...KINDS.map((k) => el("button", { type: "button", class: "kind", dataset: { kind: k.key }, onclick: () => startEdit(null, k) },
      icon(kindIcon(k.key)), el("span", null, el("b", { text: t(k.label) }), el("small", { text: t(k.hint) }))))),
    el("div", { class: "row vactions" }, button(t("Cancel"), { class: "ghost", onclick: () => { S.editing = null; render(); } })));
}

function renderEditor() {
  const e = S.editing;
  const d = e.data;
  const isNew = !e.item;
  const type = el("select", { name: "type", onchange: () => { d.type = type.value; showParts(); } },
    ...Object.entries(TYPES).map(([k, v]) => el("option", { value: k, selected: d.type === k }, t(v.label))));
  const name = el("input", { name: "name", value: d.name, required: true, maxlength: 200, autocomplete: "off" });
  const login = loginControls(d.login, "");
  // a saved passkey can only be removed here (the extension makes them)
  const pkBox = d.passkey ? el("input", { type: "checkbox", name: "drop_passkey" }) : null;
  // of several sign-ins each may have a name; and where its user name and
  // password come from
  const label = el("input", { name: "label", value: d.label || "", maxlength: 100, autocomplete: "off", placeholder: t("for example Hypervisor console") });
  const labelRow = el("label", null, t("Name of the sign-in (optional)"), label);
  const source = sourceControls(d, "", () => ({ it: e.item || { id: "" }, sign: "", vault: vaultSel.value || curVault, view: { connect: { tool: cTool.value } } }), () => showParts());
  const loginPart = el("div", { class: "stack", hidden: d.type !== "login" }, source.node, login.userRow, login.passRow, login.totpRow, login.urlsPart,
    pkBox ? el("label", { class: "check" }, pkBox, t("Remove the passkey for %s", d.passkey.rpId)) : null);
  // other item types
  const inp = (name, value, attrs) => el("input", Object.assign({ name, value: value || "", autocomplete: "off", spellcheck: "false" }, attrs || {}));
  const c = d.card || {};
  const cHolder = inp("holder", c.holder), cNumber = inp("number", c.number, { inputmode: "numeric", class: "mono" }), cCode = inp("code", c.code, { class: "mono", type: "password" });
  const cMonth = inp("expMonth", c.expMonth, { inputmode: "numeric", maxlength: 2, placeholder: "MM" }), cYear = inp("expYear", c.expYear, { inputmode: "numeric", maxlength: 4, placeholder: "YYYY" });
  const cardPart = el("div", { class: "stack" }, el("label", null, t("Cardholder"), cHolder), el("label", null, t("Card number"), cNumber),
    el("div", { class: "grid2" }, el("label", null, t("Valid until"), el("span", { class: "row" }, cMonth, "/", cYear)), el("label", null, t("Security code"), cCode)));
  const p = d.identity || {};
  const idFields = {};
  const idInput = (k, label) => { idFields[k] = inp(k, p[k]); return el("label", null, label, idFields[k]); };
  const identityPart = el("div", { class: "stack" },
    el("div", { class: "grid2" }, idInput("title", t("Title")), idInput("middle", t("Middle name"))),
    el("div", { class: "grid2" }, idInput("first", t("First name")), idInput("last", t("Last name"))),
    el("div", { class: "grid2" }, idInput("email", t("E-mail address")), idInput("phone", t("Phone"))),
    el("div", { class: "grid2" }, idInput("company", t("Company")), idInput("username", t("User name"))),
    idInput("address1", t("Address")), idInput("address2", t("Address (line 2)")),
    el("div", { class: "grid2" }, idInput("postal", t("Postal code")), idInput("city", t("City"))),
    el("div", { class: "grid2" }, idInput("state", t("State or region")), idInput("country", t("Country"))));
  const sshKeys = keyControls(d.ssh || {}, () => name.value.trim()), sshPart = sshKeys.node;
  // a remote connection the extension opens with passzit-helper
  const cn = d.connect || {};
  const cTool = el("select", { name: "connect_tool", "aria-label": t("Remote connection") },
    el("option", { value: "" }, t("None")), ...TOOLS.map(([v, l]) => el("option", { value: v, selected: cn.tool === v }, l)));
  const con = connectControls(cn, d.rotation || {}, "");
  const cUser = el("input", { name: "connect_user", value: cn.user || "", autocomplete: "off", spellcheck: "false" });
  const cUserRow = el("label", null, t("User name"), cUser);
  const rotPart = el("div", { class: "stack" }, con.rotationRow, con.last,
    el("small", { class: "muted", text: t("The command line client changes due passwords over SSH: passzit rotate --due (for example daily from cron or the Task Scheduler). The server never sees the passwords.") }));
  const connectPart = el("fieldset", { class: "box" }, el("legend", { text: t("Remote connection") }),
    el("div", { class: "grid2" }, el("label", null, t("Open with"), cTool), el("label", null, t("Port"), con.port)),
    el("label", null, t("Address"), con.host), cUserRow,
    el("small", { class: "muted", text: t("The browser extension opens it with the MaxZit Launcher on this computer. A monitoring page that names the device (WatchZit) shows its logins too.") }),
    rotPart);
  // A device login may take its address as the name.
  if (cn.tool) { name.required = false; name.placeholder = t("Empty: the address"); }
  // further sign-ins of the same thing (a device: its web console and SSH)
  const mainHead = el("b", { class: "vsignhead", text: t("Main sign-in") });
  const mainPart = el("div", { class: "stack vsignmain" }, mainHead, labelRow, ...(cn.tool ? [connectPart, loginPart] : [loginPart, connectPart]), sshPart);
  // an item whose sign-ins are all in the list (its first one has a key):
  // the empty main one is not shown while there are others
  const noMain = d.type === "login" && (d.logins || []).length > 0 && signIns(d)[0].id !== "";
  const several = (n) => {
    mainHead.hidden = labelRow.hidden = !n;
    mainPart.classList.toggle("box", n > 0);
    mainPart.hidden = !["login", "sshkey"].includes(d.type) || (noMain && d.type === "login" && n > 0);
    return !mainPart.hidden;
  };
  const more = moreSignIns(d, () => ({ tool: cTool.value, host: con.host.value.trim(), urls: login.urls(), name: name.value.trim(), it: e.item || { id: "" }, vault: vaultSel.value || curVault }), several);
  const parts = { login: loginPart, card: cardPart, identity: identityPart, sshkey: sshPart };
  const showParts = () => {
    for (const [key, part] of Object.entries(parts)) part.hidden = d.type !== key;
    const signs = d.type === "login" || d.type === "sshkey", mine = d.type === "login" && source.own();
    connectPart.hidden = more.node.hidden = !signs;
    several(signs ? more.count() : 0);
    if (d.type === "sshkey") labelRow.hidden = true; // its tag says it all
    login.userRow.hidden = login.passRow.hidden = login.totpRow.hidden = !mine;
    rotPart.hidden = !mine;
    cUserRow.hidden = d.type !== "sshkey";
  };
  showParts();

  // the folders of the vault the item is saved in
  const folder = el("select", { name: "folder" });
  const fillFolders = (vaultID, selected) => {
    const list = vaultFolders(vaultID).map((f) => [f.id, folderPath(f)]).sort((a, b) => a[1].localeCompare(b[1], undefined, { sensitivity: "base" }));
    folder.replaceChildren(el("option", { value: "" }, t("No folder")), ...list.map(([id, p]) => el("option", { value: id, selected: id === selected }, p)));
  };
  const notes = el("textarea", { name: "notes", rows: 5, maxlength: 20000 }, d.notes || "");
  const fields = el("div", { class: "rows" });
  const addField = (f) => {
    const n = el("input", { value: f.name, placeholder: t("Name"), maxlength: 100, "aria-label": t("Name") });
    // a value of several lines (a key, a list of codes) keeps them: an
    // <input> would join them
    const lines = /[\r\n]/.test(f.value || "");
    const v = lines ? el("textarea", { rows: 4, placeholder: t("Value"), "aria-label": t("Value"), autocomplete: "off", spellcheck: "false", class: "mono" }, f.value)
      : el("input", { value: f.value, placeholder: t("Value"), type: f.hidden ? "password" : "text", "aria-label": t("Value"), autocomplete: "off" });
    const mask = () => { if (lines) v.classList.toggle("masked", h.checked); else v.type = h.checked ? "password" : "text"; };
    const h = el("input", { type: "checkbox", checked: f.hidden, onchange: mask });
    mask();
    const was = v.value;
    const row = el("div", { class: "rowline field3" }, n, v, el("label", { class: "check", title: t("Hidden") }, h, " " + t("Hidden")),
      el("button", { type: "button", class: "iconbtn", "aria-label": t("Remove"), onclick: (ev) => ev.currentTarget.parentElement.remove() }, icon("x")));
    // what nobody changed goes back exactly as it was
    row.pzField = () => ({ name: n.value.trim(), value: v.value === was ? f.value || "" : v.value, hidden: h.checked });
    fields.append(row);
  };
  for (const f of d.fields || []) addField(f);
  const fav = el("input", { type: "checkbox", checked: d.favorite });
  const from = e.copyOf && e.copyOf.it.vault_id;
  const curVault = e.item ? e.item.vault_id : from ? (canEditVault(from) ? from : personalVault()) : S.view === "vault" && canEditVault(S.vault) ? S.vault : personalVault();
  const editable = [...S.vaults.keys()].filter((id) => canEditVault(id));
  const vaultSel = el("select", { name: "vault", onchange: () => fillFolders(vaultSel.value, "") }, ...editable.map((id) => el("option", { value: id, selected: id === curVault }, vaultLabel(id))));
  fillFolders(curVault, d.folder);
  const err = el("div", { class: "flash err", role: "alert", hidden: true });
  const save = button(t("Save"), { type: "submit", class: "primary", icon: "check" });
  const form = el("form", { class: "stack veditor" },
    el("h2", { text: e.copyOf ? t("Duplicate of %s", itemName(e.copyOf.it)) : isNew ? t("New item") : t("Edit %s", d.name || "") }),
    e.copyOf ? el("p", { class: "small muted", text: [t("Nothing is created until you save."), e.copyOf.files.length ? t("Files copied along: %d", e.copyOf.files.length) + "." : "",
      e.copyOf.left.length ? t("Not copied: %s.", e.copyOf.left.join(", ")) : ""].filter(Boolean).join(" ") }) : null, err,
    el("div", { class: "grid2" }, el("label", null, t("Type"), type), el("label", null, t("Folder"), folder)),
    el("label", null, t("Name"), name),
    editable.length > 1 ? el("label", null, t("Vault"), vaultSel) : null,
    mainPart, more.node, cardPart, identityPart,
    el("label", null, t("Notes"), notes),
    el("div", null, el("label", { text: t("More fields") }), fields, button(t("Add a field"), { class: "ghost sm", icon: "plus", onclick: () => addField({ name: "", value: "", hidden: false }) })),
    el("label", { class: "check" }, fav, " " + t("Favorite")),
    el("div", { class: "row vactions" }, save, button(t("Cancel"), { class: "ghost", onclick: () => { S.editing = null; render(); } })));
  // what is made visible here counts like "Show" in the details
  if (e.item) {
    const hidden = (i) => (i.tagName === "TEXTAREA" ? i.classList.contains("masked") : i.type === "password");
    const secrets = [...form.querySelectorAll("input, textarea")].filter((i) => hidden(i) && i.value);
    const look = () => setTimeout(() => {
      if (!secrets.length || secrets.every(hidden)) return;
      secrets.length = 0;
      reportUse(e.item, "show");
    }, 0);
    form.addEventListener("click", look);
    form.addEventListener("change", look);
  }
  let saving = false;
  form.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    if (saving) return;
    saving = true;
    try { await submit(); } finally { saving = false; }
  });
  const submit = async () => {
    err.hidden = true;
    const old = e.item && e.item.data;
    // Keep what this editor does not show (for example the TOTP secret of an import).
    let pwChanged = false;
    let out = Object.assign({}, old || {}, {
      type: type.value, name: name.value.trim(), folder: folder.value, favorite: fav.checked, notes: notes.value,
      fields: [...fields.children].map((r) => r.pzField()).filter((f) => f.name || f.value),
      history: old && old.history ? old.history.slice() : [],
      passwordChanged: old && old.passwordChanged || "",
    });
    const refuse = (x) => { err.textContent = x.message; err.hidden = false; err.scrollIntoView({ block: "nearest" }); };
    if (out.type === "login") {
      try {
        out.login = login.value(old && old.login);
        out.source = source.value();
      } catch (x) { refuse(x); return; }
      // what the editor no longer shows does not stay behind unseen
      if (out.source) Object.assign(out.login, { username: "", password: "", totp: "" }); else delete out.source;
      if (out.source) { try { await keepsCode(old && old.login, out.login); } catch (x) { refuse(x); return; } }
      pwChanged = newPassword(old, out);
      out.label = more.count() ? label.value.trim() : "";
    }
    if (out.type === "card") {
      const num = cNumber.value.replace(/\s+/g, " ").trim();
      out.card = { holder: cHolder.value.trim(), number: num, expMonth: cMonth.value.trim(), expYear: cYear.value.trim(), code: cCode.value.trim(), brand: cardBrand(num) };
    }
    if (out.type === "identity") out.identity = Object.assign({}, old && old.identity || {}, Object.fromEntries(Object.entries(idFields).map(([key, f]) => [key, f.value.trim()])));
    if (out.type === "sshkey") out.ssh = await sshKeys.value();
    // a new type drops the parts of the former one (no hidden password stays behind)
    if (out.type !== "login" || !out.label) delete out.label;
    if (out.type !== "login") { delete out.login; delete out.logins; delete out.passkey; delete out.source; out.history = []; delete out.passwordChanged; delete out.passwordChangedBy; }
    if (out.type !== "card") delete out.card;
    if (out.type !== "identity") delete out.identity;
    if (out.type !== "sshkey") delete out.ssh;
    delete out.connect;
    if ((out.type === "login" || out.type === "sshkey") && cTool.value) {
      try { out.connect = con.connect(cTool.value); } catch (x) { refuse(x); return; }
      if (out.type === "sshkey" && cUser.value.trim()) out.connect.user = cUser.value.trim();
    }
    if (pkBox && pkBox.checked) delete out.passkey;
    delete out.rotation;
    if (out.type === "login") {
      const r = out.connect && !out.source ? con.rotation() : null;
      if (r) out.rotation = r;
    }
    // (now: with further sign-ins a key item becomes one with a list, where
    // its parts are still there)
    const gone = lostWith(old, type.value, !!out.connect, more.count());
    if (out.type === "login" || out.type === "sshkey") {
      const host = out.connect && out.connect.host;
      try { if (await more.into(out, old)) pwChanged = true; } catch (x) { refuse(x); return; }
      if (!out.name) out.name = host || ((out.logins || []).map((x) => x.connect && x.connect.host).find(Boolean) || "");
    }
    if (!out.name && out.connect) out.name = out.connect.host;
    if (!out.name) { err.textContent = t("Enter a name."); err.hidden = false; return; }
    if (gone.length && !(await confirmBox(t("With the new type this is deleted from the item: %s. Save anyway?", gone.join(", ")), t("Save and delete"), true))) return;
    save.disabled = true;
    try {
      const target = vaultSel.value || curVault;
      if (e.copyOf) out = entering(out, target, e.copyOf.it.vault_id, e.copyOf.it.data);
      // a new item keeps its id: when the answer to the first try was lost,
      // the second one finds it instead of making another
      let item = e.item;
      if (!item && e.sent) { await sync(S.revision); item = S.items.get(e.sent) || null; }
      e.sent = e.sent || pz.uuid();
      let saved = item && target !== item.vault_id ? await moveItem(item, target, out) : await saveItem(item || { vault_id: target, newID: e.sent }, out);
      if (pwChanged) reportUse(saved, "changed");

      if (e.copyOf && e.copyOf.files.length) saved = await copyFiles(e.copyOf, saved);
      S.editing = null;
      S.selected = saved.id;
      if (saved.data && saved.data.folder) showFolder(saved.data.folder);
      toast(movedText(t("Saved.")));
      render();
    } catch (x) {
      err.textContent = x.message;
      err.hidden = false;
      if (x instanceof ApiError && (x.code === "stale" || x.code === "stale_key")) {
        err.append(" ", button(t("Reload"), { class: "secondary sm", icon: "refresh", onclick: async () => { await sync(S.revision); S.editing = null; render(); } }));
      }
    } finally {
      save.disabled = false;
    }
  };
  return form;
}


// lostWith names what an item loses when the user chose another type for it.
function lostWith(old, type, connect, signs) {
  if (!old || old.type === type) return [];
  const gone = [];
  if (old.type === "login") {
    const l = old.login || {};
    if (l.username) gone.push(t("User name"));
    if (l.password) gone.push(t("Password"));
    if ((old.history || []).length) gone.push(t("the password history"));
    if (l.totp) gone.push(t("Authenticator key (TOTP)"));
    if ((l.urls || []).some(Boolean)) gone.push(t("Websites"));
    if (old.passkey) gone.push(t("Passkey"));
    if ((old.logins || []).length && !(type === "sshkey" && signs)) gone.push(t("the other sign-ins"));
  }
  if (old.card && Object.values(old.card).some(Boolean)) gone.push(t("Card"));
  if (old.identity && Object.values(old.identity).some(Boolean)) gone.push(t("Identity"));
  if (old.type === "sshkey" && hasKey(old)) gone.push(t("SSH key"));
  if (old.connect && old.connect.tool && !connect) gone.push(t("Remote connection"));
  return gone;
}

// copyFiles gives a duplicate its own copies of the files. The item is saved
// already: a file that cannot be copied is named, the rest stays.
async function copyFiles(from, saved) {
  const added = [], failed = [];
  for (const f of from.files) {
    try {
      const bytes = await openFile(f);
      added.push(await uploadFile(saved.id, f.name || "", f.type, bytes.length, () => bytes));
    } catch (x) { failed.push(f.name || "?"); }
  }
  if (added.length) {
    try { saved = await saveItem(saved, Object.assign({}, saved.data, { attachments: added })); } catch (x) {
      if (!unsure(x)) for (const a of added) await dropFile(a.id, saved.id);
      failed.push(...added.map((a) => a.name));
    }
  }
  if (failed.length) toast(t("Files that were not copied: %s", failed.join(", ")), true);
  return saved;
}

function openGenerator(onUse) {
  const d = el("dialog", { class: "dlg wide" });
  const panel = generatorPanel((v) => { onUse(v); d.close(); });
  d.append(el("div", { class: "row spread" }, el("h2", { text: t("Password generator") }),
    el("button", { type: "button", class: "iconbtn", "aria-label": t("Close"), onclick: () => d.close() }, icon("x"))), panel);
  d.addEventListener("close", () => d.remove());
  document.body.append(d);
  d.showModal();
}

// ---- files attached to an item: each sealed with its own key, which is
// kept inside the encrypted item

function fmtSize(n) { return n < 1024 ? n + " B" : n < 1048576 ? (n / 1024).toFixed(1) + " KB" : (n / 1048576).toFixed(1) + " MB"; }

function attachmentsBlock(it) {
  // pictures of the documentation are files too, shown in the page only
  const files = (it.data.attachments || []).filter((f) => !f.doc);
  const canEdit = !it.deleted_at && canEditItem(it);
  if (!files.length && !canEdit) return null;
  const input = el("input", { type: "file", hidden: true, multiple: true });
  input.addEventListener("change", async () => {
    for (const file of input.files) {
      try { await addFile(S.items.get(it.id), file); } catch (e) { toast(e.message, true); }
    }
    render();
  });
  const list = el("ul", { class: "vfiles" }, ...files.map((f) => el("li", null, icon("paperclip"),
    el("span", { class: "fname", text: f.name }), el("small", { class: "muted", text: isFileID(f.id) ? fmtSize(f.size) : t("This file is damaged.") }),
    !isFileID(f.id) ? null : button("", { class: "ghost sm", icon: "download", aria: t("Download"), title: t("Download"), onclick: () => downloadFile(f).catch((e) => toast(e.message, true)) }),
    canEdit ? button("", { class: "ghost sm", icon: "trash", aria: t("Remove"), title: t("Remove"), onclick: () => removeFile(it, f).catch((e) => toast(e.message, true)) }) : null)));
  return el("div", { class: "vfield" }, el("label", { text: t("Files") }), files.length ? list : null,
    canEdit ? el("div", null, input, button(t("Attach a file"), { class: "ghost sm", icon: "paperclip", onclick: () => input.click() })) : null);
}

// uploadFile seals a file with a key of its own, sends it for an item and
// returns the entry for the item's attachments. read gives the bytes, once
// the size is known to fit.
async function uploadFile(itemID, name, type, size, read) {
  const st = await api("GET", "/api/storage");
  if (size + 64 > st.max_file) throw new Error(t("The file is larger than %d MB.", Math.floor(st.max_file / 1048576)));
  const key = pz.random(32);
  const id = pz.uuid();
  const sealed = await pz.sealBytes(key, await read(), pz.AAD.file(id));
  const r = await fetch("/api/items/" + itemID + "/files/" + id, { method: "PUT", body: sealed, credentials: "same-origin", headers: { "Content-Type": "application/octet-stream" } });
  if (!r.ok) {
    let m = "";
    try { m = (await r.json()).message; } catch (e) { /* no JSON */ }
    throw new Error(m || t("Something went wrong (%s).", r.status));
  }
  return { id, name: name.slice(0, 200), size, type: (type || "").slice(0, 100), key: pz.b64u(key) };
}

async function openFile(f) { return new Uint8Array(await pz.openBytes(pz.unb64u(f.key), await fetchFile(f.id), pz.AAD.file(f.id))); }

async function addFile(it, file) {
  const added = await uploadFile(it.id, file.name, file.type, file.size, async () => new Uint8Array(await file.arrayBuffer()));
  const id = added.id;
  const data = Object.assign({}, it.data, { attachments: (it.data.attachments || []).concat([added]) });
  try {
    await saveItem(it, data);
  } catch (e) {
    if (!unsure(e)) {
      await dropFile(id, it.id);
      throw e;
    }
    // without an answer the save may have worked: the item tells, and a
    // file it may use is never removed
    const now = await sync(0).then(() => S.items.get(it.id), () => null);
    if (!now || !now.data || !(now.data.attachments || []).some((x) => x.id === id)) throw e;
  }
  toast(t("File attached."));
}

async function downloadFile(f) {
  const url = URL.createObjectURL(new Blob([await openFile(f)], { type: safeFileType(f.type) }));
  const a = el("a", { href: url, download: f.name });
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 10000);
}

async function removeFile(it, f) {
  if (!(await confirmBox(t("Remove the file %s?", f.name), t("Remove"), true))) return;
  const cur = S.items.get(it.id);
  const data = Object.assign({}, cur.data, { attachments: (cur.data.attachments || []).filter((x) => x.id !== f.id) });
  await saveItem(cur, data);
  await dropFile(f.id, it.id);
  render();
}

// ---- password health: weak, reused and old passwords, and (when the
// administrator allows it) passwords from known data breaches

async function sha1Hex(text) {
  const h = new Uint8Array(await crypto.subtle.digest("SHA-1", new TextEncoder().encode(text)));
  return Array.from(h, (b) => b.toString(16).padStart(2, "0")).join("").toUpperCase();
}

function openHealth() {
  // every sign-in counts: { it, data }, data as signInData gives it
  const logins = [];
  for (const it of S.items.values()) {
    if (!it.data || it.deleted_at || it.data.type !== "login") continue;
    for (const s of signIns(it.data)) if (s.data.login && s.data.login.password) logins.push({ it, data: s.data });
  }
  const byPw = new Map();
  for (const i of logins) byPw.set(i.data.login.password, (byPw.get(i.data.login.password) || []).concat([i]));
  const weak = logins.filter((i) => strength(i.data.login.password).score <= 2);
  const reused = logins.filter((i) => byPw.get(i.data.login.password).length > 1);
  const yearAgo = Date.now() - 365 * 864e5;
  const old = logins.filter((i) => new Date(i.data.passwordChanged || i.it.created_at).getTime() < yearAgo);
  const section = (title, hint, list) => el("section", { class: "health" },
    el("h3", null, title, " ", el("span", { class: "badge " + (list.length ? "warn" : "ok"), text: String(list.length) })),
    el("p", { class: "small muted", text: hint }),
    list.length ? el("ul", { class: "vitems" }, ...list.map(({ it, data }) => el("li", null, el("a", { href: "#", onclick: (ev) => { ev.preventDefault(); d.close(); S.view = "vault"; S.vault = it.vault_id; S.kind = ""; S.selected = it.id; render(); } },
      avatar(it, ""), el("span", { class: "vname" }, el("span", { class: "vtitle" }, el("b", { text: itemName(it) }), ...(signIns(it.data).length > 1 ? signInTags(data) : [])), el("small", { text: signInName(data) })))))) : null);
  const breachBox = el("div");
  const score = logins.length ? Math.round(100 * (logins.length - new Set([...weak, ...reused, ...old]).size) / logins.length) : 100;
  const d = dialog(t("Password health"),
    el("p", null, el("b", { class: "healthscore", text: score + " %" }), " ", t("of %d logins have a strong, unique and recent password.", logins.length)),
    section(t("Weak passwords"), t("Easy to guess. Replace them with generated passwords."), weak),
    section(t("Reused passwords"), t("The same password on several websites: one leak opens all of them."), reused),
    section(t("Old passwords"), t("Not changed for more than a year."), old),
    breachBox);
  if (S.acct.breach_check) {
    breachBox.append(el("section", { class: "health" }, el("h3", { text: t("Known data breaches") }),
      el("p", { class: "small muted", text: t("Checks each password against the Have I Been Pwned list. Only the first 5 characters of its SHA-1 hash leave this browser.") }),
      button(t("Check now"), { class: "secondary", icon: "shield", onclick: async (ev) => {
        const b = ev.currentTarget;
        b.disabled = true;
        b.classList.add("loading");
        try {
          const cache = new Map();
          const hit = [];
          for (const [pw, items] of byPw) {
            const h = await sha1Hex(pw);
            const prefix = h.slice(0, 5);
            if (!cache.has(prefix)) {
              const r = await fetch("/api/breach/" + prefix, { credentials: "same-origin", cache: "no-store" });
              if (!r.ok) { let m = ""; try { m = (await r.json()).message; } catch (e) { /* text */ } throw new Error(m || t("Something went wrong (%s).", r.status)); }
              const set = new Map();
              for (const line of (await r.text()).split("\n")) {
                const [suf, n] = line.trim().split(":");
                if (suf && +n > 0) set.set(suf, +n);
              }
              cache.set(prefix, set);
            }
            if (cache.get(prefix).has(h.slice(5))) hit.push(...items);
          }
          breachBox.replaceChildren(section(t("Passwords found in data breaches"), t("These passwords appeared in leaked data. Change them everywhere you use them."), hit));
        } catch (e) {
          toast(e.message, true);
          b.disabled = false;
          b.classList.remove("loading");
        }
      } })));
  }
}

// ---- import and export (all in this browser; the server gets ciphertext)

function dialog(title, ...body) {
  const d = el("dialog", { class: "dlg wide" });
  d.append(el("div", { class: "row spread" }, el("h2", { text: title }),
    el("button", { type: "button", class: "iconbtn", "aria-label": t("Close"), onclick: () => d.close() }, icon("x"))), ...body);
  d.addEventListener("close", () => d.remove());
  document.body.append(d);
  d.showModal();
  return d;
}

function download(name, text, type) {
  const url = URL.createObjectURL(new Blob([text], { type }));
  const a = el("a", { href: url, download: name });
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 10000);
}

function today() { return new Date().toISOString().slice(0, 10); }

function openImport() {
  const err = el("div", { class: "flash err", role: "alert", hidden: true });
  const file = el("input", { type: "file", accept: ".csv,.json,.xml,text/csv,application/json,text/xml" });
  const pwField = el("input", { type: "password", autocomplete: "off" });
  const pwRow = el("label", { hidden: true }, t("Password of the export file"), pwField);
  const summary = el("div", { class: "small" });
  const skip = el("input", { type: "checkbox", checked: true });
  const into = el("select", {}, el("option", { value: "keep" }, t("Keep the folders of the file")), el("option", { value: "new" }, t("Put everything into a new folder")));
  const go = button(t("Import"), { class: "primary", icon: "upload", disabled: true });
  let parsed = null, text = "";
  const fail = (e) => {
    const m = e && e.message;
    err.textContent = m === "bitwarden-encrypted" ? t("This Bitwarden export is encrypted. Export again as unencrypted JSON or CSV.")
      : m === "unknown" || m === "empty" ? t("This file was not recognised. PassZit reads CSV files of browsers and password managers, Bitwarden JSON, KeePass XML and its own exports.")
      : e instanceof pz.DecryptError ? t("Wrong password for this export file.") : (m || String(e));
    err.hidden = false;
  };
  const show = () => {
    const have = inVault(ownItems());
    const dup = parsed.items.filter((d) => have(d)).length;
    // (an own export holds the items of shared vaults too)
    const there = inVault([...S.items.values()].filter((i) => i.data && !i.deleted_at && !isFolder(i) && i.vault_id !== personalVault()));
    const team = parsed.items.filter((d) => !have(d) && there(d)).length;
    const folders = new Set(parsed.items.map((d) => d.folder).filter(Boolean)).size;
    summary.replaceChildren(el("p", null, el("b", { text: parsed.format }), " · ", t("%d items", parsed.items.length), " · ", t("%d folders", folders),
      dup ? " · " + t("%d already in the vault", dup) : ""),
      ...(team ? [el("p", null, t("Already in a shared vault: %d. The import makes copies of them in your own vault, which stay when that access ends.", team))] : []),
      ...leftOut(parsed).map((x) => el("p", { class: "muted", text: x })),
      ...(parsed.dropped ? [el("p", { class: "muted", text: t("Files and documentation are not imported (%d items have some): they stay with the original items.", parsed.dropped) })] : []));
    go.disabled = !parsed.items.length;
  };
  file.addEventListener("change", async () => {
    err.hidden = true; go.disabled = true; summary.replaceChildren(); parsed = null; pwRow.hidden = true;
    const f = file.files[0];
    if (!f) return;
    if (f.size > 20 << 20) { fail(new Error(t("The file is too large."))); return; }
    text = await f.text();
    try {
      const r = detect(text);
      if (r.encrypted) { pwRow.hidden = false; go.disabled = false; summary.replaceChildren(el("p", { text: t("A PassZit export: enter the password it was made with.") })); parsed = r; return; }
      parsed = r;
      show();
    } catch (e) { fail(e); }
  });
  go.addEventListener("click", async () => {
    err.hidden = true;
    go.disabled = true;
    try {
      if (parsed.encrypted) {
        await nextFrame();
        const payload = await importEncrypted(parsed.encrypted, pwField.value);
        // files and documentation stay on the server they came from (the items
        // only point to them there): they are not imported
        let dropped = 0;
        parsed = { format: "PassZit", items: (payload.items || []).map(tidyItem).filter(Boolean).map((d) => {
          const x = Object.assign({}, d, { folder: d.folderName || "" });
          if ((x.attachments || []).length || x.doc) dropped++;
          delete x.attachments; delete x.doc;
          return x;
        }) };
        parsed.dropped = dropped;
        pwField.value = "";
        pwRow.hidden = true;
        show();
        go.disabled = false;
        return; // the summary first, then a second click imports
      }
      await sync(S.revision); // a repeated import sees what the first try saved
      const n = await runImport(parsed.items, skip.checked, into.value, (msg) => { summary.replaceChildren(el("p", { text: msg })); });
      d.close();
      toast(t("%d items imported.", n.done) + leftOut(parsed).map((x) => " " + x).join("") + (parsed.dropped ? " " + t("Files and documentation were not imported.") : "") +
        (n.tooLarge ? " " + t("%d items were too large and were not imported.", n.tooLarge) : ""), n.tooLarge > 0);
      render();
    } catch (e) {
      fail(e);
      go.disabled = false;
    }
  });
  const d = dialog(t("Import"),
    el("p", { class: "small muted", text: t("Chrome, Edge, Firefox, Safari, Bitwarden, KeePass, KeePassXC, 1Password, LastPass and other CSV files, or a PassZit export. The file is read in this browser; delete it afterwards — it holds your passwords unencrypted.") }),
    err, el("label", null, t("File"), file), pwRow, summary,
    el("label", { class: "check" }, skip, " " + t("Skip items that are already in the vault")),
    el("label", null, t("Folders"), into),
    el("div", { class: "row end" }, go));
}

// ownItems are the items of the own vault, where an import goes: one that is
// only in a shared vault is not there, and that access may end.
function ownItems() { return [...S.items.values()].filter((i) => i.data && !i.deleted_at && !isFolder(i) && i.vault_id === personalVault()); }

// leftOut says what of a file of another program has no place here.
function leftOut(p) {
  return [p.passkeys ? t("Passkeys that cannot be taken over: %d. They stay in the other program; make new ones on those websites.", p.passkeys) : "",
    p.unknown ? t("Items of a kind PassZit does not know, not imported: %d.", p.unknown) : ""].filter(Boolean);
}

async function runImport(items, skipDupes, into, progress) {
  const have = inVault(ownItems());
  const todo = skipDupes ? items.filter((d) => !have(d)) : items.slice();
  // folders of the personal vault by path ("A/B" makes B inside A;
  // existing ones are reused)
  const vaultID = personalVault();
  const byPath = new Map(vaultFolders(vaultID).map((f) => [folderPath(f).toLowerCase(), f.id]));
  const folderID = async (path, under) => {
    let id = under || "", p = under ? folderPath(S.items.get(under)) : "";
    for (const part of (path || "").split("/").map((s) => s.trim()).filter(Boolean)) {
      p = p ? p + " / " + part : part;
      const k = p.toLowerCase();
      if (!byPath.has(k)) byPath.set(k, (await saveItem({ vault_id: vaultID }, { type: "folder", name: part.slice(0, 100), parent: id })).id);
      id = byPath.get(k);
    }
    return id;
  };
  const common = into === "new" ? await folderID(t("Import %s", today())) : "";
  const { key, keyVersion } = S.vaults.get(vaultID);
  let done = 0, tooLarge = 0;
  // credentials of other items in the file: linked to where they are now
  const here = inVault(ownItems());
  const newID = new Map(), used = new Set();
  for (const d of todo) if (d.exportId) newID.set(d.exportId, pz.uuid());
  for (const d of items) if (d.exportId && !newID.has(d.exportId) && here(d)) newID.set(d.exportId, here(d).id);
  const linked = (s) => (s && s.kind === "item" && newID.has(s.item) ? Object.assign({}, s, { item: newID.get(s.item), vault: vaultID }) : s);
  // (a file may name items of this vault, or unknown ones, that are not in it)
  const known = new Set(newID.values());
  const own = (s) => (s && s.kind === "item" && !known.has(s.item) && (S.items.get(s.item) || { vault_id: vaultID }).vault_id === vaultID ? { kind: "personal" } : s);
  for (let i = 0; i < todo.length; i += 200) {
    const batch = [];
    for (const d of todo.slice(i, i + 200)) {
      const data = Object.assign({}, d, { folder: await folderID(d.folder, common) });
      delete data.folderName;
      let id = newID.get(d.exportId);
      if (!id || used.has(id)) id = pz.uuid(); // (a file made by hand may name one twice)
      used.add(id);
      delete data.exportId;
      if (data.source) data.source = own(linked(data.source));
      if (Array.isArray(data.logins)) data.logins = data.logins.map((e) => (e.source ? Object.assign({}, e, { source: own(linked(e.source)) }) : e));
      const sealed = await pz.sealJSON(key, data, pz.AAD.item(vaultID, id));
      // the server refuses a whole batch for one item over its limit: such
      // an item is left out here and counted instead
      if (sealed.length > MAX_ITEM_DATA) { tooLarge++; continue; }
      batch.push({ id, vault_id: vaultID, data: sealed, key_version: keyVersion });
    }
    if (batch.length) await api("POST", "/api/items", { items: batch });
    done += batch.length;
    progress(t("Imported %d of %d…", done, todo.length));
  }
  await api("POST", "/api/account/event", { event: "import", count: done }).catch(() => {});
  await sync(S.revision);
  return { done, tooLarge };
}

// openExport asks for the way to export: everything, or only the items ids.
function openExport(ids) {
  const err = el("div", { class: "flash err", role: "alert", hidden: true });
  const master = el("input", { type: "password", autocomplete: "current-password", required: true });
  const fmtEnc = el("input", { type: "radio", name: "fmt", value: "enc", checked: true });
  const fmtCSV = el("input", { type: "radio", name: "fmt", value: "csv" });
  const p1 = el("input", { type: "password", autocomplete: "new-password", minlength: 12 });
  const p2 = el("input", { type: "password", autocomplete: "new-password" });
  const encPart = el("div", { class: "stack" }, el("label", null, t("Password for the export file"), p1), el("label", null, t("Repeat the password"), p2),
    el("p", { class: "small muted", text: t("Keep this password: without it the file cannot be opened. It does not have to be your master password.") }));
  const understood = el("input", { type: "checkbox" });
  const csvPart = el("div", { hidden: true }, el("div", { class: "callout warn" }, icon("alert"), el("div", { text: t("A CSV file is not encrypted: anyone who gets it can read all your passwords. Use it only to move to another program, and delete it right after.") })),
    el("p", { class: "small muted", text: t("CSV keeps logins and secure notes. Of cards, identities and SSH keys it keeps only the name, notes and fields; password history, passkeys, the connections of devices, files and documentation are left out.") }),
    el("label", { class: "check" }, understood, " " + t("I understand that this file is not protected.")));
  const sync2 = () => { encPart.hidden = !fmtEnc.checked; csvPart.hidden = fmtEnc.checked; };
  fmtEnc.addEventListener("change", sync2);
  fmtCSV.addEventListener("change", sync2);
  const go = button(t("Export"), { class: "primary", icon: "download" });
  go.addEventListener("click", async () => {
    err.hidden = true;
    const fail = (m) => { err.textContent = m; err.hidden = false; };
    if (fmtEnc.checked && (p1.value.length < 12 || p1.value !== p2.value)) return fail(p1.value !== p2.value ? t("The passwords do not match.") : t("The export password must have at least %d characters.", 12));
    if (!fmtEnc.checked && !understood.checked) return fail(t("Confirm that you understand the risk of an unencrypted file."));
    go.disabled = true;
    go.classList.add("loading");
    await nextFrame();
    try {
      // the salt and key derivation of now: they change with the master
      // password and with a stronger policy, also in another tab
      const acct = await myAccount();
      try {
        await api("POST", "/api/account/verify", { current_auth: await authFor(acct, master.value) });
      } catch (e) {
        throw e.status === 403 ? new Error(t("The current master password is wrong.")) : e;
      }
      // items of vaults with "use" rights only are not for reading: not exported
      const items = [...S.items.values()].filter((i) => i.data && !i.deleted_at && !isFolder(i) && !useOnly(i) && (!only || only.has(i.id)))
        .map((i) => Object.assign({}, i.data, { exportId: i.id, folderName: folderOf(i) ? folderPath(folderOf(i)).replace(/ \/ /g, "/") : "" }));
      if (fmtEnc.checked) {
        // The server records the export first (and refuses it when the policy forbids exports).
        await api("POST", "/api/account/event", { event: "export", count: items.length });
        const out = await exportEncrypted({ version: 1, exported_at: new Date().toISOString(), items }, p1.value, S.acct.policy_kdf || pz.DEFAULT_KDF);
        download("passzit-export-" + today() + ".json", out, "application/json");
      } else {
        await api("POST", "/api/account/event", { event: "export.plain", count: items.length });
        download("passzit-export-" + today() + ".csv", exportCSV(items), "text/csv");
      }
      master.value = p1.value = p2.value = "";
      d.close();
      toast(t("%d items exported.", items.length));
    } catch (e) {
      fail(e.message);
    } finally {
      go.disabled = false;
      go.classList.remove("loading");
    }
  });
  const only = ids ? new Set(ids) : null;
  const d = dialog(t("Export"), err,
    el("p", { class: "small muted", text: only ? t("The export holds the %d selected items. It is made in this browser.", only.size) : t("The export holds your items (not the trash). It is made in this browser.") }),
    ...([...S.vaults.values()].some((v) => v.kind === "shared" && v.rights === "use")
      ? [el("p", { class: "small muted", text: t("Items of team vaults where you may only use them (connect and fill) are not exported.") })] : []),
    el("label", null, t("Current master password"), master),
    el("label", { class: "check" }, fmtEnc, " " + t("Encrypted PassZit file (recommended)")),
    el("label", { class: "check" }, fmtCSV, " " + t("CSV file, unencrypted")),
    encPart, csvPart, el("div", { class: "row end" }, go));
}

// A vault left open in a background tab still locks; the keys of a closed
// tab are gone with its session storage.
window.addEventListener("pagehide", () => { if (!S.keys) clearKeys(); });

start();

// cardBrand names the card network from the first digits.
function cardBrand(number) {
  const n = (number || "").replace(/\D/g, "");
  if (/^4/.test(n)) return "Visa";
  if (/^(5[1-5]|2(2[2-9]|[3-6]\d|7[01]|720))/.test(n)) return "Mastercard";
  if (/^3[47]/.test(n)) return "American Express";
  if (/^(6011|65|64[4-9])/.test(n)) return "Discover";
  if (/^3(0[0-5]|[68])/.test(n)) return "Diners Club";
  if (/^35/.test(n)) return "JCB";
  if (/^62/.test(n)) return "UnionPay";
  if (/^(5[06-9]|6)/.test(n)) return "Maestro";
  return "";
}

// ---- rights in shared vaults

function rightsText(r) {
  return { use: t("You may use the items"), view: t("You may read the items"), edit: t("You may read and change the items"), manage: t("You manage this vault") }[r] || "";
}

function rightsOf(it) { return (S.vaults.get(it.vault_id) || {}).rights || "view"; }
function canEditItem(it) { return rightsOf(it) === "edit" || rightsOf(it) === "manage"; }
function useOnly(it) { return rightsOf(it) === "use"; }

// ---- who used an item of a shared vault (reported here, shown to managers)

let curItem = null; // the item the detail view shows

function reportUse(it, action) {
  if (!it || (S.vaults.get(it.vault_id) || {}).kind !== "shared") return;
  api("POST", "/api/items/" + it.id + "/access", { action }).catch(() => {});
}

function accessLog(it) {
  const v = S.vaults.get(it.vault_id) || {};
  if (v.kind !== "shared" || v.rights !== "manage") return null;
  const body = el("div", { class: "small" }, el("p", { class: "muted", text: t("Loading…") }));
  const d = el("details", { class: "vhist" }, el("summary", { text: t("Who used this item") }), body);
  d.addEventListener("toggle", async () => {
    if (!d.open) return;
    try {
      const list = await api("GET", "/api/items/" + it.id + "/access");
      const what = { show: t("showed the password"), copy: t("copied a secret"), fill: t("filled it in"), view: t("opened it"), connect: t("connected with it"),
        changed: t("changed the password"), restored: t("restored a former password"), rotated: t("changed the password on the device"), read: t("read it"), listed: t("read it with the whole vault") };
      const via = { web: t("web vault"), extension: t("browser extension"), console: t("from a MaxZit console (WatchZit)"), cli: t("command line"), service: "FullZit" };
      body.replaceChildren(list.length ? el("ul", null, ...list.map((a) => el("li", null, el("b", { text: a.email }), " " + (what[a.action] || a.action) + " · ",
        el("small", { class: "muted", text: [fmtDate(a.at), via[a.via] || "", a.device, a.ip].filter(Boolean).join(" · ") }), a.purpose ? el("div", { class: "small muted", text: t("Purpose, as FullZit gave it: %s", a.purpose) }) : null)))
        : el("p", { class: "muted", text: t("Nobody has used it yet.") }));
    } catch (e) { body.replaceChildren(el("p", { class: "muted", text: e.message })); }
  });
  return d;
}
