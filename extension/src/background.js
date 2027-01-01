// PassZit extension background: keeps the unlocked keys (in memory and in
// storage.session, which the browser never writes to disk and empties when
// it closes), syncs the encrypted vault, finds logins for the open site and
// fills them into the page when the user asks.
import * as pz from "./pz/crypto.js";
import { api, settings, saveSettings, call, loadTexts, t, sameServer, deviceName, consoleSecure, hostPattern, hostAllowed } from "./ext.js";
import { match, exact, parse, localNet } from "./domain.js";
import { newPasskey, sign as passkeySign, rpCheck } from "./passkeys.js";
import { parse as totpParse, code as totpCode } from "./pz/totp.js";
import { tidyItem, vaultKeyState, vaultKeySeen, signIns, signInData, withSignIn, hasKey } from "./pz/item.js";
import { sourceOf, targetOf, placesOf, credentials, borrow, choose, tidyChoices, offered } from "./pz/creds.js";

const S = {
  keys: null,        // { accountKey, privateKey, publicKey } as Uint8Array
  vaultKeys: new Map(),
  vaultWraps: new Map(), // vault id → how its key in vaultKeys was opened (wrapTag)
  vaultNames: new Map(), // id of a shared vault → its name (shown where a vault is picked)
  vaultVersions: new Map(), // vault id → key_version of the key in vaultKeys (sent with saves)
  older: new Map(),  // id → name of a shared vault whose earlier key came back (closed until the user accepts it)
  items: new Map(),  // id → { id, vault_id, revision, deleted_at, data }
  revision: 0,
  lockMinutes: 0,
  clipSeconds: 30,
  pending: [],       // save offers: { url, site, username, password, update: id|"" }
  personal: "",      // id of the own vault (new items go there)
  choices: {},       // which credentials the user takes for sign-ins without any (creds.js)
  choicesRev: 0,
  loaded: false,
  account: "",       // whose keys these are: server and e-mail (sameAccount)
  locks: 0,          // raised by lock(): what began before it stores nothing after it
  at: 0,             // when the vault here was last known to be the one of the server
  last: {},          // origin of a website → the login last filled there (memory only)
};

const accountOf = (s) => s.server + "|" + String(s.email || "").toLowerCase();

// still returns a check for work that waits for the server: after a lock
// (also when it was unlocked again meanwhile) it must not put keys or items
// back into memory.
function still() {
  const n = S.locks;
  return () => { if (S.locks !== n || !S.keys) throw Object.assign(new Error(t("The vault is locked")), { locked: true }); };
}

// ---- persistence across service-worker restarts

async function persist() {
  if (!S.keys) { await api.storage.session.remove("pz"); return; }
  const items = [...S.items.values()].map((i) => ({ id: i.id, vault_id: i.vault_id, revision: i.revision, deleted_at: i.deleted_at, raw: i.raw }));
  await api.storage.session.set({ pz: {
    keys: { a: pz.b64u(S.keys.accountKey), p: pz.b64u(S.keys.privateKey), u: pz.b64u(S.keys.publicKey) },
    vaults: [...S.vaultKeys.entries()].map(([id, k]) => [id, pz.b64u(k)]),
    wraps: [...S.vaultWraps.entries()],
    names: [...S.vaultNames.entries()],
    versions: [...S.vaultVersions.entries()],
    older: [...S.older.entries()],
    items, revision: S.revision, lock: S.lockMinutes, clip: S.clipSeconds, pending: S.pending, personal: S.personal, choices: S.choices, choicesRev: S.choicesRev, account: S.account,
  } });
}

// restore runs once per service worker start; every caller waits for the
// same run (events arrive while it decrypts).
let restoring = null;
function restore() {
  if (!restoring) restoring = restoreOnce();
  return restoring;
}

async function restoreOnce() {
  S.loaded = true;
  await loadTexts();
  const { pz: st, pzLast, pzAt } = await api.storage.session.get(["pz", "pzLast", "pzAt"]);
  S.at = Number(pzAt) || 0;
  S.last = pzLast && typeof pzLast === "object" ? pzLast : {};
  if (!st) return;
  S.keys = { accountKey: pz.unb64u(st.keys.a), privateKey: pz.unb64u(st.keys.p), publicKey: pz.unb64u(st.keys.u) };
  S.vaultKeys = new Map(st.vaults.map(([id, k]) => [id, pz.unb64u(k)]));
  S.vaultWraps = new Map(st.wraps || []);
  S.older = new Map(st.older || []);
  S.vaultNames = new Map(st.names || []);
  S.vaultVersions = new Map(st.versions || []);
  S.revision = st.revision;
  S.lockMinutes = st.lock;
  S.clipSeconds = st.clip;
  S.pending = (st.pending || []).map((p) => (p.updates ? p : Object.assign(p, { updates: p.update ? [p.update] : [] })));
  S.personal = st.personal || "";
  S.choices = tidyChoices({ list: st.choices });
  S.choicesRev = st.choicesRev || 0;
  S.account = st.account || "";
  S.items.clear();
  for (const it of st.items) {
    const d = await decryptItem(it);
    if (!S.keys) return; // locked meanwhile
    S.items.set(it.id, d);
  }
}

// ready is what every event waits for: the state is back, and the keys in
// memory belong to the account in the settings. With another server or
// account there (settings changed from outside), PassZit locks: nothing of
// this vault may go to that server.
async function ready() {
  await restore();
  if (S.keys && S.account !== accountOf(await settings())) await lock();
}

// Only the extension's own pages may read what it keeps: the unlocked keys
// (session) and the server, the device token, the consoles and the
// remembered answers (local; Chrome gives that to content scripts, so to a
// website that broke out of its page, unless told otherwise).
for (const area of [api.storage.session, api.storage.local]) {
  try { if (area.setAccessLevel) Promise.resolve(area.setAccessLevel({ accessLevel: "TRUSTED_CONTEXTS" })).catch(() => {}); } catch (e) { /* not in this browser */ }
}

// ---- vault data

async function server() {
  const s = await settings();
  if (!s.server || !s.token) throw new Error(t("You are signed out."));
  return s;
}

// wrapTag names how a vault key was opened: its kind and wrapped key. A
// cached key is used only while both stay the same, so a vault the server
// first sent as shared (a key it could seal to our public key) and later
// as personal is opened again, with the account key, and then fails.
const wrapTag = (v) => v.kind + " " + v.wrapped_key;

// Syncs take turns: an older answer must not overwrite a newer one. A lock
// starts a new queue, so an unlock never waits for a request of the time
// before it (that one ends at its next step, see still).
let syncQueue = Promise.resolve();
function sync(full) {
  const open = still(); // of the unlock that asked, also after the wait
  const run = syncQueue.then(() => { open(); return syncNow(full); });
  syncQueue = run.catch(() => {});
  return run;
}

async function syncNow(full) {
  const open = still();
  const s = await server();
  const since = full ? 0 : S.revision;
  const d = await call(s.server, s.token, "GET", "/api/sync" + (since ? "?since=" + since : ""));
  open();
  // A full sync follows vaults gained, lost or with a new key: open all again.
  const whole = full || d.full;
  if (whole) { S.items.clear(); S.vaultKeys.clear(); S.vaultWraps.clear(); S.vaultVersions.clear(); }
  S.older.clear();
  const seen = await accountMemory();
  open();
  let news = false;
  for (const v of d.vaults) {
    if (S.vaultWraps.get(v.id) !== wrapTag(v)) {
      S.vaultKeys.delete(v.id);
      S.vaultWraps.delete(v.id);
      try {
        const k = v.kind === "personal"
          ? await pz.open(S.keys.accountKey, v.wrapped_key, pz.AAD.vaultKey(v.id))
          : await pz.openSealed(S.keys.privateKey, S.keys.publicKey, v.wrapped_key, pz.AAD.vaultKey(v.id));
        open();
        // (servers before 0.9.11 name no version; what was seen still counts)
        if (v.kind === "shared" && (Number.isInteger(v.key_version) || seen.vaults[v.id])) {
          const h = (await keyHash(k)).slice(0, 22);
          const state = vaultKeyState(seen.vaults[v.id], v.key_version, h);
          if (state === "old") {
            let name = "";
            try { name = pz.fromUtf8(await pz.open(k, v.data, pz.AAD.vaultName(v.id))); } catch (e) { /* no name */ }
            open();
            S.older.set(v.id, name || t("Shared vault"));
            continue;
          }
          if (state === "new") { seen.vaults[v.id] = vaultKeySeen(seen.vaults[v.id], v.key_version, h); news = true; }
        }
        open();
        S.vaultKeys.set(v.id, k);
        S.vaultWraps.set(v.id, wrapTag(v));
      } catch (e) { if (e.locked) throw e; /* else: not ours to open */ }
    }
    open();
    if (Number.isInteger(v.key_version)) S.vaultVersions.set(v.id, v.key_version);
    const k = S.vaultKeys.get(v.id);
    if (v.kind === "shared" && k && v.data) {
      let name = "?";
      try { name = pz.fromUtf8(await pz.open(k, v.data, pz.AAD.vaultName(v.id))); } catch (e) { /* damaged */ }
      open();
      S.vaultNames.set(v.id, name);
    }
  }
  if (news) await saveAccountMemory(seen);
  open();
  // The own vault (where new logins, codes and passkeys go) is one whose
  // key opened with the account key: never one the server only calls
  // personal. It changes only after a full sync; two of them: none.
  const own = d.vaults.filter((v) => v.kind === "personal" && S.vaultWraps.get(v.id) === wrapTag(v)).map((v) => v.id);
  const next = own.length === 1 ? own[0] : "";
  if (next !== S.personal) {
    if (!whole) return syncNow(true);
    S.personal = next;
  }
  for (const id of d.removed) S.items.delete(id);
  for (const it of d.items) {
    const x = await decryptItem({ id: it.id, vault_id: it.vault_id, revision: it.revision, deleted_at: it.deleted_at, raw: it.data });
    open();
    S.items.set(it.id, x);
  }
  // a full sync replaced everything: what was known beyond it is gone
  S.revision = whole ? d.revision : Math.max(S.revision, d.revision);
  if (whole) await loadChoices().catch(() => {}); // read again when a question comes up
  open();
  recheckPending();
  await persist();
  await current();
  badge().catch(() => {});
}

// current notes that the vault here is the one of the server now.
async function current() {
  S.at = Date.now();
  await api.storage.session.set({ pzAt: S.at }).catch(() => {});
}

async function decryptItem(it) {
  const k = S.vaultKeys.get(it.vault_id);
  let data = null;
  if (k) {
    try { data = tidyItem(await pz.openJSON(k, it.raw, pz.AAD.item(it.vault_id, it.id))); } catch (e) { /* damaged */ }
  }
  return Object.assign({}, it, { data });
}

// ---- what this browser remembers of the account it is connected with, so
// that a changed server is noticed: the own public key (it never changes)
// and the newest key of each shared vault. Signing out here or connecting
// again through the web vault forgets it.

async function keyHash(k) { return pz.b64u(new Uint8Array(await crypto.subtle.digest("SHA-256", k))); }

async function accountMemory() {
  const s = await settings();
  const { accounts } = await api.storage.local.get({ accounts: {} });
  const a = accounts[s.server + "|" + String(s.email || "").toLowerCase()] || {};
  return { own: a.own || "", vaults: a.vaults || {} };
}

async function saveAccountMemory(a) {
  const s = await settings();
  const { accounts } = await api.storage.local.get({ accounts: {} });
  accounts[s.server + "|" + String(s.email || "").toLowerCase()] = a;
  await api.storage.local.set({ accounts });
}

// maybeSync gets what changed on the server. It never throws: it returns
// null, or why the vault here may be older ({ error, at, network }).
async function maybeSync() {
  const n = S.locks;
  try {
    const s = await server();
    const { revision } = await call(s.server, s.token, "GET", "/api/revision");
    if (S.locks !== n) return null;
    if (revision > S.revision) await sync(false);
    else await current();
    return null;
  } catch (e) {
    // (an answer for the sign-in before a lock says nothing about this one)
    if (e.status === 401 && S.locks === n) await signedOut();
    return e.locked ? null : stale(e);
  }
}

const stale = (e) => ({ error: e.message || String(e), at: S.at || 0, network: e.code === "network" });

// The popup does not wait long for a server that does not answer: it shows
// what is here and says so (the request goes on meanwhile).
const POPUP_WAIT = 5000;
function syncSoon() {
  let timer = 0;
  const late = new Promise((r) => { timer = setTimeout(() => r(stale(Object.assign(new Error(t("The server does not answer.")), { code: "network" }))), POPUP_WAIT); });
  return Promise.race([maybeSync(), late]).finally(() => clearTimeout(timer));
}

// personalVault: new items go into the own vault, never a team vault.
function personalVault() {
  if (!S.personal || !S.vaultKeys.has(S.personal)) throw new Error(t("Your own vault is not loaded yet. Try again in a moment."));
  return S.personal;
}

// vaultName names the vault of an item where the user picks between vaults
// (a shared vault's manager can put anything into it).
function vaultName(id) {
  return id === S.personal ? t("My vault") : S.vaultNames.get(id) || t("Shared vault");
}

let noKeyVersion = false; // the server (before 0.9.11) takes no key_version

// saveItem seals an item with its vault's key and names that key's version:
// a vault whose key was rotated meanwhile answers 409 stale_key, then the
// vault is synced again (new key) and the item sealed once more.
async function saveItem(item, data, again) {
  const n = S.locks;
  const s = await server();
  const vaultID = item.vault_id || personalVault();
  const key = S.vaultKeys.get(vaultID);
  if (!key) throw new Error(t("This vault cannot be opened."));
  // checked here for every save, also the second try after a new key
  if (!(await vaultAccepted(vaultID))) throw Object.assign(new Error(t("Confirm that this goes into the shared vault.")), { status: 428 });
  const id = item.id || pz.uuid();
  const raw = await pz.sealJSON(key, data, pz.AAD.item(vaultID, id));
  const body = { vault_id: vaultID, data: raw, revision: item.revision || 0 };
  if (S.vaultVersions.has(vaultID) && !noKeyVersion) body.key_version = S.vaultVersions.get(vaultID);
  let res;
  try {
    res = await call(s.server, s.token, "PUT", "/api/items/" + id, body);
  } catch (e) {
    // a server before 0.9.11 refuses the unknown field: saved without it.
    // Remembered only when that save works (any other bad request, such
    // as a too large item, fails again and changes nothing).
    if (e.status === 400 && e.code === "bad_request" && "key_version" in body) {
      delete body.key_version;
      res = await call(s.server, s.token, "PUT", "/api/items/" + id, body);
      noKeyVersion = true;
    } else {
      if (again || e.status !== 409 || e.code !== "stale_key") throw e;
      await sync(true);
      const cur = item.id ? S.items.get(item.id) : null;
      if (item.id && !cur) throw new Error(t("Not found."));
      // the new key gave every item a new revision: only its content tells
      // whether somebody changed it since this change was begun
      if (cur && JSON.stringify(cur.data) !== JSON.stringify(item.data)) throw new Error(t("This item was changed in the meantime. Open it again and repeat the change."));
      // a new item goes to the own vault as it is known after the sync
      return saveItem(cur ? Object.assign({}, item, { vault_id: cur.vault_id, revision: cur.revision }) : item, data, true);
    }
  }
  if (S.locks !== n || !S.keys) return; // saved; locked meanwhile: it comes with the next sync
  S.items.set(id, { id, vault_id: vaultID, revision: res.revision, deleted_at: null, raw, data });
  // S.revision says "all up to here is known": it moves only when nothing
  // lies in between, or a change of another device would never be fetched
  if (res.revision === S.revision + 1) S.revision = res.revision;
  await persist();
}

// ---- locking

// armLock (re)starts the inactivity lock; 0 minutes: no automatic lock
// (the keys stay in storage.session until the browser closes).
function armLock() {
  if (S.lockMinutes > 0) api.alarms.create("pz-lock", { delayInMinutes: S.lockMinutes });
  else api.alarms.clear("pz-lock");
}

// lock forgets the keys, the vault and the waiting save offers (captured
// passwords do not outlive the unlock, nor go to another account linked
// later); offers captured while locked wait for the next unlock.
async function lock() {
  S.locks++;
  syncQueue = Promise.resolve();
  S.keys = null;
  S.account = "";
  cycle = null;
  S.pending = [];
  S.personal = "";
  S.vaultKeys.clear();
  S.vaultWraps.clear();
  S.vaultNames.clear();
  S.vaultVersions.clear();
  S.older.clear();
  S.items.clear();
  S.choices = {};
  S.choicesRev = 0;
  S.revision = 0;
  await api.alarms.clear("pz-lock");
  await api.alarms.clear("pz-sync");
  await dropCode();
  await persist();
  await badge();
}

// lockPages locks the web vault of the server in the tabs of this browser:
// one lock for both, when the user locks or signs out here. (Not when the
// time without use is over: the web vault counts its own, somebody may be
// working there.) The pages listen on this channel for each other, those of
// servers before 0.9.23 too. A page that is away now (a sleeping tab, one
// that shows another site) hears of it from bridge.js when it comes back.
async function lockPages() {
  await api.storage.local.set({ lockedAt: Date.now() });
  const s = await settings();
  if (!s.server) return;
  const origins = sameServer(s.server);
  const tabs = await api.tabs.query({ url: origins.map(hostPattern) }).catch(() => []);
  // (a tab that hangs does not hold up the lock here)
  await Promise.race([new Promise((r) => setTimeout(r, 1000)), Promise.all(tabs.filter((tab) => !tab.discarded).map((tab) => api.scripting.executeScript({
    target: { tabId: tab.id, frameIds: [0] }, world: "MAIN", injectImmediately: true, args: [origins],
    func: (own) => {
      if (!own.includes(location.origin)) return;
      const c = new BroadcastChannel("pz-tabs");
      c.postMessage({ type: "lock", ext: true });
      c.close();
    },
  }).catch(() => {})))]);
}

// lastLock is when the user last locked here or signed out (lockPages). A time
// that is still to come says nothing: the clock was set back.
async function lastLock() {
  const at = Number((await api.storage.local.get({ lockedAt: 0 })).lockedAt) || 0;
  return at <= Date.now() ? at : 0;
}

// tellLogout ends the device token of a former sign-in on the server. The
// user is not kept waiting long for it.
async function tellLogout(s) {
  if (!s.server || !s.token) return;
  await call(s.server, s.token, "POST", "/api/ext/logout", undefined, 5000).catch(() => {});
}

async function signedOut() {
  await lock(); // also drops the save offers: they do not outlive the account
  await forgetLast();
  await saveSettings({ token: "" });
}

// ---- the sign-ins of the items. An item may hold several (a web console
// and SSH of one device, item.js); here each is an item of its own: its data
// has only its own user name, password, addresses and connection, so nothing
// of one can go where another belongs. Its id is the id of the item, for a
// further sign-in with "#" and the id of the sign-in.

function pickSignIn(it, sign, data) {
  return Object.assign({}, it, { id: sign ? it.id + "#" + sign : it.id, data, base: it, sign });
}

// signIn is the sign-in with this id, or null.
function signIn(id) {
  const [item, sign = "", more] = String(id || "").split("#");
  const it = S.items.get(item);
  if (!it || !it.data || more !== undefined) return null;
  const data = signInData(it.data, sign);
  return data ? pickSignIn(it, sign, data) : null;
}

// allSignIns lists those of all items that are not in the trash; several
// tells whether the item has others too. A member of a shared vault can
// write an item with thousands: only the first ones are looked at (they
// all stay in the item).
const MAX_LISTED = 100;
function* allSignIns() {
  for (const it of S.items.values()) {
    if (!it.data || it.deleted_at || it.data.type === "folder") continue;
    const all = signIns(it.data);
    for (const s of all.slice(0, MAX_LISTED)) yield Object.assign(pickSignIn(it, s.id, s.data), { several: all.length > 1 });
  }
}

// saveSignIn saves the changed data of a sign-in in its item; the other
// sign-ins stay as they are.
function saveSignIn(it, data) { return saveItem(it.base, withSignIn(it.base.data, it.sign, data)); }

// connectionOf is where the connection of a sign-in goes and as whom: what a
// question shows. The item may change while the user reads it, so the answer
// holds only while this is still the same.
function connectionOf(it) {
  const c = it && !it.deleted_at && it.data.connect;
  return c && c.tool ? JSON.stringify([it.id, it.vault_id, c.tool, c.host || "", c.port || 0, userOf(it.data), it.from ? it.from.ref : ""]) : "";
}

const userOf = (d) => (d.login && d.login.username) || (d.connect && d.connect.user) || "";

// ---- credentials from elsewhere (creds.js): a sign-in may hold none and
// take those the user chose for it, on this or another device

async function loadChoices() {
  const open = still();
  const s = await server();
  let r;
  try { r = await call(s.server, s.token, "GET", "/api/account/choices"); } catch (e) {
    if (e.status !== 404) throw e; // a server before 0.9.19 keeps none
    open();
    S.choices = {}; S.choicesRev = -1;
    return;
  }
  let d = null;
  if (r.data) { try { d = await pz.openJSON(S.keys.accountKey, r.data, pz.AAD.choices()); } catch (e) { /* damaged: asked again */ } }
  open();
  S.choices = tidyChoices(d);
  S.choicesRev = r.revision;
}

// remember notes for an item which credentials the user takes.
async function remember(it, ref) {
  const open = still();
  for (let i = 0; S.choicesRev >= 0; i++) {
    const next = choose(S.choices, it.base, it.sign, it.data, ref, new Date().toISOString());
    try {
      const s = await server();
      const r = await call(s.server, s.token, "PUT", "/api/account/choices", { data: await pz.sealJSON(S.keys.accountKey, { v: 1, list: next }, pz.AAD.choices()), revision: S.choicesRev });
      open();
      S.choices = next;
      S.choicesRev = r.revision;
      await persist();
      return;
    } catch (e) {
      if (i >= 3 || e.status !== 409) throw e;
      await loadChoices();
    }
  }
}

// lookup is what to use for a sign-in now, without a question (creds.js).
function lookup(it, use) { return credentials(S.items, it.base, it.sign, it.data, S.choices, use); }

// withCreds is the sign-in with the credentials it uses: its own, or those
// chosen before or just now (use, a reference). Otherwise the error has the
// status 424: the caller asks the user which ones. target: what the user saw
// when they chose; the item may have changed since.
async function withCreds(it, use, target) {
  if (!sourceOf(it.data)) return it;
  if (use && target !== undefined && target !== targetOf(it.data)) throw new Error(t("This item was changed in the meantime. Open it again and repeat the change."));
  let r = lookup(it, use);
  if (r.state !== "ready" && !use) { await loadChoices().catch(() => {}); r = lookup(it); }
  if (r.state !== "ready") throw Object.assign(new Error(use ? t("Not found.") : t("Choose the credentials.")), { status: 424 });
  return Object.assign({}, it, { data: borrow(it.data, r.from), from: r.from });
}

const credName = (f) => (f.it.data.name || "?") + (userOf(f.data) ? " (" + userOf(f.data) + ")" : "");

// credList is what the user can choose for a sign-in, for the popup.
function credList(it) {
  const r = lookup(it);
  return { pre: r.from ? r.from.ref : "", gone: r.state === "gone" ? r.name || "?" : "",
    name: it.data.name || "", shared: it.vault_id !== S.personal, places: placesOf(it.data),
    list: offered(S.items, it.base, it.sign, it.data).slice(0, 2000).map((x) => ({ ref: x.ref, name: x.it.data.name || "", user: userOf(x.data), label: x.data.label || "", key: hasKey(x.data), first: x.first, vault: vaultName(x.it.vault_id) })) };
}


// ---- matching

// signKind is the kind of a sign-in: its program, "web" or "".
function signKind(d) {
  return d.connect && d.connect.tool ? d.connect.tool : (d.login && d.login.urls || []).some(Boolean) ? "web" : "";
}

function pagePath(u) {
  try { return new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(u) ? u : "https://" + u).pathname.replace(/\/+$/, ""); } catch (e) { return ""; }
}

// nearness of a saved website to a page: 2 the very address, 1 its host and
// port, 0 another one.
function nearness(u, url) {
  const a = parse(u), b = parse(url);
  if (!a || !b || a.host !== b.host) return 0;
  return pagePath(u) === pagePath(url) ? 2 : 1;
}

// addressOf tells sign-ins with the same user name apart: the address of the
// connection, or the website (the one closest to the page url).
function addressOf(d, url) {
  if (d.connect && d.connect.tool) return ((d.connect.host || "") + (d.connect.port ? ":" + d.connect.port : "")).slice(0, 120);
  const urls = (d.login && d.login.urls || []).filter((u) => parse(u));
  const u = url ? urls.slice().sort((a, b) => nearness(b, url) - nearness(a, url))[0] : urls[0];
  return u ? (parse(u).host + pagePath(u)).slice(0, 120) : "";
}

function summary(it, how, url) {
  // credentials from elsewhere: those chosen before, else it has to be asked
  const src = sourceOf(it.data), r = src ? lookup(it) : null;
  const d = r && r.state === "ready" ? borrow(it.data, r.from) : it.data;
  const c = d.connect && d.connect.tool ? { tool: d.connect.tool, host: d.connect.host || "", port: d.connect.port || 0 } : null;
  return { id: it.id, name: d.name || "", username: d.login && d.login.username || (c && d.connect.user) || "", type: d.type, match: how || "", label: d.label || "",
    creds: src ? { kind: src.kind, name: src.name || "", ask: r.state !== "ready" } : null,
    vault: it.vault_id === S.personal ? "" : vaultName(it.vault_id),
    kind: hasKey(d) ? "sshkey" : signKind(d) || "cred",
    site: (parse((d.login && d.login.urls || [])[0]) || {}).hostname || (c ? c.host : ""), hasPassword: !!(d.login && d.login.password), hasTotp: !!(d.login && d.login.totp), favorite: !!d.favorite, connect: c,
    // which one it is, for items with several
    sign: it.several ? signKind(d) : "", address: addressOf(d, url) };
}

// devicesFor lists the items that belong to a device: a connection to its
// address, or a website on it (any port or scheme).
function devicesFor(host) {
  const h = (host || "").toLowerCase().replace(/^\[|\]$/g, "");
  if (!h) return [];
  const out = [];
  for (const it of allSignIns()) {
    const d = it.data;
    const hosts = (d.login && d.login.urls || []).map((u) => ((parse(u) || {}).hostname || "").toLowerCase().replace(/^\[|\]$/g, ""));
    if (d.connect && d.connect.host) hosts.push(d.connect.host.toLowerCase().replace(/^\[|\]$/g, ""));
    if (hosts.includes(h)) out.push(summary(it, "device"));
  }
  return out.sort((a, b) => a.name.localeCompare(b.name, undefined, { sensitivity: "base" }));
}

// deviceHint reads the address a monitoring page names for the device it
// shows (<meta name="passzit-device" content="…">, e.g. WatchZit's device
// page). Only that one value is read from the page.
async function deviceHint(tab) {
  try {
    const [r] = await api.scripting.executeScript({ target: { tabId: tab.id, frameIds: [0] },
      func: () => { const m = document.querySelector('meta[name="passzit-device"]'); return m ? String(m.content).slice(0, 255) : ""; } });
    const v = r && typeof r.result === "string" ? r.result.trim() : "";
    return /^[A-Za-z0-9.:\-\[\]]{1,255}$/.test(v) ? v : "";
  } catch (e) { return ""; }
}

// consoleHint tells whether the page looks like a MaxZit console (WatchZit):
// "Open with" buttons or its device tag. Only that yes/no is read.
async function consoleHint(tab) {
  try {
    const [r] = await api.scripting.executeScript({ target: { tabId: tab.id, frameIds: [0] },
      func: () => !!document.querySelector('[data-open-tool], meta[name="passzit-device"], meta[name="maxzit-console"]') });
    return !!(r && r.result);
  } catch (e) { return false; }
}

// ---- remote connections through passzit-helper (native messaging)

const HELPER = "com.maxzit.passzit";

async function helperAllowed() {
  try { return await api.permissions.contains({ permissions: ["nativeMessaging"] }); } catch (e) { return false; }
}

async function connectItem(id, via, use, target) {
  const own = S.keys ? signIn(id) : null;
  if (!own || !own.data.connect || own.deleted_at) throw new Error(t("Not found."));
  if (!(await helperAllowed())) throw new Error(t("Switch on \"Open connections\" in the settings first."));
  armLock();
  const it = await withCreds(own, use, target);
  const d = it.data, c = d.connect;
  const msg = { v: 1, tool: c.tool, host: c.host, port: c.port || 0, user: userOf(d) };
  // a key or a password, never both: of an item with both each has a
  // sign-in of its own
  if (hasKey(d)) { msg.key = d.ssh.privateKey || ""; msg.passphrase = d.ssh.passphrase || ""; } else if (d.login) msg.password = d.login.password || "";
  let res;
  try {
    res = await api.runtime.sendNativeMessage(HELPER, msg);
  } catch (e) {
    throw new Error(t("The MaxZit Launcher does not answer. Install it and pair this browser (Launcher in the web vault)."));
  }
  if (!res || !res.ok) throw new Error((res && res.error) || t("The connection could not be opened."));
  reportUse(it.base.id, "connect", via);
  if (it.from) reportUse(it.from.it.id, "connect", via);
  if (res.copy === "password" || res.copy === "passphrase") {
    const value = res.copy === "password" ? msg.password : msg.passphrase;
    await copied(value);
    return { copy: res.copy, value, clip: S.clipSeconds };
  }
  return { ok: true };
}

function matchesFor(url) {
  const out = [];
  for (const it of allSignIns()) {
    const d = it.data;
    if (d.type !== "login" || !d.login) continue;
    let best = "", same = false, saved = "";
    for (const u of d.login.urls || []) {
      const m = match(u, url);
      if (m === "host" && best !== "host") { best = "host"; saved = (parse(u) || {}).host || ""; }
      if (m === "site" && !best) { best = "site"; saved = (parse(u) || {}).host || ""; }
      if (m === "host" && exact(u, url)) { same = true; break; }
    }
    // exact: this very host and port (filled without asking); other hosts
    // of the site and other ports are listed, but filling them asks first
    // (savedHost: the address it was saved for)
    const near = Math.max(0, ...(d.login.urls || []).map((u) => nearness(u, url)));
    if (best) out.push(Object.assign(summary(it, best, url), { exact: same, near, own: it.vault_id === S.personal, savedHost: saved, localNet: best === "host" && localNet(url) }));
  }
  // the best one first, the shortcut takes it: saved for this very address,
  // with credentials, last filled here by this user, of the own vault, for
  // this very page. (The page counts last: a member of a shared vault could
  // save a login for it to get in front of the user's own.)
  const last = S.last[(parse(url) || {}).origin];
  const rank = (m) => [m.exact, !(m.creds && m.creds.ask), m.match === "host", m.id === last, m.own, m.near === 2].map((x) => (x ? "0" : "1")).join("");
  return out.map((m) => [rank(m), m]).sort(([a, x], [b, y]) => (a < b ? -1 : a > b ? 1 : 0) || x.name.localeCompare(y.name, undefined, { sensitivity: "base" }) || x.id.localeCompare(y.id)).map(([, m]) => m);
}

// noteLast remembers which login was filled on a website, until the browser
// closes or this browser is signed out.
async function noteLast(origin, id) {
  delete S.last[origin];
  S.last[origin] = id;
  const all = Object.keys(S.last);
  for (const k of all.slice(0, Math.max(0, all.length - 200))) delete S.last[k];
  await api.storage.session.set({ pzLast: S.last }).catch(() => {});
}

async function forgetLast() {
  S.last = {};
  await api.storage.session.remove("pzLast").catch(() => {});
}

function search(q) {
  const f = (q || "").toLowerCase().trim();
  const out = [];
  for (const it of allSignIns()) {
    const d = it.data;
    const hay = [d.name, d.label, (sourceOf(d) || {}).name, d.login && d.login.username, ...(d.login && d.login.urls || []), d.connect && d.connect.host].join("\n").toLowerCase();
    if (!f || hay.includes(f)) out.push(summary(it));
  }
  return out.sort((a, b) => a.name.localeCompare(b.name, undefined, { sensitivity: "base" })).slice(0, 200);
}

async function activeTab() {
  const [tab] = await api.tabs.query({ active: true, currentWindow: true });
  return tab;
}

// tabURL is the address of a tab's page. Firefox gives tabs.get no URL
// without the "tabs" permission; then the page itself tells it (the same
// script access the filling needs).
async function tabURL(tab) {
  if (!tab) return "";
  if (tab.url) return tab.url;
  // Right after a page loads, Firefox may not run scripts in it yet: retry briefly.
  for (let i = 0; i < 5; i++) {
    try {
      const [r] = await api.scripting.executeScript({ target: { tabId: tab.id, frameIds: [0] }, func: () => location.href });
      if (r && typeof r.result === "string" && r.result) return r.result;
    } catch (e) { /* not yet */ }
    await new Promise((res) => setTimeout(res, 200));
  }
  return "";
}

// ---- filling: functions that run in the page's isolated world. They
// check that the page is still the one the login was chosen for, fill
// only visible, editable fields (fields.js), and report what they did.

async function inPage(tabId, func, args) {
  const target = { tabId, frameIds: [0] };
  await api.scripting.executeScript({ target, files: ["fields.js"] });
  const [r] = await api.scripting.executeScript({ target, func, args });
  return r && r.result;
}

function pzFill(expectedOrigin, username, password, code) {
  // location.origin comes from the address; self.origin is the document's
  // real origin ("null" for a sandboxed page, which gets nothing)
  if (location.origin !== expectedOrigin || self.origin !== expectedOrigin) return { ok: false, reason: "origin" };
  const { usable, textual, codeWord, userField, clearCode, putCode, setValue } = globalThis.pzFields;
  const inputs = usable();
  const pw = inputs.filter((i) => i.type === "password");
  const looksUser = (i) => i.type === "email" || /username|email/.test(i.autocomplete || "") ||
    /user|login|mail|account|benutzer|korisn/i.test((i.name || "") + " " + (i.id || "") + " " + (i.placeholder || "") + " " + (i.getAttribute("aria-label") || ""));
  const target = pw.find((p) => !/new|confirm|repeat/i.test((p.autocomplete || "") + (p.name || "") + (p.id || ""))) || pw[0];
  // A page that asks for the one-time code (after the password): one field,
  // or one box per digit.
  if (!target && code) {
    const words = (i) => (i.name || "") + " " + (i.id || "") + " " + (i.placeholder || "") + " " + (i.getAttribute("aria-label") || "");
    const codeLike = (i) => (textual(i) || i.type === "number") && !looksUser(i);
    const otp = inputs.find((i) => i.autocomplete === "one-time-code") ||
      inputs.find((i) => codeLike(i) && /otp|totp|2fa|mfa|one.?time|verif|auth.*code|security.?code|passcode|token|\bcode\b|kod/i.test(words(i)));
    const boxes = inputs.filter((i) => codeLike(i) && i.maxLength === 1);
    if (otp && otp.maxLength !== 1) {
      setValue(otp, code);
      return { ok: true, code: true };
    }
    if (boxes.length === code.length) {
      boxes.forEach((b, i) => setValue(b, code[i]));
      return { ok: true, code: true };
    }
  }
  let user = null;
  if (target) {
    const scope = target.form ? inputs.filter((i) => i.form === target.form) : inputs;
    // (a user name never goes into a field for a one-time code)
    user = userField(scope.filter((i) => i !== target && textual(i) && (target.compareDocumentPosition(i) & Node.DOCUMENT_POSITION_PRECEDING)).reverse());
  } else {
    user = inputs.find((i) => textual(i) && looksUser(i) && !codeWord(i)) || null; // a page that asks for the user name first
  }
  // all on one page: the code goes along when its field is certain
  const hit = target && password && code ? clearCode(target.form, true) : null;
  if (user && username) setValue(user, username);
  if (target && password) setValue(target, password);
  const done = putCode(hit, code);
  return { ok: !!(user || target), user: !!(user && username), pass: !!(target && password), code: done };
}

// ---- the one-time code on the next page or the next step of the page
//
// After a Fill that put a password in, the code follows by itself once the
// same tab asks for it on the same website: within two minutes, once, and
// only into the one field that without doubt wants the code of an
// authenticator app (clearCode). What waits is kept here (which tab,
// website, login, until when; never the code). The script in the page only
// tells that such a field is there: the code is made at that moment.
const CODE_MS = 2 * 60 * 1000;
let codeBusy = false;

async function dropCode() { await api.storage.session.remove("pzCode").catch(() => {}); }

async function waitingCode() {
  const { pzCode } = await api.storage.session.get("pzCode").catch(() => ({}));
  if (!pzCode) return null;
  const left = pzCode.until - Date.now();
  if (left > 0 && left <= CODE_MS && S.keys) return pzCode;
  await dropCode();
  return null;
}

// watchCode starts the script in the tab; a tab it may not run in (another
// website; in Firefox any new page, without access to all websites) ends
// the waiting.
async function watchCode(w) {
  for (let i = 0; i < 3; i++) {
    try {
      const r = await inPage(w.tab, pzWatchCode, [w.origin, Math.max(0, w.until - Date.now()), w.pages <= 1]);
      if (r !== "watching") await dropCode();
      return;
    } catch (e) { await new Promise((res) => setTimeout(res, 300)); } // Firefox: not yet
  }
  await dropCode();
}

function pzWatchCode(origin, ms, after) {
  if (location.origin !== origin || self.origin !== origin) return "away";
  if (globalThis.pzCodeStop) globalThis.pzCodeStop();
  const ext = globalThis.browser && globalThis.browser.runtime ? globalThis.browser : globalThis.chrome;
  let timer = 0;
  const look = () => {
    timer = 0;
    if (!globalThis.pzFields.clearCode(undefined, after)) return;
    stop();
    ext.runtime.sendMessage({ type: "codeField" }).catch(() => {});
  };
  const soon = () => { if (!timer) timer = setTimeout(look, 200); };
  const seen = new MutationObserver(soon);
  const every = setInterval(soon, 1000); // (what appears by a style alone)
  const end = setTimeout(() => stop(), ms);
  function stop() { seen.disconnect(); clearInterval(every); clearTimeout(end); clearTimeout(timer); globalThis.pzCodeStop = null; }
  globalThis.pzCodeStop = stop;
  seen.observe(document.documentElement, { childList: true, subtree: true });
  soon();
  return "watching";
}

// pzPutCode fills the code and says so in the page for a moment.
function pzPutCode(origin, code, note, after) {
  if (location.origin !== origin || self.origin !== origin) return false;
  const { clearCode, putCode } = globalThis.pzFields;
  if (!putCode(clearCode(undefined, after), code)) return false;
  const host = document.createElement("div");
  const box = document.createElement("div");
  box.textContent = note;
  box.style.cssText = "position:fixed;right:16px;bottom:16px;z-index:2147483647;max-width:320px;padding:10px 14px;border-radius:10px;background:#1e1b4b;color:#fff;font:14px/1.4 system-ui,sans-serif;box-shadow:0 4px 16px rgba(0,0,0,.35);pointer-events:none";
  host.attachShadow({ mode: "closed" }).append(box);
  document.documentElement.append(host);
  setTimeout(() => host.remove(), 4000);
  return true;
}

// codeField: the script in the page found the field.
async function codeField(sender) {
  if (codeBusy) return false;
  codeBusy = true;
  try {
    const w = await waitingCode();
    const page = senderPage(sender);
    if (!w || !page || !sender.tab || sender.tab.id !== w.tab || sender.frameId !== 0 || page.origin !== w.origin) return false;
    await dropCode(); // used up before it is made
    const own = signIn(w.id);
    // the login as it was filled, or nothing
    if (!own || own.deleted_at || own.base.revision !== w.rev || !own.data.login || !(own.data.login.urls || []).some((u) => exact(u, page.href))) return false;
    if ((await settings()).fillCode === false) return false;
    const it = await withCreds(own, w.ref);
    if ((it.from ? it.from.ref : "") !== w.ref || (it.from ? it.from.it.revision : 0) !== w.fromRev) return false;
    const code = await currentCode(it);
    if (!code || !S.keys) return false;
    if (!(await inPage(w.tab, pzPutCode, [w.origin, code, t("PassZit filled in the one-time code."), w.pages <= 1]))) return false;
    // the popup put the code on the clipboard: not needed any more
    const { pzClipKind } = await api.storage.session.get("pzClipKind").catch(() => ({}));
    if (pzClipKind === "totp") { await api.alarms.clear("pz-clip"); await clearClipboard(); }
    return true;
  } finally { codeBusy = false; }
}

// currentCode is the one-time code of a login ("" without a key).
async function currentCode(it) {
  try {
    const cfg = totpParse(it.data.login && it.data.login.totp);
    return cfg ? (await totpCode(cfg)).value : "";
  } catch (e) { return ""; }
}

// fill puts a login into the page. Without "anyHost" (the user confirmed
// in the popup that this login of another host or port of the site goes
// here) only a login saved for this very host and port is filled.
// origin: the website the user saw in the popup; the tab may show another
// one by the time of the click.
async function fill(id, tabId, anyHost, use, target, origin) {
  let it = S.keys ? signIn(id) : null;
  if (!it || !it.data.login) throw new Error(t("Not found."));
  const tab = tabId ? await api.tabs.get(tabId) : await activeTab();
  const url = await tabURL(tab);
  const page = parse(url);
  if (!page) throw new Error(t("This page cannot be filled."));
  if ((origin || anyHost) && origin !== page.origin) throw new Error(t("The page changed. Try again."));
  const urls = it.data.login.urls || [], here = urls.some((u) => exact(u, url));
  if (!urls.some((u) => match(u, url))) throw new Error(t("This login does not belong to this website."));
  if (!anyHost && !here) throw new Error(t("This login was saved for another address of this website. Fill it from the PassZit window."));
  it = await withCreds(it, use, target);
  const r = await inPage(tab.id, pzFill, [page.origin, it.data.login.username || "", it.data.login.password || "", await currentCode(it)]);
  armLock();
  if (!r || !r.ok) throw new Error(r && r.reason === "origin" ? t("The page changed. Try again.") : t("No sign-in fields were found on this page."));
  // Uses of items in shared vaults are logged for their managers (the
  // server ignores personal items).
  reportUse(it.base.id, "fill");
  if (it.from) reportUse(it.from.it.id, "fill");
  await noteLast(page.origin, id);
  await dropCode();
  if (r.pass && !r.code && here && it.data.login.totp && S.keys && consoleSecure(new URL(page.origin)) && (await settings()).fillCode !== false) {
    const w = { tab: tab.id, origin: page.origin, id, rev: it.base.revision, ref: it.from ? it.from.ref : "", fromRev: it.from ? it.from.it.revision : 0, until: Date.now() + CODE_MS,
      pages: tab.status === "loading" ? -1 : 0 }; // pages loaded since then: 1 is the one after the login
    await api.storage.session.set({ pzCode: w });
    watchCode(w).catch(() => {});
  }
  return r;
}

// ---- cards and addresses: filled only when the user picks one in the
// popup, only into the top page and only over HTTPS (or on this computer)

// formItems lists the cards and identities of the vault for the popup.
function formItems() {
  const out = [];
  for (const it of S.items.values()) {
    const d = it.data;
    if (!d || it.deleted_at) continue;
    if (d.type === "card" && d.card) {
      const last = String(d.card.number || "").replace(/\D/g, "").slice(-4);
      out.push({ id: it.id, type: "card", name: d.name || "", hint: [d.card.brand, last ? "•••• " + last : ""].filter(Boolean).join(" ") });
    } else if (d.type === "identity" && d.identity) {
      const p = d.identity;
      out.push({ id: it.id, type: "identity", name: d.name || "", hint: [p.first, p.last].filter(Boolean).join(" ") || p.email || p.city || "" });
    }
  }
  return out.sort((a, b) => (a.type === b.type ? 0 : a.type === "card" ? -1 : 1) || a.name.localeCompare(b.name, undefined, { sensitivity: "base" }));
}

// formValues turns a card or identity into values by the HTML autocomplete
// names of the fields they go into.
function formValues(d) {
  const v = {};
  const s = (x) => String(x || "").trim();
  if (d.type === "card" && d.card) {
    const c = d.card;
    const month = s(c.expMonth).replace(/\D/g, "").padStart(2, "0").slice(-2);
    const year = s(c.expYear).replace(/\D/g, "");
    const y4 = year.length === 2 ? "20" + year : year;
    const holder = s(c.holder);
    Object.assign(v, { "cc-name": holder, "cc-number": s(c.number).replace(/\D/g, ""), "cc-csc": s(c.code) });
    if (holder.includes(" ")) {
      v["cc-given-name"] = holder.slice(0, holder.lastIndexOf(" "));
      v["cc-family-name"] = holder.slice(holder.lastIndexOf(" ") + 1);
    }
    if (month !== "00" && /^\d{4}$/.test(y4)) Object.assign(v, { "cc-exp-month": month, "cc-exp-year": y4, "cc-exp": month + "/" + y4.slice(2) });
  }
  if (d.type === "identity" && d.identity) {
    const p = d.identity;
    Object.assign(v, { "honorific-prefix": s(p.title), "given-name": s(p.first), "additional-name": s(p.middle), "family-name": s(p.last),
      name: [p.first, p.middle, p.last].map(s).filter(Boolean).join(" "), organization: s(p.company), email: s(p.email), tel: s(p.phone),
      "address-line1": s(p.address1), "address-line2": s(p.address2), "street-address": [p.address1, p.address2].map(s).filter(Boolean).join(", "),
      "postal-code": s(p.postal), "address-level2": s(p.city), "address-level1": s(p.state), country: s(p.country) });
  }
  for (const k of Object.keys(v)) if (!v[k]) delete v[k];
  return v;
}

// pzFillForm runs in the page (top frame): it finds the fields by their
// autocomplete names, else by their names and labels, and fills the empty
// ones (and choices in lists) with the values it has.
function pzFillForm(expectedOrigin, kind, values) {
  if (location.origin !== expectedOrigin || self.origin !== expectedOrigin) return { ok: false, reason: "origin" };
  const { visible } = globalThis.pzFields;
  const skip = ["hidden", "password", "checkbox", "radio", "submit", "button", "reset", "file", "image", "range", "color", "search"];
  const fields = [...document.querySelectorAll("input, select, textarea")].filter((f) => !f.disabled && !f.readOnly && visible(f) &&
    !(f.tagName === "INPUT" && skip.includes((f.getAttribute("type") || "text").toLowerCase())));
  // names and labels, most specific first; the card ones only for cards
  const guesses = {
    card: [
      ["cc-csc", /cvc|cvv|csc|cid\b|security.?code|card.?code|card.?verif|pr[uü]fnummer|sigurnosn|kontrolni/i],
      ["cc-number", /card.?n(o|um)|cc.?n(o|um)|cardnumber|kartennummer|broj.?kartic|num[eé]ro.?(de.?)?(la.?)?(carte|tarjeta)|\bpan\b/i],
      ["cc-exp-month", /(exp|valid|ablauf|va[žz]i).*(month|\bmm\b|monat|mesec)|cc.?month|card.?month/i],
      ["cc-exp-year", /(exp|valid|ablauf|va[žz]i).*(year|\byy|jahr|godin)|cc.?year|card.?year/i],
      ["cc-exp", /expir|exp.?date|valid.?(thru|until|to)|mm\s*\/\s*yy|g[uü]ltig|va[žz]i.?do|datum.?isteka/i],
      ["cc-name", /card.?holder|holder|name.?on.?card|cc.?name|card.?name|karteninhaber|vlasnik|titulaire|titular/i],
    ],
    identity: [
      ["email", /e.?mail|mejl/i],
      ["tel", /phone|tel(efon)?\b|mobile|handy|mobil/i],
      ["organization", /company|organi[sz]ation|firma|kompanij|soci[eé]t[eé]|empresa|preduze/i],
      ["address-line2", /address.?(line)?.?2|addr2|apartment|suite|\bapt\b|adresszusatz/i],
      ["postal-code", /zip|postal|post.?code|\bplz\b|po[šs]tansk|code.?postal|c[oó]digo.?postal/i],
      ["address-level2", /city|town|stadt|\bort\b|\bgrad\b|mesto|ville|ciudad/i],
      ["address-level1", /state|province|region|county|bundesland|pokrajin|okrug/i],
      ["country", /country|\bland\b|dr[žz]ava|pays|pa[ií]s/i],
      ["address-line1", /address.?(line)?.?1|street|stra(ss|ß)e|ulica|adres|addr1|\brue\b|calle|address/i],
      ["given-name", /first.?name|given|fname|vorname|\bime\b|pr[eé]nom|nombre/i],
      ["family-name", /last.?name|surname|family|lname|nachname|prezime|\bnom\b|apellido/i],
      ["additional-name", /middle.?name/i],
      ["honorific-prefix", /\btitle\b|salutation|anrede|prefix/i],
      ["name", /full.?name|your.?name|^name$|ime.?i.?prezime/i],
    ],
  }[kind] || [];
  const words = (f) => [f.name, f.id, f.getAttribute("placeholder"), f.getAttribute("aria-label"), ...[...(f.labels || [])].map((l) => l.textContent)].filter(Boolean).join(" ");
  const tokenOf = (f) => {
    const ac = (f.getAttribute("autocomplete") || "").toLowerCase().split(/\s+/).filter((x) => x && !/^(section-|shipping|billing|home|work|mobile|fax|pager)/.test(x));
    const last = ac[ac.length - 1];
    if (last && last !== "on" && last !== "off") return last in values ? last : (last === "country-name" && values.country ? "country" : "");
    if (kind === "identity" && f.type === "email") return "email";
    if (kind === "identity" && f.type === "tel") return "tel";
    const w = words(f);
    for (const [tok, re] of guesses) if (re.test(w)) return tok;
    return "";
  };
  const setValue = (el, v) => {
    el.focus();
    const proto = el.tagName === "TEXTAREA" ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype;
    Object.getOwnPropertyDescriptor(proto, "value").set.call(el, v);
    el.dispatchEvent(new Event("input", { bubbles: true }));
    el.dispatchEvent(new Event("change", { bubbles: true }));
    el.blur();
  };
  const choose = (sel, v, tok) => {
    const want = String(v).toLowerCase();
    const num = /^\d+$/.test(want) ? parseInt(want, 10) : NaN;
    const opt = [...sel.options].find((o) => {
      const a = o.value.toLowerCase().trim(), b = o.text.toLowerCase().trim();
      if (a === want || b === want) return true;
      if (!Number.isNaN(num) && (parseInt(a, 10) === num || parseInt(b, 10) === num || (tok === "cc-exp-year" && parseInt(a, 10) === num % 100))) return true;
      return tok === "country" && want.length > 3 && b.startsWith(want);
    });
    if (!opt) return false;
    sel.value = opt.value;
    sel.dispatchEvent(new Event("input", { bubbles: true }));
    sel.dispatchEvent(new Event("change", { bubbles: true }));
    return true;
  };
  let filled = 0;
  const names = new Set(); // what went into the page, for the user to see
  for (const f of fields) {
    const tok = tokenOf(f);
    if (!tok || !(tok in values)) continue;
    let v = values[tok];
    if (f.tagName === "SELECT") {
      if (choose(f, v, tok)) { filled++; names.add(tok); }
      continue;
    }
    if (f.value) continue; // what the user typed stays
    if (tok === "cc-exp") {
      const ph = (f.getAttribute("placeholder") || "").toUpperCase();
      const [mm, yy] = v.split("/");
      v = /YYYY/.test(ph) || f.maxLength === 7 ? mm + "/20" + yy : f.maxLength === 4 ? mm + yy : mm + "/" + yy;
    }
    if (tok === "cc-exp-year" && (f.maxLength === 2 || /^YY$/i.test(f.getAttribute("placeholder") || ""))) v = v.slice(2);
    setValue(f, v);
    filled++;
    names.add(tok);
  }
  return { ok: filled > 0, filled, names: [...names] };
}

// fillForm puts a card or an identity into the page of the tab.
async function fillForm(id, tabId, origin) {
  if (!S.keys) throw new Error(t("Not found."));
  const it = S.items.get(id);
  if (!it || !it.data || !["card", "identity"].includes(it.data.type)) throw new Error(t("Not found."));
  const tab = tabId ? await api.tabs.get(tabId) : await activeTab();
  const page = parse(await tabURL(tab));
  if (!page || !consoleSecure(new URL(page.origin))) throw new Error(t("Cards and addresses are filled only into encrypted (HTTPS) pages."));
  if (origin !== page.origin) throw new Error(t("The page changed. Try again."));
  const r = await inPage(tab.id, pzFillForm, [page.origin, it.data.type, formValues(it.data)]);
  armLock();
  if (!r || !r.ok) throw new Error(r && r.reason === "origin" ? t("The page changed. Try again.") : t("No fields for this were found on this page."));
  reportUse(id, "fill");
  return r;
}

// ---- clipboard from the background (an offscreen document on Chromium,
// the background page itself on Firefox): clearing after a copied
// password, and the password of a connection opened from a MaxZit console

// onlyIf (when clearing): the SHA-256 of the value PassZit put there; the
// clipboard is left alone when it can be read and holds something else.
async function writeClipboard(text, onlyIf) {
  if (api.offscreen) {
    try {
      const has = await api.offscreen.hasDocument();
      if (!has) await api.offscreen.createDocument({ url: "offscreen.html", reasons: ["CLIPBOARD"], justification: text ? "Copy the password of a connection" : "Clear a copied password" });
      await api.runtime.sendMessage(text ? { type: "offscreen-copy", text } : { type: "offscreen-clear", onlyIf: onlyIf || "" });
      await api.offscreen.closeDocument();
      return true;
    } catch (e) { return false; }
  } else if (typeof document !== "undefined") {
    if (!text && onlyIf) {
      const now = readClipboardHere();
      if (now !== null && (await clipHash(now)) !== onlyIf) return true;
    }
    const h = (e) => { e.clipboardData.setData("text/plain", text); e.preventDefault(); };
    document.addEventListener("copy", h);
    const ok = document.execCommand("copy");
    document.removeEventListener("copy", h);
    return ok;
  }
  return false;
}

// readClipboardHere reads the clipboard in a page of the extension, or
// null where the browser does not allow it (without the clipboardRead
// permission, which PassZit does not ask for).
function readClipboardHere() {
  try {
    const ta = document.createElement("textarea");
    document.body.append(ta);
    ta.focus();
    const ok = document.execCommand("paste");
    const v = ta.value;
    ta.remove();
    return ok ? v : null;
  } catch (e) { return null; }
}

async function clipHash(s) { return pz.hex(new Uint8Array(await crypto.subtle.digest("SHA-256", pz.utf8(s)))); }

// copied remembers what PassZit put on the clipboard (its hash) for the
// timed clear.
async function copied(value, kind) {
  await api.storage.session.set({ pzClip: await clipHash(value || ""), pzClipKind: kind || "" }).catch(() => {});
  api.alarms.create("pz-clip", { delayInMinutes: Math.max(S.clipSeconds, 30) / 60 });
}

async function clearClipboard() {
  const { pzClip } = await api.storage.session.get("pzClip").catch(() => ({}));
  await api.storage.session.remove(["pzClip", "pzClipKind"]).catch(() => {});
  return writeClipboard("", pzClip || "");
}

// ---- save offers (only with the optional permission for all sites)

// ---- the server's own pages: pairing with the MaxZit Launcher (Launcher
// page) and opening connections by double click (vault page)

const PAIR = "pz-bridge";

// senderPage is the address of the page a content script runs in, or null.
// The browser's sender.origin (where it gives one) must agree with the
// address: a sandboxed page (origin "null") or anything odd gets nothing.
function senderPage(sender) {
  let page = null;
  try { page = new URL(sender.url); } catch (e) { return null; }
  if (page.protocol !== "https:" && page.protocol !== "http:") return null;
  if (sender.origin !== undefined && sender.origin !== page.origin) return null;
  return page;
}

// launcherPairURL opens the launcher's pairing for this extension; the
// launcher asks the user before it registers the extension.
// ownPage checks that a request comes from the top frame of a page of the
// server this extension is signed in to.
async function ownPage(sender, path) {
  const s = await settings();
  const page = senderPage(sender);
  if (!page || !s.server || !sameServer(s.server).includes(page.origin) || !page.pathname.startsWith(path) || sender.frameId !== 0) {
    throw new Error("not allowed");
  }
}

function launcherPairURL() {
  const firefox = api.runtime.getURL("").startsWith("moz-extension:");
  return "maxzit-launcher://pair?app=passzit&browser=" + (firefox ? "firefox" : "chromium") + "&id=" + encodeURIComponent(firefox ? "passzit@maxzit.com" : api.runtime.id);
}

// syncPairScript puts bridge.js on the vault, account and Launcher pages of the
// server this extension is signed in to (match patterns have no port: the
// sender's origin and path are checked when a request comes).
async function syncPairScript() {
  const s = await settings();
  const regs = await api.scripting.getRegisteredContentScripts({ ids: [PAIR] }).catch(() => []);
  // also before sign-in: "Connect with the web vault" needs it on the vault page
  const origins = s.server ? sameServer(s.server) : [];
  const want = [];
  for (const o of origins) { const u = new URL(o); want.push(...["/account*", "/launcher*", "/vault*"].map((p) => u.protocol + "//" + u.hostname + p)); }
  const has = origins.length && await hostAllowed(origins[0]);
  const same = regs.length && JSON.stringify(regs[0].matches) === JSON.stringify(want);
  if (regs.length && (!has || !same)) await api.scripting.unregisterContentScripts({ ids: [PAIR] });
  if (has && !same) {
    await api.scripting.registerContentScripts([{ id: PAIR, js: ["bridge.js"], matches: want, runAt: "document_idle", allFrames: false }]);
  }
}

// ---- MaxZit consoles (WatchZit): "Open with" on a device opens the
// connection with the login saved for it (console.js on the consoles the
// user added; the sender's origin is checked when a request comes)

const CONSOLE = "pz-console";

async function syncConsoleScript() {
  const s = await settings();
  const want = [];
  for (const o of s.consoles) {
    if (!consoleSecure(new URL(o)) || !(await hostAllowed(o))) continue;
    const p = hostPattern(o);
    if (!want.includes(p)) want.push(p);
  }
  const regs = await api.scripting.getRegisteredContentScripts({ ids: [CONSOLE] }).catch(() => []);
  const same = regs.length && JSON.stringify(regs[0].matches) === JSON.stringify(want);
  if (regs.length && !same) await api.scripting.unregisterContentScripts({ ids: [CONSOLE] });
  if (want.length && !same) {
    await api.scripting.registerContentScripts([{ id: CONSOLE, js: ["console.js"], matches: want, runAt: "document_idle", allFrames: false }]);
  }
}

let pendingConsole = "";
let opening = false; // an unlock window for "Open with" is being opened

// pendingOpen is an "Open with" that came while PassZit was locked: one at
// a time, bound to the id in the address of the unlock window it opened
// (which names the console and the device). After the unlock there it goes
// on like an "Open with" of an unlocked PassZit (the user sees the login
// and says yes, unless remembered), within two minutes and only while that
// tab still shows the console. Later requests are dropped meanwhile.
// It is kept in storage.session: the browser stops this worker after half a
// minute without work, and typing the master password can take longer.
const OPEN_MS = 2 * 60 * 1000;

async function pendingOpen() {
  const { pzOpen } = await api.storage.session.get("pzOpen").catch(() => ({}));
  return pzOpen || null;
}

async function openUnlockWindow(p, old) {
  // a window left from an expired request names another device: closed
  if (old && old.window) api.windows.remove(old.window).catch(() => {});
  const w = await api.windows.create({ url: api.runtime.getURL("popup.html?unlock=open&open=" + p.id), type: "popup", width: 380, height: 560 }).catch(() => null);
  const cur = await pendingOpen();
  if (!cur || cur.id !== p.id) return; // answered already
  if (w) await api.storage.session.set({ pzOpen: Object.assign(cur, { window: w.id }) }); else await dropPendingOpen(p.id);
}

async function dropPendingOpen(id) {
  const p = await pendingOpen();
  if (p && p.id === id) await api.storage.session.remove("pzOpen").catch(() => {});
}

async function pendingOpenLive(id) {
  const p = await pendingOpen();
  return p && Date.now() - p.at <= OPEN_MS && (id === undefined || p.id === id) ? p : null;
}

// consoleConnect opens the connection of a console's "Open with"; a
// password the launcher cannot pass on goes to the clipboard (cleared by
// pz-clip, which connectItem arms).
async function consoleConnect(itemId, tabId, use) {
  const tell = (msg) => { if (tabId) api.tabs.sendMessage(tabId, msg, { frameId: 0 }).catch(() => {}); };
  try {
    const r = await connectItem(itemId, "console", use);
    if (r && r.copy) {
      const ok = await writeClipboard(r.value || "");
      const secs = Math.max(S.clipSeconds, 30);
      tell(ok ? { type: "consoleOpenInfo", text: r.copy === "password" ? t("The password is on the clipboard for the login prompt (cleared in %d seconds).", secs) : t("The key's passphrase is on the clipboard (cleared in %d seconds).", secs) }
        : { type: "consoleOpenFailed", error: t("The password could not be put on the clipboard. Copy it in the PassZit window.") });
    }
  } catch (e) {
    tell({ type: "consoleOpenFailed", error: e.message || String(e) });
  }
}

// offerConsoleOpen opens a device of a console with its saved login after
// a yes in PassZit's window (which shows the login), or at once when the
// user chose "Do not ask again" for this device.
async function offerConsoleOpen(req, origin, device, tab) {
  const own = consoleLogin(req);
  if (!own) return false;
  // credentials from elsewhere: those chosen before; without any the
  // question also asks which ones
  const it = await withCreds(own).catch(() => own), pick = sourceOf(it.data) ? credList(it) : null;
  const user = userOf(it.data), port = it.data.connect.port || 0;
  // the answer holds for this login as it is: with another user or port the
  // user is asked again
  const key = origin + " " + req.tool + (req.tool === "custom" ? "/" + it.data.connect.tool : "") + " " + req.host.toLowerCase() + " " + it.id + " " + port + " " + user + (it.from ? " " + it.from.ref : "");
  // the device as the user saw it, or nothing
  const shown = connectionOf(own);
  const open = (use) => { if (connectionOf(consoleLogin(req)) === shown) consoleConnect(it.id, tab, use); };
  if (!pick && (await settings()).openAllowed.includes(key)) { open(it.from && it.from.ref); return true; }
  askUser("consoleOpen", { origin, device, host: req.host, tool: req.tool, name: it.data.name || "",
    user, port, vault: vaultName(it.vault_id), creds: it.from ? credName(it.from) + " · " + vaultName(it.from.it.vault_id) : "", pick }, tab).then(async (r) => {
    if (!r.ok || !S.keys) return;
    if (pick) {
      if (!r.use || connectionOf(consoleLogin(req)) !== shown) return;
      if (r.remember) await remember(own, r.use).catch(() => {});
      open(r.use);
      return;
    }
    if (r.remember) {
      const cur = await settings();
      if (!cur.openAllowed.includes(key)) await saveSettings({ openAllowed: cur.openAllowed.concat(key).slice(-200) });
    }
    open(it.from && it.from.ref); // the login the user saw, or nothing
  }).catch(() => {});
  return true;
}

async function runPendingOpen(id) {
  const p = await pendingOpenLive(id);
  if (!p || !S.keys) return { ok: false };
  await dropPendingOpen(p.id);
  const fail = (error) => { if (p.tabId) api.tabs.sendMessage(p.tabId, { type: "consoleOpenFailed", error }, { frameId: 0 }).catch(() => {}); };
  // the tab must still show that console
  const tab = p.tabId ? await api.tabs.get(p.tabId).catch(() => null) : null;
  const cur = tab ? parse(await tabURL(tab)) : null;
  if (!cur || cur.origin !== p.origin) return { ok: false };
  if (!(await offerConsoleOpen(p.req, p.origin, p.device, p.tabId))) {
    fail(t("PassZit has no saved login for this device. Click \"Open with\" again to open it without a password."));
    return { ok: false };
  }
  return { ok: true };
}

api.permissions.onAdded.addListener(async (p) => {
  const o = pendingConsole;
  if (!o || !(p.origins || []).some((x) => x === hostPattern(o) || x === o + "/*")) return;
  pendingConsole = "";
  const s = await settings();
  if (!s.consoles.includes(o)) await saveSettings({ consoles: s.consoles.concat(o).slice(0, 20) });
  await syncConsoleScript().catch(() => {});
  const tab = await activeTab().catch(() => null);
  const cur = tab ? parse(await tabURL(tab)) : null;
  if (cur && cur.origin === o) await api.scripting.executeScript({ target: { tabId: tab.id, frameIds: [0] }, files: ["console.js"] }).catch(() => {});
});

// ---- passkeys: PassZit answers navigator.credentials for websites (with
// "Use PassZit for passkeys" on); the user decides in PassZit's own window

const PK_PAGE = "pz-pk-page", PK_BRIDGE = "pz-pk";
const PK_MATCHES = ["https://*/*", "http://localhost/*"];

async function syncPasskeyScripts() {
  const s = await settings();
  const has = await api.permissions.contains({ origins: ["https://*/*"] }).catch(() => false);
  const regs = await api.scripting.getRegisteredContentScripts({ ids: [PK_PAGE, PK_BRIDGE] }).catch(() => []);
  const same = regs.length === 2 && regs.every((r) => JSON.stringify(r.matches) === JSON.stringify(PK_MATCHES));
  if (s.passkeys && has && !same) {
    if (regs.length) await api.scripting.unregisterContentScripts({ ids: regs.map((r) => r.id) });
    await api.scripting.registerContentScripts([
      { id: PK_PAGE, js: ["passkey-page.js"], matches: PK_MATCHES, runAt: "document_start", world: "MAIN", allFrames: false },
      { id: PK_BRIDGE, js: ["passkey.js"], matches: PK_MATCHES, runAt: "document_start", allFrames: false },
    ]);
  } else if ((!s.passkeys || !has) && regs.length) {
    await api.scripting.unregisterContentScripts({ ids: regs.map((r) => r.id) });
  }
}

// unplain turns the page's {$b: base64url} values back into strings.
function unplain(v) {
  if (v && typeof v === "object" && typeof v.$b === "string" && Object.keys(v).length === 1) return v.$b;
  if (Array.isArray(v)) return v.map(unplain);
  if (v && typeof v === "object") { const o = {}; for (const k of Object.keys(v)) o[k] = unplain(v[k]); return o; }
  return v;
}

const pkPending = new Map(); // id → { op, rpId, origin, opts, tab, resolve, window }
const pkLockedAsk = new Map(); // tab id → when a locked PassZit last asked to unlock for it

api.tabs.onRemoved.addListener((tab) => { pkLockedAsk.delete(tab); });

// excluded: PassZit holds a passkey the site lists in excludeCredentials.
function excluded(req) {
  const ex = Array.isArray(req.opts.excludeCredentials) ? req.opts.excludeCredentials : [];
  return ex.length > 0 && passkeysFor(req.rpId, ex).length > 0;
}

function passkeysFor(rpId, allow) {
  const ids = (Array.isArray(allow) ? allow : []).map((c) => c && c.id).filter((x) => typeof x === "string" && x);
  const out = [];
  for (const it of S.items.values()) {
    const pk = it.data && !it.deleted_at && it.data.passkey;
    if (!pk || pk.rpId !== rpId) continue;
    if (ids.length && !ids.includes(pk.credentialId)) continue;
    out.push(it);
  }
  return out;
}

// awake keeps this worker running while a question to the user is open (two
// minutes at most): its answer goes to a promise here.
function awake(answer) {
  const beat = setInterval(() => { try { Promise.resolve(api.runtime.getPlatformInfo()).catch(() => {}); } catch (e) { /* going away */ } }, 20 * 1000);
  const end = () => clearInterval(beat);
  answer.then(end, end);
  return answer;
}

async function askPasskey(req) {
  const id = pz.b64u(pz.random(12));
  const p = new Promise((resolve) => {
    req.resolve = resolve;
    pkPending.set(id, req);
    setTimeout(() => { if (pkPending.has(id)) { pkPending.delete(id); resolve({ ok: false }); } }, 2 * 60 * 1000);
  });
  const w = await api.windows.create({ url: api.runtime.getURL("popup.html?passkey=" + id), type: "popup", width: 400, height: 560 }).catch(() => null);
  if (!w) { pkPending.delete(id); return { ok: false }; }
  req.window = w.id;
  return awake(p);
}

api.windows.onRemoved.addListener((wid) => {
  pendingOpen().then((p) => { if (p && p.window === wid) return dropPendingOpen(p.id); }).catch(() => {}); // the unlock window closed unanswered
  for (const [id, req] of pkPending) {
    if (req.window === wid) { pkPending.delete(id); req.resolve({ ok: false }); }
  }
  for (const [id, a] of asks) {
    if (a.window === wid) { asks.delete(id); a.resolve({ ok: false }); }
  }
});

// ---- questions only the user answers, in PassZit's own window (a page
// cannot see or press its buttons): the keys for a vault page, linking
// this extension to an account, "Open with" of a console. One open
// question of a kind per tab; unanswered after two minutes: no.
const asks = new Map(); // id → { kind, info, tab, resolve, window }

async function askUser(kind, info, tab) {
  for (const a of asks.values()) if (a.kind === kind && a.tab === tab) return { ok: false };
  const id = pz.b64u(pz.random(12));
  const answer = new Promise((resolve) => {
    asks.set(id, { kind, info, tab, resolve });
    setTimeout(() => { const a = asks.get(id); if (a) { asks.delete(id); a.resolve({ ok: false }); } }, 2 * 60 * 1000);
  });
  const w = await api.windows.create({ url: api.runtime.getURL("popup.html?ask=" + id), type: "popup", width: 400, height: 520 }).catch(() => null);
  const a = asks.get(id);
  if (a && !w) { asks.delete(id); a.resolve({ ok: false }); } else if (a) a.window = w.id;
  return awake(answer);
}

// grants: a vault tab the popup opened gets the keys once (within a
// minute); "Connect with the web vault" started in the popup lets the
// vault page link the extension once (within 15 minutes). Kept in
// storage.session: the service worker may stop in between.
async function grant(name, value) { await api.storage.session.set({ [name]: Object.assign({ at: Date.now() }, value) }).catch(() => {}); }
async function takeGrant(name, maxAge, check) {
  const st = await api.storage.session.get(name).catch(() => ({}));
  const g = st && st[name];
  if (!g || Date.now() - g.at > maxAge || (check && !check(g))) return false;
  await api.storage.session.remove(name).catch(() => {});
  return true;
}

// kdfForget drops what this browser remembers of an account's key
// derivation (client.js): after the user signed out here or linked the
// extension again through the web vault.
// (accountMemory goes with it.)
async function kdfForget(server, email) {
  const { kdfSeen, accounts } = await api.storage.local.get({ kdfSeen: {}, accounts: {} });
  const k = server + "|" + String(email || "").toLowerCase();
  delete kdfSeen[k];
  delete accounts[k];
  await api.storage.local.set({ kdfSeen, accounts });
}

const OPEN_TOOLS = ["rdp", "ssh", "winscp", "winbox", "vnc", "telnet", "custom"];

// consoleLogin picks the login saved for a device of a console: same
// address and tool (any tool for "custom"), the console's user name first,
// then its port, then those of the own vault: others may put logins into a
// shared one.
const TOOL_PORTS = { rdp: 3389, ssh: 22, winscp: 22, winbox: 8291, vnc: 5900, telnet: 23 };
function consoleLogin(req) {
  const host = req.host.toLowerCase().replace(/^\[|\]$/g, "");
  const found = [];
  for (const it of allSignIns()) {
    const d = it.data;
    if (!d.connect || !d.connect.host) continue;
    if (d.connect.host.toLowerCase().replace(/^\[|\]$/g, "") !== host) continue;
    if (req.tool !== "custom" && d.connect.tool !== req.tool) continue;
    found.push(it);
  }
  const user = (it) => { const r = sourceOf(it.data) ? lookup(it) : null; return userOf(r && r.state === "ready" ? r.from.data : it.data).toLowerCase(); };
  const port = (it) => it.data.connect.port || TOOL_PORTS[it.data.connect.tool] || 0;
  found.sort((a, b) => (req.user ? (user(b) === req.user.toLowerCase()) - (user(a) === req.user.toLowerCase()) : 0) ||
    (req.port ? (port(b) === req.port) - (port(a) === req.port) : 0) ||
    (b.vault_id === S.personal) - (a.vault_id === S.personal) ||
    (a.data.name || "").localeCompare(b.data.name || "", undefined, { sensitivity: "base" }));
  return found[0] || null;
}

const CAPTURE = "pz-capture";

async function syncCapture() {
  const s = await settings();
  const has = await api.permissions.contains({ origins: ["https://*/*", "http://*/*"] });
  const regs = await api.scripting.getRegisteredContentScripts({ ids: [CAPTURE] }).catch(() => []);
  if (regs.length && JSON.stringify(regs[0].js || []).indexOf("fields.js") < 0) { // registered by an older version
    await api.scripting.unregisterContentScripts({ ids: [CAPTURE] });
    regs.length = 0;
  }
  if (s.offerSave && has && !regs.length) {
    await api.scripting.registerContentScripts([{ id: CAPTURE, js: ["fields.js", "capture.js"], matches: ["https://*/*", "http://*/*"], runAt: "document_idle", allFrames: false }]);
  } else if ((!s.offerSave || !has) && regs.length) {
    await api.scripting.unregisterContentScripts({ ids: [CAPTURE] });
  }
}

// savedAs compares a captured login with the vault: true when it is saved
// already with this password, else the ids of the logins that could take
// the new password (only the password differs), those of the own vault
// first: a login in a shared vault is changed only when the user picks it
// (its manager may have put it there). Only a login of this very host is
// offered for an update (another host of the same site must not change it).
// page is the address of the page: the login saved for it comes first.
function savedAs(url, username, password, page) {
  const ids = [];
  for (const m of matchesFor(url)) {
    if (m.match !== "host") continue;
    const it = signIn(m.id);
    // a form with a password but no user name confirms who is signed in
    // already (often with a code): the password of any login here is known
    if (!username && !sourceOf(it.data) && it.data.login.password === password) return true;
    if (sourceOf(it.data)) {
      // credentials from elsewhere: a change is not saved into this item
      const r = lookup(it), l = r.state === "ready" ? r.from.data.login || {} : null;
      if (l && (l.username || "") === username && l.password === password) return true;
      continue;
    }
    if ((it.data.login.username || "") !== username) continue;
    if (it.data.login.password === password) return true;
    ids.push(it);
  }
  const near = (it) => Math.max(0, ...(it.data.login.urls || []).map((u) => nearness(u, page || url)));
  return ids.sort((a, b) => (b.vault_id === S.personal) - (a.vault_id === S.personal) || near(b) - near(a) ||
    vaultName(a.vault_id).localeCompare(vaultName(b.vault_id), undefined, { sensitivity: "base" })).map((it) => it.id);
}

// takesOffer tells whether a login still is what a save offer can update: the
// item may have changed since the offer was made.
function takesOffer(it, p) {
  return !!(it && !it.deleted_at && it.data.login && !sourceOf(it.data) && (it.data.login.username || "") === p.username && (it.data.login.urls || []).some((u) => match(u, p.url) === "host"));
}

// updateTargets are the logins a save offer can update, for the popup.
function updateTargets(p) {
  return (p.updates || []).map((id) => signIn(id)).filter((it) => takesOffer(it, p))
    .map((it) => ({ id: it.id, name: it.data.name || "", vault: vaultName(it.vault_id), own: it.vault_id === S.personal,
      sign: signIns(it.base.data).length > 1 ? signKind(it.data) : "", address: addressOf(Object.assign({}, it.data, { connect: null }), p.page || p.url) }));
}

// recheckPending looks again at the save offers once the vault is open or
// synced: a login captured while PassZit was locked may be saved already,
// or saved with another password and so an update.
function recheckPending() {
  if (!S.keys) return;
  S.pending = livePending().filter((p) => {
    const known = savedAs(p.url, p.username, p.password, p.page);
    p.updates = [];
    if (known === true) return false;
    p.updates = known;
    delete p.update; // the one id of 0.9.5 and before
    return true;
  });
}

async function capture(msg, sender) {
  if (!sender.tab || sender.frameId !== 0 || !msg.password || msg.password.length > 1000) return;
  const sp = senderPage(sender);
  const pageURL = sp ? sp.href : "";
  const page = parse(pageURL);
  if (!page) return;
  // the PassZit server's own pages: what is typed there is the master
  // password (sign-in, unlock, password change), never a save offer
  const s = await settings();
  if (s.server && sameServer(s.server).includes(sp.origin)) return;
  const username = String(msg.username || "").slice(0, 500);
  let updates = [];
  if (S.keys) {
    const known = savedAs(pageURL, username, msg.password, pageURL);
    if (known === true) return; // already saved
    updates = known;
  }
  // five offers wait at most, two of them from one site: a page that sends
  // one form after another does not push out what another site just saved
  const rest = livePending().filter((p) => !(p.site === page.site && p.username === username));
  const same = rest.filter((p) => p.site === page.site);
  S.pending = rest.filter((p) => p.site !== page.site || same.indexOf(p) >= same.length - 1).slice(-4);
  S.pending.push({ id: pz.b64u(pz.random(9)), url: page.origin, page: page.origin + sp.pathname.slice(0, 500), site: page.site, host: page.hostname, username, password: msg.password, updates, at: Date.now() });
  if (S.keys) await persist();
  await badge();
}

// livePending drops save offers older than ten minutes (captured
// passwords do not stay in memory longer).
const PENDING_MS = 10 * 60 * 1000;
function livePending() {
  const now = Date.now();
  const keep = S.pending.filter((p) => p && p.at && now - p.at < PENDING_MS);
  if (keep.length !== S.pending.length) {
    S.pending = keep;
    if (S.keys) persist().catch(() => {});
  }
  return S.pending;
}

// The icon shows waiting save offers, otherwise (when switched on in the
// settings, with the permission for all websites) how many logins the
// website of a tab has: the count is set per tab.
async function badge() {
  const n = livePending().length;
  await api.action.setBadgeText({ text: n ? String(n) : "" });
  await api.action.setBadgeBackgroundColor({ color: "#4f46e5" });
  const s = await settings();
  if (!s.siteBadge && !n) return;
  const tabs = await api.tabs.query({}).catch(() => []);
  for (const tab of tabs) await tabBadge(tab, s);
}

async function tabBadge(tab, s) {
  if (!tab || tab.id === undefined || tab.id < 0) return;
  const n = livePending().length;
  let text = n ? String(n) : "", color = "#4f46e5";
  if (!n && (s || await settings()).siteBadge && S.keys && tab.url && parse(tab.url)) {
    const m = matchesFor(tab.url).length;
    if (m) { text = String(m); color = "#0f766e"; }
  }
  try {
    await api.action.setBadgeText({ tabId: tab.id, text });
    await api.action.setBadgeBackgroundColor({ tabId: tab.id, color });
  } catch (e) { /* the tab is gone */ }
}

// reportUse tells the server about a use of an item (logged for shared
// vaults); via "console" marks an Open with from a MaxZit console.
function reportUse(id, action, via) {
  server().then((s) => call(s.server, s.token, "POST", "/api/items/" + id + "/access", { action, via: via || "extension" })).catch(() => {});
}

// historyCount: how many former passwords an item keeps (vault policy).
async function historyCount(s) {
  try { return Math.max(1, Math.min(100, (await call(s.server, s.token, "GET", "/api/account")).history_count || 10)); } catch (e) { return 10; }
}

// vaultMark names a shared vault and its key: a vault that comes back with
// another key (also after a key change) is asked about again.
async function vaultMark(id) {
  const k = S.vaultKeys.get(id);
  return k ? id + " " + pz.b64u(new Uint8Array(await crypto.subtle.digest("SHA-256", k))) : "";
}

// A shared vault's key is known to others, and a server under somebody
// else's control could even make one up: the first save into it (a changed
// password, an authenticator key) needs a yes that names the vault.
async function vaultAccepted(id) {
  if (id === S.personal) return true;
  const mark = await vaultMark(id);
  return !!mark && (await settings()).vaultsOK.includes(mark);
}

async function acceptVault(id) {
  const mark = await vaultMark(id);
  const ok = (await settings()).vaultsOK;
  // the mark replaces the one of an earlier key of the vault
  if (mark && !ok.includes(mark)) await saveSettings({ vaultsOK: ok.filter((x) => !x.startsWith(id + " ")).concat(mark).slice(-500) });
}

const saving = new Set(); // ids of the offers being saved right now

// savePending acts on a save offer: "update" (or "save" of an offer that
// is an update) changes the login target — one of the offer's logins; with
// none given, the first one of the own vault —, "new" saves a new login in
// the own vault, "dismiss" drops the offer.
// The offer stays until the save worked: after a failure (no connection, a
// full vault) it holds the only copy of a password the website already has.
async function savePending(index, action, id, target, accept) {
  livePending();
  const p = S.pending[id ? S.pending.findIndex((x) => x.id === id) : index];
  if (!p || saving.has(p)) throw new Error(t("This offer is no longer open."));
  saving.add(p);
  try {
    if (action === "save" || action === "update" || action === "new") {
      // chosen once: a second try never goes to another login
      const to = action === "new" ? "" : offerTarget(p, target);
      try {
        await saveOffer(p, to, accept);
      } catch (e) {
        if (e.status !== 409 || e.code !== "stale") throw e;
        // changed on another device meanwhile: once more on the new version
        await sync(false);
        if (S.pending.includes(p)) await saveOffer(p, to, accept);
        // the sync dropped the offer: saved already by the other device, or
        // too old by now
        else if (!S.keys || savedAs(p.url, p.username, p.password) !== true) throw new Error(t("This offer is no longer open."));
      }
    }
    S.pending = S.pending.filter((x) => x !== p);
  } finally {
    saving.delete(p);
  }
  await persist();
  await badge();
}

// offerTarget is the id of the login an offer updates ("": a new one).
function offerTarget(p, target) {
  const ids = (p.updates || []).filter((x) => takesOffer(signIn(x), p));
  const pick = target ? ids.find((x) => x === target) : ids.find((x) => signIn(x).vault_id === S.personal);
  if (target && !pick) throw new Error(t("Not found."));
  if (!pick && ids.length) throw new Error(t("Choose the login to update."));
  return pick || "";
}

async function saveOffer(p, to, accept) {
  const it = to ? signIn(to) : null;
  if (to && !takesOffer(it, p)) throw new Error(t("Not found."));
  const now = new Date().toISOString();
  if (it) {
    if (it.data.login.password === p.password) return; // saved already
    if (accept) await acceptVault(it.vault_id);
    const d = JSON.parse(JSON.stringify(it.data));
    const s = await settings();
    const keep = await historyCount(s);
    d.history = (d.history || []).concat([{ password: d.login.password, changed: now, by: s.email }]).slice(-keep);
    d.login.password = p.password;
    d.passwordChanged = now;
    d.passwordChangedBy = s.email;
    await saveSignIn(it, d);
    reportUse(it.base.id, "changed");
  } else {
    await saveItem({}, { type: "login", name: p.host, folder: "", favorite: false, notes: "", fields: [], history: [], passwordChanged: now,
      login: { username: p.username, password: p.password, urls: [p.url] } });
  }
}

// ---- messages from the popup and the capture script

const handlers = {
  async status() {
    const s = await settings();
    return { server: s.server, email: s.email, signedIn: !!s.token, unlocked: !!S.keys, pending: livePending().length, offerSave: s.offerSave };
  },
  // (begun: S.locks when the caller began; a lock since then stays)
  async unlocked(msg, sender, begun = S.locks) {
    syncPairScript().catch(() => {});
    // (both at once: ready() locks when they do not belong together)
    const now = await settings();
    if (S.locks !== begun || !now.token) throw new Error(t("The vault is locked"));
    const account = accountOf(now);
    S.keys = { accountKey: pz.unb64u(msg.keys.a), privateKey: pz.unb64u(msg.keys.p), publicKey: pz.unb64u(msg.keys.u) };
    S.account = account;
    const open = still();
    // the server's policy allows 0–480 minutes (0: no automatic lock) and
    // 5–600 seconds; anything else (missing, damaged) gets safe defaults
    const mem = await accountMemory();
    if (mem.own !== pz.b64u(S.keys.publicKey)) await saveAccountMemory(Object.assign(mem, { own: pz.b64u(S.keys.publicKey) }));
    S.lockMinutes = Number.isInteger(msg.lock) && msg.lock >= 0 && msg.lock <= 480 ? msg.lock : 15;
    S.clipSeconds = Number.isInteger(msg.clip) && msg.clip >= 5 && msg.clip <= 600 ? msg.clip : 30;
    S.vaultKeys.clear();
    S.revision = 0;
    open();
    armLock(); // before the server is asked: that may take long, or fail
    api.alarms.create("pz-sync", { periodInMinutes: 5 });
    try { await sync(true); } catch (e) {
      // without the vault it is not unlocked (the popup asks again)
      if (S.locks === begun) {
        const offers = S.pending; // they still wait for the next unlock
        await lock();
        if (!S.keys) S.pending = offers;
      }
      throw e;
    }
    open();
    await badge();
    // a waiting "Open with" runs only from its own unlock window (openPending)
    return { ok: true };
  },
  async lock() { await lock(); await lockPages(); return { ok: true }; },
  async logout() {
    // first here: the server may take long to answer, or never
    const cur = await settings();
    await signedOut();
    await lockPages();
    // the user signed out here: the next sign-in takes the account's key
    // derivation as it is then
    await kdfForget(cur.server, cur.email).catch(() => {});
    await tellLogout(cur);
    return { ok: true };
  },
  // the popup opens the web vault: that tab gets the unlocked keys (one
  // unlock), other vault tabs only after a yes in PassZit's window
  async openVault() {
    const s = await settings();
    if (!s.server) return { ok: false };
    const tab = await api.tabs.create({ url: s.server + "/vault" });
    if (S.keys && tab) await grant("pzVaultTab", { tab: tab.id });
    return { ok: true };
  },
  // "Connect with the web vault" in the popup: the vault page may link this
  // extension once, without another question
  async connectStart() { await grant("pzLinkStart", {}); return { ok: true }; },
  // PassZit's question window: what it asks, and the answer
  async askInfo(msg) {
    const a = asks.get(String(msg.id || ""));
    if (!a) throw new Error(t("This request is no longer open."));
    return { kind: a.kind, info: a.info, unlocked: !!S.keys };
  },
  async askAnswer(msg) {
    const id = String(msg.id || "");
    const a = asks.get(id);
    if (!a) throw new Error(t("This request is no longer open."));
    asks.delete(id);
    a.resolve({ ok: msg.ok === true, remember: msg.remember === true, use: String(msg.use || "") });
    return { ok: true };
  },
  // fresh false: the popup just tried
  async page(msg) {
    if (!S.keys) return { locked: true };
    armLock();
    const old = msg.fresh === false ? null : await syncSoon();
    if (!S.keys) return { locked: true }; // signed out or locked meanwhile
    const tab = await activeTab();
    const url = await tabURL(tab);
    const p = parse(url);
    const device = tab ? await deviceHint(tab) : "";
    // a MaxZit console: offer "Open with" with PassZit's logins (HTTPS only)
    const s = await settings();
    const origin = p && consoleSecure(new URL(p.origin)) ? p.origin : "";
    const active = !!origin && s.consoles.includes(origin);
    const consoleInfo = origin && (active || (tab && await consoleHint(tab))) ? { origin, active } : null;
    return { stale: old, url, tab: tab ? tab.id : 0, origin: p ? p.origin : "", older: [...S.older].map(([id, name]) => ({ id, name })), console: consoleInfo, host: p ? p.hostname : "", secure: p ? p.protocol === "https:" : false, matches: p ? matchesFor(url) : [],
      forms: p && consoleSecure(new URL(p.origin)) ? formItems() : [],
      device, deviceMatches: device ? devicesFor(device) : [], helper: await helperAllowed(),
      pending: await Promise.all(livePending().map(async (x, i) => {
        const targets = updateTargets(x);
        for (const y of targets) y.accepted = await vaultAccepted(signIn(y.id).vault_id);
        return { i, id: x.id || "", host: x.host, username: x.username, update: targets.length > 0, targets };
      })) };
  },
  async connect(msg) { return await connectItem(msg.id, "", String(msg.use || ""), String(msg.target || "")); },
  // which credentials the user can take for a sign-in that holds none, and
  // what they chose (only after the popup showed the address)
  async credList(msg) {
    const it = S.keys ? signIn(msg.id) : null;
    if (!it || !sourceOf(it.data)) throw new Error(t("Not found."));
    armLock();
    await loadChoices().catch(() => {});
    return Object.assign(credList(it), { target: targetOf(it.data) });
  },
  async credChoose(msg) {
    const it = S.keys ? signIn(msg.id) : null;
    // what the user saw: the item may have changed since
    if (!it || !sourceOf(it.data) || targetOf(it.data) !== msg.target) throw new Error(t("This item was changed in the meantime. Open it again and repeat the change."));
    if (lookup(it, String(msg.use || "")).state !== "ready") throw new Error(t("Not found."));
    if (msg.remember === true) await remember(it, String(msg.use));
    return { ok: true };
  },
  // the popup allows the console of the current tab (after the browser's
  // own permission prompt); the console script starts there at once
  // remembered before the permission prompt: Firefox closes the popup when
  // the prompt opens, then the granted permission finishes the step
  async consolePending(msg) {
    const tab = await activeTab();
    const cur = parse(await tabURL(tab));
    pendingConsole = cur && consoleSecure(new URL(cur.origin)) && cur.origin === String(msg.origin || "") ? cur.origin : "";
    return { ok: !!pendingConsole };
  },
  async consoleAdd(msg) {
    pendingConsole = "";
    const tab = await activeTab();
    const cur = parse(await tabURL(tab));
    const origin = String(msg.origin || "");
    if (!cur || !consoleSecure(new URL(cur.origin)) || cur.origin !== origin) throw new Error(t("Open the console in this tab first."));
    if (!(await hostAllowed(origin))) throw new Error(t("The browser did not allow PassZit on that console."));
    const s = await settings();
    if (!s.consoles.includes(origin)) await saveSettings({ consoles: s.consoles.concat(origin).slice(0, 20) });
    await syncConsoleScript();
    await api.scripting.executeScript({ target: { tabId: tab.id, frameIds: [0] }, files: ["console.js"] }).catch(() => {});
    return { origin };
  },
  async helperPing() {
    if (!(await helperAllowed())) return { ok: false, error: "permission" };
    try { return await api.runtime.sendNativeMessage(HELPER, { v: 1, ping: true }); } catch (e) { return { ok: false, error: String(e && e.message || e) }; }
  },
  async search(msg) { if (!S.keys) return { locked: true }; armLock(); const old = msg.fresh ? await syncSoon() : null; if (!S.keys) return { locked: true }; return { items: search(msg.q), stale: old }; },
  // anyHost: the user confirmed in the popup a login of another host or
  // port of this site
  async fill(msg) { return await fill(msg.id, msg.tabId, msg.anyHost === true, String(msg.use || ""), String(msg.target || ""), String(msg.origin || "")); },
  async fillForm(msg) { return await fillForm(String(msg.id || ""), msg.tabId, String(msg.origin || "")); },
  // the shortcut (also for the tests)
  async fillBest() { return await fillBest(); },
  async codeField(msg, sender) { return { filled: await codeField(sender) }; },
  async secret(msg) {
    let it = S.keys ? signIn(msg.id) : null;
    if (!it) throw new Error(t("Not found."));
    armLock();
    it = await withCreds(it, String(msg.use || ""), String(msg.target || ""));
    const d = it.data;
    let v = msg.field === "username" ? (d.login && d.login.username) : msg.field === "password" ? (d.login && d.login.password) : "";
    if (msg.field === "totp") {
      let cfg = null;
      try { cfg = totpParse(d.login && d.login.totp); } catch (e) { /* below */ }
      if (!cfg) throw new Error(t("Invalid authenticator key"));
      v = (await totpCode(cfg)).value;
    }
    if (msg.field === "password" || msg.field === "totp") {
      await copied(v || "", msg.field);
      reportUse(it.base.id, "copy");
      if (it.from) reportUse(it.from.it.id, "copy");
    }
    return { value: v || "", clip: S.clipSeconds };
  },
  // addTotp stores an authenticator key (read from a QR code on the page)
  // in a login, or in a new login for the page.
  async addTotp(msg) {
    if (!S.keys) throw new Error(t("Not found."));
    let cfg = null;
    try { cfg = totpParse(msg.uri); } catch (e) { /* below */ }
    if (!cfg || !/^otpauth:\/\/totp\//i.test(msg.uri)) throw new Error(t("Invalid authenticator key"));
    armLock();
    if (msg.id) {
      const it = signIn(msg.id);
      if (!it || !it.data.login || sourceOf(it.data)) throw new Error(t("Not found."));
      if (msg.accept === true) await acceptVault(it.vault_id);
      const d = JSON.parse(JSON.stringify(it.data));
      d.login.totp = msg.uri;
      await saveSignIn(it, d);
      return { ok: true };
    }
    const now = await activeTab();
    const page = parse(await tabURL(now));
    if (!page) throw new Error(t("This page cannot be filled."));
    // the code was read from the page the user saw
    if (String(msg.origin || "") !== page.origin || (msg.tabId && msg.tabId !== now.id)) throw new Error(t("The page changed. Try again."));
    const label = cfg.label.includes(":") ? cfg.label.slice(cfg.label.indexOf(":") + 1) : cfg.label;
    await saveItem({}, { type: "login", name: cfg.issuer || page.hostname, folder: "", favorite: false, notes: "", fields: [], history: [],
      login: { username: label.trim(), password: "", urls: [page.origin], totp: msg.uri } });
    return { ok: true };
  },
  async pending(msg) { await savePending(msg.index, msg.action, msg.id ? String(msg.id) : "", msg.target ? String(msg.target) : "", msg.accept === true); return { ok: true }; },
  // the unlock window of a console's "Open with" (by the id in its
  // address): what waits, and going on once the user unlocked there
  async openPendingInfo(msg) {
    const p = await pendingOpenLive(String(msg.id || ""));
    return p ? { origin: p.origin, device: p.device, host: p.req.host, tool: p.req.tool } : null;
  },
  async openPending(msg) {
    if (!S.keys) throw new Error(t("Unlock the PassZit extension first."));
    return await runPendingOpen(String(msg.id || ""));
  },
  async capture(msg, sender) { await capture(msg, sender); return { ok: true }; },
  async settingsChanged() { await syncCapture(); await syncPairScript().catch(() => {}); await syncConsoleScript().catch(() => {}); await syncPasskeyScripts().catch(() => {}); await badge(); return { ok: true }; },
  // the Launcher page of the own server asks to pair this browser
  async launcherPair(msg, sender) {
    await ownPage(sender, "/launcher");
    await api.tabs.create({ url: launcherPairURL(), openerTabId: sender.tab.id });
    return { ok: true };
  },
  // one unlock: the vault page of the own server asks for the keys, gives
  // its keys after the user unlocked it, or locks both. The keys go only to
  // a vault tab the popup opened, or after the user said yes in PassZit's
  // window (ask: the page's "Unlock with the PassZit extension") — any
  // script on the page could ask.
  async pageKeys(msg, sender) {
    await ownPage(sender, "/vault");
    const s = await settings();
    if (!S.keys || !s.email || s.email.toLowerCase() !== String(msg.email || "").toLowerCase()) return { keys: null };
    const tab = sender.tab.id;
    let ok = await takeGrant("pzVaultTab", 60 * 1000, (g) => g.tab === tab);
    if (!ok && msg.ask === true) ok = (await askUser("vaultKeys", { origin: senderPage(sender).origin, email: s.email }, tab)).ok;
    if (!ok || !S.keys) return { keys: null, unlocked: !!S.keys };
    armLock();
    return { keys: { a: pz.b64u(S.keys.accountKey), p: pz.b64u(S.keys.privateKey), u: pz.b64u(S.keys.publicKey) } };
  },
  // "Connect with the web vault": the vault page asks what to call this
  // browser, then hands over the device token the server made for it
  async pageLinkInfo(msg, sender) {
    await ownPage(sender, "/vault");
    const s = await settings();
    return { device: deviceName(), signedIn: !!s.token, email: s.email };
  },
  async pageLink(msg, sender) {
    await ownPage(sender, "/vault");
    const s = await settings();
    const token = String(msg.token || "");
    if (!/^pzd_[A-Za-z0-9_-]{20,200}$/.test(token)) throw new Error("invalid token");
    const acct = await call(s.server, token, "GET", "/api/account");
    if (String(acct.email || "").toLowerCase() !== String(msg.email || "").toLowerCase()) throw new Error("not this account");
    // without "Connect with the web vault" started in the popup, or over a
    // signed-in extension, the user confirms in PassZit's window (a script
    // on the page could link the extension to another account)
    const started = !s.token && await takeGrant("pzLinkStart", 15 * 60 * 1000);
    if (!started) {
      const r = await askUser("link", { origin: senderPage(sender).origin, email: acct.email, current: s.token ? s.email : "" }, sender.tab.id);
      if (!r.ok) throw new Error(t("Not connected: this was not confirmed in the PassZit window."));
    }
    await lock();
    await kdfForget(s.server, acct.email).catch(() => {});
    await saveSettings({ token, email: acct.email, device: deviceName() });
    await syncPairScript().catch(() => {});
    if (s.token !== token) await tellLogout(s);
    return { email: acct.email };
  },
  async pageUnlocked(msg, sender) {
    const begun = S.locks;
    await ownPage(sender, "/vault");
    const s = await settings();
    // keys from before the user locked the extension unlock nothing (a page
    // of a server before 0.9.23 does not tell)
    if (msg.at > 0 && msg.at <= await lastLock()) return { ok: true };
    if (S.keys || !s.token || !s.email || s.email.toLowerCase() !== String(msg.email || "").toLowerCase()) return { ok: true };
    const k = msg.keys || {};
    const acct = await call(s.server, s.token, "GET", "/api/account");
    const accountKey = pz.unb64u(String(k.a || ""));
    // the public key is computed from the private key, not taken from the server
    const own = await pz.openPrivateKey(accountKey, acct);
    if (pz.b64u(own.privateKey) !== k.p || pz.b64u(own.publicKey) !== k.u) throw new Error("not this account");
    // the page and the account data both come from the server: it could
    // hand over an account of its own making. The key pair of an account
    // never changes, so the one seen first here must be the one now.
    const mem = await accountMemory();
    if (mem.own && mem.own !== k.u) throw new Error(t("The web vault offers other keys than the ones this extension knows for the account, so it stays locked. If your account was made anew, sign out here and connect again."));
    // the keys were checked for this sign-in, not for one made meanwhile
    if ((await settings()).token !== s.token) return { ok: true };
    return await handlers.unlocked({ keys: { a: k.a, p: k.p, u: k.u }, lock: acct.lock_minutes, clip: acct.clipboard_seconds }, null, begun);
  },
  async pageLockedAt(msg, sender) {
    await ownPage(sender, "/");
    return { at: await lastLock() };
  },
  async pageLock(msg, sender) {
    await ownPage(sender, "/vault");
    await lock();
    return { ok: true };
  },
  // the vault page of the own server opens the connection of an item, after
  // a yes in PassZit's window (any script on the page could ask, for any
  // item). A password the launcher cannot pass on goes to the clipboard
  // from here; the page only hears that it is there, never the value.
  async pageConnect(msg, sender) {
    await ownPage(sender, "/vault");
    if (!S.keys) throw new Error(t("Unlock the PassZit extension first."));
    await maybeSync();
    // sign: one of several sign-ins of the item ("": the main one)
    const sign = String(msg.sign || "");
    if (!/^[A-Za-z0-9-]{1,64}$/.test(String(msg.id || "")) || !/^[A-Za-z0-9_-]{0,40}$/.test(sign)) throw new Error(t("Not found."));
    // use: the credentials chosen in the web vault, for one that holds none.
    // The window names them and where they go; the page is not trusted with
    // that choice.
    const use = String(msg.use || "");
    if (use && !/^[A-Za-z0-9-]{1,64}#[A-Za-z0-9_-]{0,40}$/.test(use)) throw new Error(t("Not found."));
    const id = msg.id + (sign ? "#" + sign : "");
    const now = async () => { const x = signIn(id); return x && x.data.connect && !x.deleted_at ? withCreds(x, use) : null; };
    const it = await now();
    if (!it) throw new Error(t("Not found."));
    const c = it.data.connect, shown = connectionOf(it);
    const r = await askUser("pageConnect", { origin: senderPage(sender).origin, name: it.data.name || "", host: c.host || "", tool: c.tool || "",
      user: userOf(it.data), port: c.port || 0, vault: vaultName(it.vault_id), creds: it.from ? credName(it.from) + " · " + vaultName(it.from.it.vault_id) : "" }, sender.tab.id);
    if (!r.ok || !S.keys) throw new Error(t("Not opened: this was not confirmed in the PassZit window."));
    // the item may have changed while the question was open
    if (connectionOf(await now().catch(() => null)) !== shown) throw new Error(t("This item was changed in the meantime. Open it again and repeat the change."));
    const res = await connectItem(id, "", it.from ? it.from.ref : "");
    if (!res.copy) return { ok: true };
    const copiedOK = await writeClipboard(res.value || "");
    // not under "copy": a web vault of 0.9.12 or older would copy the
    // missing value over the password; it shows "Opening …" instead
    return { onClipboard: res.copy, copied: copiedOK, clip: S.clipSeconds };
  },
  // the Reload button: everything again. stale: why not
  async sync() {
    if (!S.keys) return { locked: true };
    const n = S.locks;
    armLock();
    try {
      await sync(true);
      return { ok: true, count: S.items.size };
    } catch (e) {
      if (e.status === 401 && S.locks === n) await signedOut();
      if (!S.keys) return { locked: true };
      return { ok: false, stale: stale(e) };
    }
  },
  // a shared vault whose earlier key came back: the user knows why
  async acceptOlder(msg) {
    const id = String(msg.id || "");
    if (!S.older.has(id)) throw new Error(t("Not found."));
    const mem = await accountMemory();
    delete mem.vaults[id];
    await saveAccountMemory(mem);
    await sync(true);
    return { ok: true };
  },
  // "Open with" on a MaxZit console the user added: answers at once whether
  // PassZit takes it (the console waits only briefly), then opens it
  // whether PassZit takes "Open with" right now (only to allowed consoles)
  async consoleState(msg, sender) {
    const s = await settings();
    const page = senderPage(sender);
    if (!page || !consoleSecure(page) || sender.frameId !== 0 || !s.consoles.includes(page.origin)) throw new Error("not allowed");
    return { unlocked: !!S.keys };
  },
  // a website asks for a passkey (passkey.js): PassZit asks the user in its
  // own window; { ok: false } lets the browser answer as without PassZit
  async passkeyRequest(msg, sender) {
    const s = await settings();
    // signed out: nothing to offer, the browser answers at once
    if (!s.passkeys || !s.token || !sender.tab || sender.frameId !== 0) return { ok: false };
    const page = senderPage(sender);
    const opts = unplain(msg.options || {});
    if (!page || !opts || typeof opts !== "object") return { ok: false };
    const op = msg.op === "create" ? "create" : "get";
    const rpId = rpCheck(page.href, op === "create" ? opts.rp && opts.rp.id : opts.rpId);
    if (!rpId || typeof opts.challenge !== "string" || opts.challenge.length > 1024) return { ok: false };
    // PassZit confirms with a click, it does not verify the user (no PIN
    // or biometric then): a site that requires that gets the browser's own
    const uv = op === "create" ? opts.authenticatorSelection && opts.authenticatorSelection.userVerification : opts.userVerification;
    if (uv === "required") return { ok: false };
    // one open question per tab (a page cannot pile up windows)
    const tab = sender.tab.id;
    for (const p of pkPending.values()) if (p.tab === tab) return { ok: false };
    if (op === "create") {
      const algs = (opts.pubKeyCredParams || []).map((p) => p && p.alg);
      if (algs.length && !algs.includes(-7)) return { ok: false };
      if (!opts.user || typeof opts.user.id !== "string") return { ok: false };
    } else if (S.keys && !passkeysFor(rpId, opts.allowCredentials).length) {
      // no fitting passkey: the browser answers, as without PassZit. What
      // is left: with a fitting one PassZit's window opens (and takes the
      // focus), so the page can tell by timing or focus that PassZit holds
      // one of the listed credentials of its own site.
      return { ok: false };
    }
    if (!S.keys) {
      // locked: whether a passkey fits is not known; ask to unlock, but at
      // most once per tab in 30 seconds (later requests: the browser)
      const last = pkLockedAsk.get(tab) || 0;
      if (Date.now() - last < 30 * 1000) return { ok: false };
      pkLockedAsk.set(tab, Date.now());
    }
    // a passkey listed in excludeCredentials: never answered silently; the
    // user sees it in PassZit's window first (op "exists")
    const req = { op, rpId, origin: page.origin, opts, tab };
    if (op === "create" && S.keys && excluded(req)) req.op = "exists";
    const r = await askPasskey(req);
    return r.ok ? { ok: true, data: Object.assign({ ok: true }, r.answer) } : { ok: false };
  },
  // the PassZit window: what the request is and which passkeys fit
  async passkeyPending(msg) {
    const id = String(msg.id || "");
    const req = pkPending.get(id);
    if (!req) throw new Error(t("This request is no longer open."));
    if (!S.keys) return { locked: true };
    // asked while locked: now it is known what PassZit holds
    if (req.op === "create" && excluded(req)) req.op = "exists";
    const list = req.op === "get" ? passkeysFor(req.rpId, req.opts.allowCredentials).map((it) => ({ id: it.id, name: it.data.name || "", user: it.data.passkey.userName || "", vault: it.vault_id === S.personal ? "" : vaultName(it.vault_id) })) : [];
    if (req.op === "get" && !list.length) {
      // no fitting passkey after the unlock: the browser answers
      pkPending.delete(id);
      req.resolve({ ok: false });
      return { none: true };
    }
    const userName = req.opts.user && typeof req.opts.user.name === "string" ? req.opts.user.name : "";
    const rpName = req.opts.rp && typeof req.opts.rp.name === "string" && req.opts.rp.name ? req.opts.rp.name : req.rpId;
    return { op: req.op, rpId: req.rpId, origin: req.origin, rpName, userName, list };
  },
  async passkeyDecide(msg) {
    const id = String(msg.id || "");
    const req = pkPending.get(id);
    if (!req || !S.keys) throw new Error(t("This request is no longer open."));
    pkPending.delete(id);
    if (msg.choice === "other") { req.resolve({ ok: false }); return { ok: true }; }
    // the user saw that PassZit has this passkey: the site gets the
    // standard answer for an excluded credential
    if (req.op === "exists" || (req.op === "create" && excluded(req))) {
      req.resolve({ ok: true, answer: { error: "The authenticator already contains one of the excluded credentials.", name: "InvalidStateError" } });
      return { ok: true };
    }
    try {
      if (req.op === "create") {
        const made = await newPasskey({ rpId: req.rpId, origin: req.origin, challenge: req.opts.challenge, user: req.opts.user });
        // a login of the same site and user in the own vault takes the
        // passkey; else a new item there. Never a login of a shared vault:
        // its manager could have put one there to receive the private key.
        let item = null;
        for (const it of S.items.values()) {
          const d = it.data;
          if (!d || it.deleted_at || it.vault_id !== S.personal || d.type !== "login" || !d.login || d.passkey) continue;
          if (made.stored.userName && d.login.username === made.stored.userName && (d.login.urls || []).some((u) => match(u, req.origin) === "host")) { item = it; break; }
        }
        const data = item ? Object.assign({}, item.data, { passkey: made.stored })
          : { type: "login", name: (req.opts.rp && req.opts.rp.name) || req.rpId, login: { username: made.stored.userName, password: "", urls: [req.origin] }, passkey: made.stored };
        await saveItem(item || {}, data);
        req.resolve({ ok: true, answer: made.answer });
      } else {
        const it = S.items.get(String(msg.itemId || ""));
        const pk = it && it.data && it.data.passkey;
        if (!pk || pk.rpId !== req.rpId) throw new Error(t("Not found."));
        req.resolve({ ok: true, answer: await passkeySign(pk, { origin: req.origin, challenge: req.opts.challenge }) });
      }
    } catch (e) {
      req.resolve({ ok: false });
      throw e;
    }
    return { ok: true };
  },
  async consoleOpen(msg, sender) {
    const s = await settings();
    const page = senderPage(sender);
    if (!page || !consoleSecure(page) || sender.frameId !== 0 || !s.consoles.includes(page.origin)) throw new Error("not allowed");
    const req = { tool: String(msg.tool), host: String(msg.host).slice(0, 255), port: Number(msg.port) || 0, user: String(msg.user || "").slice(0, 255) };
    if (!OPEN_TOOLS.includes(req.tool) || !/^[A-Za-z0-9.:\-\[\]]{1,255}$/.test(req.host) || req.port < 0 || req.port > 65535) return { taken: false };
    const tab = sender.tab ? sender.tab.id : 0;
    const device = String(msg.device || "").replace(/[\x00-\x1f\x7f]/g, "").trim().slice(0, 100);
    if (!S.keys) {
      // locked: ask to unlock in a small PassZit window (which names the
      // console and the device), then go on from there. While one waits,
      // later requests are dropped (taken, so the console does not open the
      // device without the password): no other device, no new window, no focus
      if (opening) return { taken: true };
      opening = true; // two at once: one window
      try {
        if (await pendingOpenLive()) return { taken: true };
        // the console waits only a moment for the answer: the window follows
        const p = { id: pz.b64u(pz.random(12)), req, origin: page.origin, device, tabId: tab, at: Date.now() }, old = await pendingOpen();
        await api.storage.session.set({ pzOpen: p });
        openUnlockWindow(p, old).catch(() => {});
      } finally { opening = false; }
      return { taken: true };
    }
    return { taken: await offerConsoleOpen(req, page.origin, device, tab) };
  },
};

api.runtime.onMessage.addListener((msg, sender, reply) => {
  if (!msg || msg.type === "offscreen-clear" || msg.type === "offscreen-copy") return false;
  // Content scripts (any sender in a tab that is not an extension page,
  // also one without an address) may only send the page messages below.
  const ext = api.runtime.getURL("");
  const extPage = sender.origin !== undefined ? sender.origin + "/" === ext && (sender.url || "").startsWith(ext) : (sender.url || "").startsWith(ext);
  const fromPage = !!sender.tab && !extPage;
  if (sender.id !== api.runtime.id || (fromPage && !["capture", "codeField", "launcherPair", "pageConnect", "pageKeys", "pageUnlocked", "pageLock", "pageLockedAt", "consoleOpen", "consoleState", "pageLinkInfo", "pageLink", "passkeyRequest"].includes(msg.type))) return false;
  const h = handlers[msg.type];
  if (!h) return false;
  ready().then(() => h(msg, sender)).then((r) => reply({ ok: true, data: r }), (e) => reply({ ok: false, error: e.message || String(e), status: e.status || 0 }));
  return true;
});

api.alarms.onAlarm.addListener(async (a) => {
  await ready();
  if (a.name === "pz-lock") await lock();
  else if (a.name === "pz-clip") await clearClipboard();
  else if (a.name === "pz-sync" && S.keys) await maybeSync();
});

// fillBest is the keyboard shortcut: the best of the logins saved for this
// very host and port (the first of the popup's list) is filled without
// asking; pressed again on the same page within ten seconds, the next one.
// Without such a login, or when it needs an answer, the popup opens.
let cycle = null; // { tab, url, ids, n, at }

// pzStep tells what the page asks for: "password", "code" or "user".
function pzStep() {
  const { usable, textual, codeWord } = globalThis.pzFields;
  const all = usable();
  if (all.some((i) => i.type === "password")) return "password";
  return all.some((i) => (textual(i) || i.type === "number") && codeWord(i)) ? "code" : "user";
}

async function fillBest() {
  const popup = async () => { await api.action.openPopup().catch(() => {}); return { popup: true }; };
  if (!S.keys) return popup();
  const tab = await activeTab();
  const url = await tabURL(tab);
  let ids = (url ? matchesFor(url) : []).filter((x) => x.exact && !(x.creds && x.creds.ask)).map((x) => x.id);
  if (!ids.length) return popup();
  // the next one only where a login starts: at the step for the code (and
  // while one waits on a page without a password) it stays the same login
  const w = await waitingCode(), here = !!w && w.tab === tab.id;
  const step = await inPage(tab.id, pzStep, []).catch(() => "");
  const start = step === "password" || (step === "user" && !here);
  if (!start && here && ids.includes(w.id)) ids = [w.id];
  let n = 0;
  if (start && cycle && cycle.tab === tab.id && cycle.url === url && Date.now() - cycle.at < 10 * 1000 && cycle.ids.length === ids.length && cycle.ids.every((x) => ids.includes(x))) {
    ids = cycle.ids; // (the order of the first time: filling one puts it first)
    n = (cycle.n + 1) % ids.length;
  }
  await fill(ids[n], tab.id);
  cycle = { tab: tab.id, url, ids, n, at: Date.now() };
  return { id: ids[n] };
}

api.commands.onCommand.addListener(async (cmd) => {
  if (cmd !== "fill-login") return;
  await ready();
  await fillBest().catch(() => {});
});

api.tabs.onUpdated.addListener((id, info, tab) => {
  if (info.url || info.status === "complete") ready().then(() => tabBadge(tab)).catch(() => {});
  // the next page of a sign-in PassZit filled: does it ask for the code?
  if (info.status === "complete") ready().then(waitingCode).then(async (w) => {
    if (!w || w.tab !== id) return;
    w.pages++;
    await api.storage.session.set({ pzCode: w });
    await watchCode(w);
  }).catch(() => {});
});

api.tabs.onRemoved.addListener((id) => { ready().then(waitingCode).then((w) => { if (w && w.tab === id) return dropCode(); }).catch(() => {}); });

function syncAll() { syncCapture().catch(() => {}); syncPairScript().catch(() => {}); syncConsoleScript().catch(() => {}); syncPasskeyScripts().catch(() => {}); }
api.runtime.onInstalled.addListener(syncAll);
api.runtime.onStartup.addListener(syncAll);
// a permission taken back in the browser: every registered script follows
api.permissions.onRemoved.addListener(syncAll);
