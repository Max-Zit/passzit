// Sign-in and unlock of the extension (used by the popup, and by the
// test harness of the test build). The master password is only used here,
// to derive keys; the keys go to the background, which keeps them.
import * as pz from "./pz/crypto.js";
import { api, settings, saveSettings, call, t } from "./ext.js";

pz.setArgonBase(api.runtime.getURL("pz/"));

export async function bg(type, data) {
  const r = await api.runtime.sendMessage(Object.assign({ type }, data || {}));
  if (!r) throw new Error(t("Something went wrong (%s).", "background"));
  if (!r.ok) { const e = new Error(r.error); e.status = r.status; throw e; }
  return r.data;
}

// signIn checks the master password with the server. It returns
// { next: "2fa", pending, wrap } when a second factor is needed; otherwise
// the extension is signed in and unlocked.
// ---- key derivation: this browser remembers the strongest settings it
// used for an account (server and e-mail) and refuses weaker ones, so a
// changed or malicious server cannot get an auth key that is cheaper to
// attack. Signing out here, or linking through the web vault, forgets it.

const kdfKey = (server, email) => server + "|" + String(email || "").toLowerCase();

// Without an earlier value there is nothing to compare with: settings below
// PassZit's own are then named and asked about (the error has weak: the
// settings; accepted: those the user agreed to).
export async function kdfCheck(server, email, kdf, accepted) {
  const { kdfSeen } = await api.storage.local.get({ kdfSeen: {} });
  const seen = kdfSeen[kdfKey(server, email)];
  if (seen && pz.kdfBelow(kdf, seen)) {
    throw new Error(t("The server asks for weaker key derivation for this account than this browser used before, so PassZit stops here. If your administrator lowered it on purpose, connect the extension with \"Connect with the web vault\" instead."));
  }
  if (!seen && pz.kdfBelow(kdf, pz.DEFAULT_KDF) && !(accepted && pz.validKDF(accepted) && !pz.kdfBelow(kdf, accepted))) {
    throw Object.assign(new Error(t("The server asks for weaker protection of your master password than PassZit uses by itself. That is right only when your administrator set it so. The password was not used yet.")), { weak: kdf });
  }
}

export async function kdfUsed(server, email, kdf) {
  if (!pz.validKDF(kdf)) return;
  const { kdfSeen } = await api.storage.local.get({ kdfSeen: {} });
  const k = kdfKey(server, email);
  const seen = kdfSeen[k];
  if (seen && !pz.kdfBelow(seen, kdf)) return;
  // the floor only rises: memory and passes each keep their highest value
  const same = seen && seen.alg === kdf.alg && pz.validKDF(seen);
  kdfSeen[k] = { alg: kdf.alg, m: same && kdf.alg === "argon2id" ? Math.max(seen.m, kdf.m) : kdf.m, t: same ? Math.max(seen.t, kdf.t) : kdf.t, p: kdf.p };
  await api.storage.local.set({ kdfSeen });
}

export async function signIn(origin, email, password, device, accepted) {
  const pre = await call(origin, "", "POST", "/api/ext/prelogin", { email });
  await kdfCheck(origin, email, pre.kdf, accepted);
  const { auth, wrap } = await pz.keysFromPassword(password, pz.unb64u(pre.salt), pre.kdf);
  const res = await call(origin, "", "POST", "/api/ext/login", { email, auth: pz.b64u(auth), device });
  pz.wipe(auth);
  await kdfUsed(origin, email, pre.kdf); // the server took the auth key: the account's settings
  await saveSettings({ server: origin, email, device, token: "" });
  if (res.next === "2fa") return { next: "2fa", pending: res.token, wrap };
  await finishSignIn(origin, res.token, wrap);
  return { next: "done" };
}

export async function secondFactor(origin, pending, wrap, code) {
  const res = await call(origin, pending, "POST", "/api/ext/login/2fa", { code });
  await finishSignIn(origin, res.token, wrap);
}

export async function finishSignIn(origin, token, wrap) {
  await saveSettings({ token });
  const acct = await call(origin, token, "GET", "/api/account");
  const keys = await pz.unlockAccount(wrap, acct);
  pz.wipe(wrap);
  await handOver(keys, acct);
}

// unlock opens the vault again with the master password.
export async function unlock(password, accepted) {
  const s = await settings();
  const acct = await call(s.server, s.token, "GET", "/api/account");
  await kdfCheck(s.server, s.email, acct.kdf, accepted);
  const { auth, wrap } = await pz.keysFromPassword(password, pz.unb64u(acct.salt), acct.kdf);
  pz.wipe(auth);
  let keys;
  try {
    keys = await pz.unlockAccount(wrap, acct);
  } catch (e) {
    throw e instanceof pz.DecryptError ? new Error(t("Wrong master password.")) : e;
  } finally {
    pz.wipe(wrap);
  }
  await kdfUsed(s.server, s.email, acct.kdf);
  await handOver(keys, acct);
}

async function handOver(keys, acct) {
  await bg("unlocked", { keys: { a: pz.b64u(keys.accountKey), p: pz.b64u(keys.privateKey), u: pz.b64u(keys.publicKey) }, lock: acct.lock_minutes, clip: acct.clipboard_seconds });
  pz.wipe(keys.accountKey);
}
