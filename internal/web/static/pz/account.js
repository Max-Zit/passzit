// My account: change the master password, make or remove the recovery
// key. Both need the current master password; the keys are re-wrapped
// here in the browser.
import * as pz from "./crypto.js";
import { api, t, loadTexts, showError, nextFrame, confirmBox, unlockWithPassword, authFor, myAccount, kdfKeep, saveKeys, loadKeys, wireStrength, wireReveal, wireLogout, copy, onTabs, clearKeys } from "./common.js";

await loadTexts();
const errBox = document.getElementById("pz-error");
const okBox = document.getElementById("pz-ok");

const kdfText = (k) => k.alg === "argon2id" ? "Argon2id " + Math.round(k.m / 1024) + " MiB × " + k.t : "PBKDF2 " + k.t;

function ok(msg) { showError(errBox, ""); okBox.textContent = msg; okBox.hidden = false; okBox.scrollIntoView({ block: "nearest" }); }

function wire(id, handler) {
  const f = document.getElementById(id);
  if (!f) return;
  f.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    showError(errBox, "");
    okBox.hidden = true;
    const b = ev.submitter || f.querySelector("button.primary");
    if (b && b.dataset.ask && !(await confirmBox(b.dataset.ask, b.textContent, true))) return;
    if (b) { b.disabled = true; b.classList.add("loading"); }
    await nextFrame();
    try {
      await handler(f, b ? b.value : "");
    } catch (e) {
      showError(errBox, e.message);
    } finally {
      if (b) { b.disabled = false; b.classList.remove("loading"); }
    }
  });
}

wire("f-password", async (f) => {
  const acct = await myAccount();
  const pw = f.password.value;
  if (pw.length < acct.min_length) throw new Error(t("The master password must have at least %d characters.", acct.min_length));
  if (pw !== f.password2.value) throw new Error(t("The master passwords do not match."));
  if (pw === f.current.value) throw new Error(t("The new master password must be different."));
  let opened;
  try {
    opened = await unlockWithPassword(acct, f.current.value);
  } catch (e) {
    throw new Error(t("The current master password is wrong."));
  }
  // the policy's key derivation, but never weaker than now without a yes
  let kdf = acct.policy_kdf || acct.kdf;
  if (pz.kdfBelow(kdf, acct.kdf) && !(await confirmBox(t("The server's policy asks for weaker key derivation (%s) than your account uses now (%s): a stolen copy of the vault would be easier to attack. Only accept this if your administrator lowered it on purpose. Use the weaker settings?", kdfText(kdf), kdfText(acct.kdf)), t("Use the weaker settings"), true))) {
    kdf = acct.kdf;
  }
  const keys = await pz.rewrap(pw, opened.keys.accountKey, kdf);
  await api("POST", "/api/account/password", Object.assign({ current_auth: opened.auth }, keys));
  kdfKeep(acct.email, kdf);
  await saveKeys(opened.keys);
  f.reset();
  ok(t("Master password changed. Your other sessions were signed out."));
});

wire("f-recovery", async (f, op) => {
  const acct = await myAccount();
  if (op === "remove") {
    const auth = await authFor(acct, f.current.value);
    await api("POST", "/api/account/recovery", { current_auth: auth, recovery_auth: "", recovery_wrapped_key: "" });
    location.reload();
    return;
  }
  let opened;
  try {
    opened = await unlockWithPassword(acct, f.current.value);
  } catch (e) {
    throw new Error(t("The current master password is wrong."));
  }
  const key = pz.newRecoveryKey();
  const bundle = await pz.recoveryBundle(key, opened.keys.accountKey);
  await api("POST", "/api/account/recovery", Object.assign({ current_auth: opened.auth }, bundle));
  f.reset();
  document.getElementById("rkey-text").textContent = key;
  document.getElementById("rkey-show").hidden = false;
  ok(t("New recovery key saved. Store it now — it is shown only once."));
});

const pb = document.getElementById("rkey-print");
if (pb) pb.addEventListener("click", () => {
  const key = document.getElementById("rkey-text").textContent;
  const w = window.open("", "_blank", "width=600,height=400");
  if (!w) { copy(key, true); return; }
  const d = w.document;
  d.title = "PassZit — " + t("Recovery key");
  const h = d.createElement("h1"); h.textContent = "PassZit — " + t("Recovery key");
  const p = d.createElement("p"); p.textContent = t("Account") + ": " + document.body.querySelector(".uname").firstChild.textContent;
  const k = d.createElement("pre"); k.textContent = key; k.style.fontSize = "22px";
  const n = d.createElement("p"); n.textContent = t("Keep this paper safe. Anyone with this key and your second factor can take over your vault.");
  d.body.append(h, p, k, n);
  w.print();
});

wireStrength();
wireReveal();
wireLogout();
// a lock in a vault tab: this page forgets the keys it read too
onTabs((type) => { if (type === "lock") { clearKeys(); wipe(); leave(); } });
// what works with keys this page has read goes at once, not with the reload
window.addEventListener("pz-wipe", wipe);
function wipe() {
  for (const x of document.querySelectorAll("#pz-emergency, #f-unlock")) x.remove();
}
// and one after inactivity on this page (idle.js)
window.addEventListener("pz-locked", leave);
// A new recovery key is shown once and the former one no longer works: it
// stays on the screen until the user leaves the page.
function leave() {
  const k = document.getElementById("rkey-show");
  if (!k || k.hidden) location.reload();
}

// The fingerprint of the own public key, computed here from the unlocked
// keys (not taken from the server, which could show a different one).
(async () => {
  const box = document.getElementById("pz-fingerprint");
  try {
    const keys = await loadKeys();
    if (box && keys && keys.publicKey) box.textContent = await pz.fingerprint(keys.publicKey);
  } catch (e) { /* locked */ }
})();

// Two-factor sign-in: the apps and keys of the account
import "./factors.js";

// Security keys and passkeys
import("./keys.js").then(({ keysSupported, registerKey }) => {
  const f = document.getElementById("f-key");
  if (!f) return;
  if (!keysSupported()) {
    document.getElementById("key-unsupported").hidden = false;
    return;
  }
  const add = document.getElementById("key-add");
  add.hidden = false;
  add.addEventListener("click", () => {
    f.hidden = !f.hidden;
    add.setAttribute("aria-expanded", String(!f.hidden));
    if (!f.hidden) f.name.focus();
  });
  wire("f-key", async () => {
    // a new second factor needs the master password again
    const acct = await myAccount();
    const auth = await authFor(acct, f.password.value);
    f.password.value = "";
    try {
      await registerKey(f.name.value.trim(), auth);
    } catch (e) {
      if (e.name === "NotAllowedError" || e.name === "AbortError") throw new Error(t("The security key did not answer, or the request was cancelled."));
      if (e.name === "InvalidStateError") throw new Error(t("This security key is registered already."));
      throw e;
    }
    location.href = "/account#keys";
    location.reload();
  });
});

// Quick unlock with Windows Hello (a passkey of this device)
import("./hello.js").then(async ({ helloSupported, setupHello }) => {
  const f = document.getElementById("f-unlock");
  if (!f) return;
  if (!helloSupported()) {
    f.hidden = true;
    document.getElementById("unlock-unsupported").hidden = false;
    return;
  }
  // the account key: from this tab's unlocked vault, or the master password
  let keys = null;
  try { keys = await loadKeys(); } catch (e) { keys = null; }
  if (!keys) { f.password.hidden = false; f.password.required = true; }
  wire("f-unlock", async () => {
    if (!keys) {
      const acct = await myAccount();
      try { keys = (await unlockWithPassword(acct, f.password.value)).keys; } catch (e) { throw new Error(t("Wrong master password.")); }
      f.password.value = "";
    }
    try {
      await setupHello(f.name.value.trim(), keys.accountKey, document.body.dataset.email || "");
    } catch (e) {
      if (e.name === "NotAllowedError" || e.name === "AbortError") throw new Error(t("Windows Hello did not answer, or the request was cancelled."));
      if (e.name === "NotSupportedError") throw new Error(t("This device has no Windows Hello (or other passkey) set up."));
      throw e;
    }
    location.href = "/account#unlock";
    location.reload();
  });
});

// Emergency access
import("./emergency.js").then(({ initEmergency }) => {
  const box = document.getElementById("pz-emergency");
  if (box) initEmergency(box, document.body.dataset.email || "").catch((e) => { box.textContent = e.message; });
});
