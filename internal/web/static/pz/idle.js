// The lock after inactivity on the pages without the vault. The unlocked
// keys stay with a tab when it leaves the vault for another page of PassZit;
// this forgets them when nobody used the browser's PassZit pages for the
// time set (the vault page has its own timer, for the same time).
import { hasKeys, keysSince, idleLeft, touch, lockNow, clearKeys, tellTabs, onTabs, wireLogout } from "./common.js";

let timer = 0, told = 0;

async function lock() {
  clearTimeout(timer);
  timer = 0;
  if (!hasKeys()) return;
  // first what is here: the server may take long to answer, or never
  wipe();
  tellTabs("lock");
  await lockNow();
  window.dispatchEvent(new Event("pz-locked"));
}

// wipe forgets the keys and what the page shows with them.
function wipe() {
  clearKeys();
  for (const d of document.querySelectorAll("dialog")) d.remove();
  window.dispatchEvent(new Event("pz-wipe"));
}

function check() {
  clearTimeout(timer);
  const left = idleLeft();
  if (left === null || !hasKeys()) return;
  if (left === 0) { lock(); return; }
  timer = setTimeout(check, left + 100);
}

function active() {
  if (!timer || !hasKeys()) return;
  if (idleLeft() === 0) { lock(); return; } // the computer slept past the time
  touch();
  if (Date.now() - told > 15000) { told = Date.now(); tellTabs("activity"); }
}

wireLogout();
check();
// keys that come later (a new master password on My account)
window.addEventListener("pz-unlocked", check);
// a lock in another tab, also when the server did not hear of it, or in the
// PassZit extension
onTabs((type, ext) => { if (type !== "lock") return; const had = hasKeys(); wipe(); if (ext && had) lockNow(); });
// the PassZit extension tells when the user last locked it: this page may
// have been away at that moment (other tabs may be unlocked anew, so only
// the keys here go)
window.addEventListener("message", (e) => {
  if (e.source !== window || e.origin !== location.origin || !e.data || e.data.type !== "pz-locked-at") return;
  if (!hasKeys() || !(e.data.at >= keysSince()) || !e.data.at) return;
  wipe();
  window.dispatchEvent(new Event("pz-locked"));
});
window.addEventListener("pageshow", (e) => { if (e.persisted && hasKeys()) location.reload(); });
const wakeUp = () => { if (timer && idleLeft() === 0) lock(); };
// a session ended elsewhere (another device, an administrator): this page
// shows nothing more of it when somebody looks at it again
document.addEventListener("visibilitychange", async () => {
  if (document.hidden || !hasKeys()) return;
  try {
    const r = await fetch("/api/revision", { credentials: "same-origin", cache: "no-store" });
    if (r.status === 401) wipe();
  } catch (e) { /* not reachable: nothing is known */ }
});
document.addEventListener("visibilitychange", wakeUp);
window.addEventListener("focus", wakeUp);
for (const ev of ["mousedown", "keydown", "touchstart", "wheel"]) document.addEventListener(ev, active, { passive: true });
