// The lock after inactivity on the pages without the vault. The unlocked
// keys stay with a tab when it leaves the vault for another page of PassZit;
// this forgets them when nobody used the browser's PassZit pages for the
// time set (the vault page has its own timer, for the same time).
import { hasKeys, idleLeft, touch, lockNow, tellTabs } from "./common.js";

let timer = 0, told = 0;

async function lock() {
  clearTimeout(timer);
  timer = 0;
  if (!hasKeys()) return;
  await lockNow();
  tellTabs("lock");
  window.dispatchEvent(new Event("pz-locked"));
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

check();
for (const ev of ["mousedown", "keydown", "touchstart", "wheel"]) document.addEventListener(ev, active, { passive: true });
