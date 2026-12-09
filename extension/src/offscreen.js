// Offscreen document (Chromium): puts a password of a connection on the
// clipboard or clears it after a copied password, because the background
// service worker has no clipboard. Only the background asks (no tab). A
// clear leaves the clipboard alone when it can be read and no longer holds
// what PassZit put there (onlyIf: its SHA-256); without the clipboardRead
// permission it cannot be read, and it is cleared as before.
chrome.runtime.onMessage.addListener((msg, sender, reply) => {
  if (!msg || (msg.type !== "offscreen-clear" && msg.type !== "offscreen-copy") || sender.tab) return;
  (async () => {
    const text = msg.type === "offscreen-copy" ? String(msg.text || "") : "";
    if (!text && msg.onlyIf) {
      const now = readClipboard();
      if (now !== null) {
        const h = Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(now))), (x) => x.toString(16).padStart(2, "0")).join("");
        if (h !== msg.onlyIf) return;
      }
    }
    const h = (e) => { e.clipboardData.setData("text/plain", text); e.preventDefault(); };
    document.addEventListener("copy", h);
    document.execCommand("copy");
    document.removeEventListener("copy", h);
  })().finally(() => reply({ ok: true }));
  return true;
});

function readClipboard() {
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
