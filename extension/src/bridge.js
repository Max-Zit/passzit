// Runs only on the vault, account and Launcher pages of the PassZit server this
// extension is signed in to: it tells the page that the extension is here
// and passes its requests on — pair this browser with the MaxZit Launcher,
// open the connection of an item (by its id, after a yes in PassZit's
// window; the extension uses its own copy of the vault and never hands a
// password to the page), and share the unlocked state (one unlock and one lock
// for the page and the extension; the background checks the keys against
// the account, and asks the user in its own window before it gives its
// keys or links to an account the popup did not start). It reads nothing
// else from the page.
(() => {
  const api = globalThis.browser || globalThis.chrome;
  const say = (msg) => window.postMessage(msg, location.origin);
  // signIns: it knows items with several sign-ins (pz-connect-signin); creds:
  // also keys among them, and credentials from elsewhere (use); locks: it
  // tells when it was locked (pz-locked-at)
  const here = { type: "pz-ext-here", signIns: true, creds: true, locks: true };
  window.addEventListener("message", (e) => {
    if (e.source !== window || e.origin !== location.origin || !e.data) return;
    const m = e.data;
    if (m.type === "pz-ext-ping") { say(here); lockedAt(); }
    if (m.type === "pz-launcher-pair") {
      api.runtime.sendMessage({ type: "launcherPair" }).then((r) => { if (r && r.ok) say({ type: "pz-launcher-paired" }); }, () => {});
    }
    // the keys come only to a tab the extension opened, or after a yes in
    // PassZit's own window (ask: the user clicked "Unlock with the PassZit
    // extension"); unlocked tells the page that it may offer that
    if (m.type === "pz-keys-ask") {
      api.runtime.sendMessage({ type: "pageKeys", email: String(m.email || ""), ask: m.ask === true }).then(
        (r) => say({ type: "pz-keys", keys: r && r.ok && r.data ? r.data.keys : null, unlocked: !!(r && r.ok && r.data && r.data.unlocked) }),
        () => say({ type: "pz-keys", keys: null }));
    }
    if (m.type === "pz-keys-share" && m.keys) {
      api.runtime.sendMessage({ type: "pageUnlocked", email: String(m.email || ""), keys: m.keys, at: Number(m.at) || 0 }).catch(() => {});
    }
    if (m.type === "pz-lock") api.runtime.sendMessage({ type: "pageLock" }).catch(() => {});
    // "Connect with the web vault": the page asks the browser's name, then
    // passes the device token the server made for this extension
    if (m.type === "pz-link-ask") {
      api.runtime.sendMessage({ type: "pageLinkInfo" }).then((r) => say(Object.assign({ type: "pz-link-info" }, r && r.ok ? r.data : {})), () => say({ type: "pz-link-info" }));
    }
    if (m.type === "pz-ext-link" && typeof m.token === "string" && m.token.length <= 256) {
      api.runtime.sendMessage({ type: "pageLink", token: m.token, email: String(m.email || "") }).then(
        (r) => say({ type: "pz-ext-linked", ok: !!(r && r.ok), error: r && r.error }),
        (err) => say({ type: "pz-ext-linked", ok: false, error: String(err && err.message || err) }));
    }
    if (m.type === "pz-connect" && typeof m.id === "string" && m.id.length <= 64) {
      api.runtime.sendMessage({ type: "pageConnect", id: m.id }).then(
        (r) => say(Object.assign({ type: "pz-connect-result", id: m.id, ok: !!(r && r.ok), error: r && r.error }, r && r.ok ? r.data : {})),
        (err) => say({ type: "pz-connect-result", id: m.id, ok: false, error: String(err && err.message || err) }));
    }
    // the same for one of several sign-ins of an item. A message of its own:
    // an older extension would open the main one instead
    if (m.type === "pz-connect-signin" && typeof m.id === "string" && m.id.length <= 64 && typeof m.sign === "string" && m.sign.length <= 40 && (m.use === undefined || (typeof m.use === "string" && m.use.length <= 110))) {
      const to = { type: "pz-connect-result", id: m.id, sign: m.sign };
      api.runtime.sendMessage({ type: "pageConnect", id: m.id, sign: m.sign, use: m.use || "" }).then(
        (r) => say(Object.assign({}, r && r.ok ? r.data : {}, to, { ok: !!(r && r.ok), error: r && r.error })),
        (err) => say(Object.assign({}, to, { ok: false, error: String(err && err.message || err) })));
    }
  });
  say(here);
  // when the user last locked the extension: a page that was away at that
  // moment (a sleeping tab, one that showed another site) still has its keys
  // and forgets them now
  const lockedAt = () => api.runtime.sendMessage({ type: "pageLockedAt" }).then((r) => say({ type: "pz-locked-at", at: r && r.ok && r.data ? r.data.at : 0 }), () => {});
  lockedAt();
})();
