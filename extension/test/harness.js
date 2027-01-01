// Test harness of the extension (test builds only): drives the real
// background through the same calls as the popup, against a test server,
// and reports the results to it. Run by internal/web TestExtensionInBrowser.
import { api, settings, saveSettings, sameServer, hostPattern, hostAllowed } from "../ext.js";
import { bg, signIn as signInReal, unlock as unlockReal, kdfUsed } from "../client.js";

// the test server uses quick, weak key derivation: agreed to, but for the
// steps about the question itself
const QUICK = { alg: "argon2id", m: 19 * 1024, t: 2, p: 1 };
const signIn = (origin, email, pw, device) => signInReal(origin, email, pw, device, QUICK);
const unlock = (pw) => unlockReal(pw, QUICK);

const q = new URLSearchParams(location.search);
const extra = +(q.get("extra") || 0) + +(q.get("signs") || 0); // more items, and further sign-ins of one of them
const server = q.get("server"), email = q.get("email"), pw = q.get("pw"), site = q.get("site"), other = q.get("other");
const out = { steps: [] };
const step = (name, ok, info) => { out.steps.push({ name, ok: !!ok, info: info === undefined ? "" : String(info) }); };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
// stuck: report how far it came before the test gives up (250 seconds)
const stuck = setTimeout(() => {
  step("harness", false, "stuck after: " + (out.steps.at(-1) || { name: "the start" }).name);
  fetch(server + "/harness-result", { method: "POST", body: JSON.stringify(out) });
}, 235 * 1000);

async function openTab(url) {
  const tab = await api.tabs.create({ url, active: false });
  for (let i = 0; i < 100; i++) {
    const t = await api.tabs.get(tab.id);
    if (t.status === "complete") return t;
    await sleep(100);
  }
  return tab;
}

async function valuesIn(tabId) {
  const [r] = await api.scripting.executeScript({ target: { tabId }, func: () => [...document.querySelectorAll("input")].map((i) => i.name + "=" + i.value).join("&") });
  return r.result;
}

async function attempt(name, fn) {
  try { const v = await fn(); step(name, true, v); return v; } catch (e) { step(name, false, e.message); return null; }
}

// answerAsk answers PassZit's question window (popup.html?ask=…) as the
// user would; returns what it asked, or null when no window opened.
// before runs while the question is open.
async function answerAsk(kind, ok, remember, before) {
  for (let i = 0; i < 50; i++) {
    for (const w of await api.windows.getAll({ populate: true })) for (const tb of w.tabs || []) {
      const m = /[?&]ask=([^&]+)/.exec(tb.url || "");
      if (!m) continue;
      const info = await bg("askInfo", { id: m[1] }).catch(() => null);
      if (!info || info.kind !== kind) continue;
      if (before) await before();
      await bg("askAnswer", { id: m[1], ok, remember: !!remember });
      await api.windows.remove(w.id).catch(() => {});
      return info;
    }
    await sleep(100);
  }
  return null;
}

// device changes the item with several sign-ins like another device would.
async function device(body) {
  const r = await fetch(server + "/harness-device", { method: "POST", body: JSON.stringify(body) });
  if (!r.ok) throw new Error("harness-device: " + r.status);
  return r.text();
}

// reloadSteps: the popup's Reload with a server that works, that is busy and
// that does not answer.
async function reloadSteps() {
  const fail = (how) => fetch(server + "/harness-sync?how=" + how).then((r) => r.text());
  const until = async (fn, ms) => { for (let i = 0; i < ms / 50; i++) { const v = fn(); if (v) return v; await sleep(50); } return null; };
  const frame = document.createElement("iframe");
  frame.src = "/popup.html";
  frame.style.cssText = "width:360px;height:560px";
  document.body.append(frame);
  const $ = (s) => frame.contentDocument && frame.contentDocument.querySelector(s);
  const click = () => $(".foot .iconbtn").click();
  await until(() => $(".foot .iconbtn"), 8000);
  step("popup: no note while the server answers", !$(".stale"));
  const users = async () => (await bg("search", { q: "" })).items.map((i) => i.username);
  await device({ sign: "ssh1", set: { username: "just-changed" } });
  const before = (await users()).includes("just-changed");
  click();
  const busy = !!$(".busyic") && $(".foot .iconbtn").disabled;
  const said = await until(() => $(".toast"), 8000);
  step("popup: Reload shows that it works and that it is done", busy && !!said && !$(".busyic") && !$(".stale"), busy + " " + (said && said.textContent));
  step("popup: Reload brings the change", !before && (await users()).includes("just-changed"));
  for (const how of ["busy", "drop"]) {
    await fail(how);
    click();
    const note = await until(() => !$(".busyic") && $(".stale"), 8000); // (not the one from before)
    step("popup: Reload says why nothing came (" + how + ")", !!note && !$(".busyic") && !$(".foot .iconbtn").disabled && !/%s|1970/.test(note.textContent) && /\d/.test(note.textContent), note && note.textContent);
    step("popup: the vault stays usable (" + how + ")", (await users()).includes("just-changed"));
  }
  const p = await bg("page");
  step("opening the popup without the server says so", !!p.stale && p.stale.network && p.stale.at > 0, JSON.stringify(p.stale));
  // a server that never answers holds the popup up for a moment only
  await fail("hang");
  const t0 = performance.now(), h = await bg("page"), ms = Math.round(performance.now() - t0);
  step("a server that hangs does not hold up the popup", !!h.stale && ms > 3000 && ms < 8000, ms + " ms");
  await fail("");
  click();
  step("popup: the note goes once the server is back", !!(await until(() => $(".toast") && !$(".stale"), 8000)));
  await device({ sign: "ssh1", set: { username: "bzadmin" } });
  await bg("sync");
  frame.remove();
}

// mode=optional: the extension starts without host permissions, like one
// from a store, and asks for its server's host on a click (the test clicks).
// The server runs on a port other than 443: the permission must not name
// the port (Firefox ignores such patterns), yet the server, its vault page
// and a MaxZit console on that port must all work.
async function optionalMode() {
  try {
    step("starts without host access", !(await hostAllowed(server)));
    const granted = await new Promise((res) => {
      const btn = document.createElement("button");
      btn.textContent = "Allow";
      btn.style.cssText = "position:fixed;inset:0;width:100%;height:100%";
      btn.onclick = () => { btn.remove(); api.permissions.request({ origins: sameServer(server).map(hostPattern) }).then(res, (e) => res("error: " + e.message)); };
      document.body.append(btn);
    });
    step("host permission without the port granted", granted === true, granted);
    step("server reachable on port " + new URL(server).port, await hostAllowed(server));
    await signIn(server, email, pw, "Harness optional");
    step("signed in over the granted host", (await bg("status")).unlocked);
    await saveSettings({ consoles: [new URL(server).origin] });
    await bg("settingsChanged");
    const regs = await api.scripting.getRegisteredContentScripts().catch(() => []);
    step("bridge and console scripts registered", ["pz-bridge", "pz-console"].every((id) => regs.some((r) => r.id === id)), JSON.stringify(regs.map((r) => [r.id, r.matches])));
    const inTab = async (tabId, func) => {
      for (let i = 0; ; i++) {
        try { return (await api.scripting.executeScript({ target: { tabId }, world: "MAIN", func }))[0].result; } catch (e) { if (i >= 30) throw e; await sleep(200); }
      }
    };
    const vp = await openTab(server + "/vault-probe");
    await sleep(300);
    const info = await inTab(vp.id, () => new Promise((res) => {
      addEventListener("message", (e) => { if (e.data && e.data.type === "pz-link-info") res(e.data); });
      postMessage({ type: "pz-link-ask" }, location.origin);
      setTimeout(() => res(null), 3000);
    }));
    step("vault page on that port reaches the extension", info && info.device && info.signedIn === true, JSON.stringify(info));
    const cp = await openTab(server + "/console-probe");
    await sleep(300);
    const state = await inTab(cp.id, () => new Promise((res) => {
      addEventListener("message", (e) => { if (e.source === window && e.data && e.data.type === "maxzit-passzit") res(e.data.state); });
      postMessage({ type: "maxzit-passzit-ask" }, location.origin);
      setTimeout(() => res("no answer"), 1500);
    }));
    step("MaxZit console on that port reaches the extension", state === "ready", state);
    await saveSettings({ consoles: [] });
    await bg("logout");
  } catch (e) {
    step("harness", false, e.stack || e.message);
  }
}

// mode=idle: the browser stops the background soon (a short idle time, set
// by the test). "Open with" of a console waits for the unlock all the same.
async function idleMode() {
  try {
    for (let i = 0; i < 100 && !(await api.permissions.contains({ origins: [new URL(site).origin + "/*"] })); i++) await sleep(100);
    await signIn(server, email, pw, "Harness idle");
    const consoleSite = server.replace("127.0.0.1", "localhost");
    await saveSettings({ consoles: [consoleSite] });
    await bg("settingsChanged");
    await bg("lock");
    const cp = await openTab(consoleSite + "/console-probe");
    await sleep(500);
    await api.scripting.executeScript({ target: { tabId: cp.id }, world: "MAIN", func: () => {
      postMessage({ type: "maxzit-open", nonce: "0123456789abcdef0123456789abcdef", tool: "ssh", host: "10.20.30.40", port: 0, user: "", device: "probe" }, location.origin);
    } });
    let id = "", win = 0;
    for (let i = 0; i < 40 && !id; i++) {
      await sleep(100);
      for (const w of await api.windows.getAll({ populate: true })) for (const tb of w.tabs || []) {
        const m = /unlock=open&open=([^&]+)/.exec(tb.url || "");
        if (m) { id = m[1]; win = w.id; }
      }
    }
    step("an unlock window opens", !!id);
    await sleep(28000); // the user types the master password; the background ends
    const seen = await bg("openPendingInfo", { id });
    step("the unlock window still knows the device", seen && seen.host === "10.20.30.40", JSON.stringify(seen));
    await unlock(pw);
    const ran = await bg("openPending", { id });
    step("after the unlock it goes on", ran && ran.ok, JSON.stringify(ran));
    await sleep(28000); // reading the question takes a while, too
    const aq = await answerAsk("consoleOpen", false);
    step("the question is still open", aq && aq.info.name === "Probe server", JSON.stringify(aq));
    if (win) await api.windows.remove(win).catch(() => {});
  } catch (e) {
    step("harness", false, e.stack || e.message);
  }
}

async function loaded(tabId) {
  await sleep(300);
  for (let i = 0; i < 50; i++) { if ((await api.tabs.get(tabId)).status === "complete") return; await sleep(100); }
}

// waits is what PassZit keeps for a code that follows by itself; codeIn the
// code in the page, waiting for it up to ms ("": none came).
async function waits() { return (await api.storage.session.get("pzCode")).pzCode; }
async function codeIn(tabId, ms) {
  for (const end = Date.now() + ms; ;) {
    const v = /otp=(\d*)/.exec(await valuesIn(tabId).catch(() => ""));
    if (v && v[1]) return v[1];
    if (Date.now() > end) return "";
    await sleep(150);
  }
}

// fields.js on many small pages: which fields a person can see, and which
// one surely wants the code of an authenticator app.
const SEEN = [
  ["plain", "<input name=a>", "a"],
  ["below the window", "<div style='height:3000px'></div><input name=a>", "a"],
  ["see-through parent", "<div style='opacity:0'><input name=a></div>", ""],
  ["see-through filter", "<div style='filter:opacity(0)'><input name=a></div>", ""],
  ["left of the window", "<input name=a style='position:absolute;left:-5000px'>", ""],
  ["right of the window", "<input name=a style='position:absolute;left:9000px'>", ""],
  ["above the page", "<input name=a style='position:absolute;top:-500px'>", ""],
  ["clip-path", "<input name=a style='clip-path:inset(100%)'>", ""],
  ["clip-path of a parent", "<div style='clip-path:polygon(0 0,0 0,0 0)'><input name=a></div>", ""],
  ["clip-path below the window", "<div style='height:3000px'></div><div style='clip-path:circle(0)'><input name=a></div>", ""],
  ["old clip", "<div style='position:absolute;clip:rect(0,0,0,0)'><input name=a></div>", ""],
  ["parent without height", "<div style='height:0;overflow:hidden'><input name=a></div>", ""],
  ["parent without width", "<div style='width:0;height:50px;overflow:hidden'><input name=a></div>", ""],
  ["tiny", "<input name=a style='width:2px;height:2px;padding:0;border:0'>", ""],
  ["scaled away", "<div style='transform:scale(0.001)'><input name=a></div>", ""],
  ["hidden", "<div style='visibility:hidden'><input name=a></div><div style='display:none'><input name=b></div>", ""],
  ["dialog inside a cut parent", "<div style='height:0;overflow:hidden'><div style='position:fixed;top:50px;left:50px'><input name=a></div></div>", "a"],
  ["placed outside a static cut parent", "<div style='height:0;overflow:hidden'><div style='position:absolute;top:50px'><input name=a></div></div>", "a"],
  ["cut by a placed parent", "<div style='height:0;overflow:hidden;position:relative'><div style='position:absolute;top:50px'><input name=a></div></div>", ""],
  ["further down in a part that scrolls", "<div style='height:200px;overflow:auto'><div style='height:900px'></div><input name=a></div>", "a"],
  ["under a banner over the page", "<input name=a><div style='position:fixed;inset:0;background:#fff'>Cookies?</div>", "a"],
  ["see-through twice", "<div style='filter:opacity(0.2) blur(0px) opacity(0.2)'><input name=a></div>", ""],
  ["an empty mask", "<div style='-webkit-mask-image:linear-gradient(transparent,transparent);mask-image:linear-gradient(transparent,transparent)'><input name=a></div>", ""],
  ["a fading mask", "<div style='-webkit-mask-image:linear-gradient(black,transparent);mask-image:linear-gradient(black,transparent)'><input name=a></div>", "a"],
  ["fixed inside a cut parent that holds it (will-change)", "<div style='height:0;overflow:hidden;will-change:transform'><div style='position:fixed;top:50px'><input name=a></div></div>", ""],
  ["fixed inside a cut parent that holds it (translate)", "<div style='height:0;overflow:hidden;translate:1px'><div style='position:fixed;top:50px'><input name=a></div></div>", ""],
  ["fixed inside a cut parent that holds it (backdrop-filter)", "<div style='height:0;overflow:hidden;backdrop-filter:blur(1px)'><div style='position:fixed;top:50px'><input name=a></div></div>", ""],
  ["parent without a box", "<div style='display:contents;overflow:hidden'><input name=a></div>", "a"],
  ["cut only sideways", "<div style='height:0;overflow-x:clip'><input name=a></div>", "a"],
  ["cut only sideways, and out there", "<div style='width:200px;overflow-x:clip'><input name=a style='margin-left:300px'></div>", ""],
  ["a slanted part below the window", "<div style='height:3000px'></div><div style='clip-path:polygon(0 0,100% 10%,100% 100%,0 90%);padding:60px'><input name=a></div>", "a"],
  ["a round part below the window", "<div style='height:3000px'></div><div style='clip-path:inset(0 round 12px);padding:60px'><input name=a></div>", "a"],
  ["behind an open dialog", "<input name=a><dialog id=d>Cookies?</dialog>", "a"],
  ["in a part switched off for a dialog", "<div inert><input name=a></div>", "a"],
  ["label over the field", "<div style='position:relative'><input name=a id=a><label for=a style='position:absolute;left:4px;top:2px'>E-mail address of yours</label></div>", "a"],
];
const F = (x) => "<form>" + x + "</form>";
const CLEAR = [
  ["one-time-code", F("<input name=x autocomplete=one-time-code>"), "x"],
  ["a clear name", "<h1>Sign in</h1>" + F("<input name=userOtpCode>"), "userOtpCode"],
  ["a clear label", "<h1>Sign in</h1>" + F("<label>2FA code <input name=x></label>"), "x"],
  ["six boxes", "<h1>Sign in</h1>" + F("<input name=a maxlength=1><input name=b maxlength=1><input name=c maxlength=1><input name=d maxlength=1><input name=e maxlength=1><input name=f maxlength=1>"), "a,b,c,d,e,f"],
  ["four boxes", "<h1>Sign in</h1>" + F("<input name=a maxlength=1><input name=b maxlength=1><input name=c maxlength=1><input name=d maxlength=1>"), ""],
  ["only called code", "<h1>Sign in</h1>" + F("<label>Code <input name=code></label>"), ""],
  ["only called token or kod", F("<input name=token>") + F("<input name=kod>"), ""],
  ["a coupon", F("<label>Coupon code <input name=otp></label>"), ""],
  ["a postal code", F("<label>Postal code <input name=x inputmode=numeric maxlength=5></label>"), ""],
  ["by SMS", F("<p>We sent a code to your phone</p><p>SMS code</p><input name=x autocomplete=one-time-code>"), ""],
  ["by e-mail", F("<p>Enter the code we have sent to your e-mail address.</p><input name=x autocomplete=one-time-code>"), ""],
  ["by SMS in Serbian", F("<p>Poslali smo kod na va\u0161 telefon</p><input name=x autocomplete=one-time-code>"), ""],
  ["the app, SMS as another way", F("<p>Enter the code of your authenticator app.</p><input name=x autocomplete=one-time-code><a>Send a code by SMS instead</a>"), ""],
  ["two candidates", F("<input name=x autocomplete=one-time-code><input name=otp>"), ""],
  ["filled already", F("<input name=x autocomplete=one-time-code value=12>"), ""],
  ["a password of another form", F("<input name=x autocomplete=one-time-code>") + F("<input type=password name=p>"), ""],
  ["a new password beside it", F("<input name=x autocomplete=one-time-code><input type=password name=p autocomplete=new-password>"), ""],
  ["user and password of the same form", F("<label>E-mail <input name=user></label><input type=password name=p><input name=x autocomplete=one-time-code>"), "x"],
  ["only a password beside it", F("<input type=password name=p><input name=x autocomplete=one-time-code>"), ""],
  ["a new e-mail address with password and code", F("<label>New e-mail address <input name=mail></label><input type=password name=p><input name=x autocomplete=one-time-code>"), ""],
  // what an independent review found
  ...[["en", "Turn off 2-step verification"], ["en", "Turning off two-factor authentication"], ["pt", "Desativar a verifica\u00e7\u00e3o em duas etapas"], ["pt", "Desligar a autentica\u00e7\u00e3o de dois fatores"],
    ["nl", "Tweestapsverificatie uitschakelen"], ["nl", "Zet verificatie in twee stappen uit"], ["ru", "\u041e\u0442\u043a\u043b\u044e\u0447\u0438\u0442\u044c \u0434\u0432\u0443\u0445\u0444\u0430\u043a\u0442\u043e\u0440\u043d\u0443\u044e \u0430\u0443\u0442\u0435\u043d\u0442\u0438\u0444\u0438\u043a\u0430\u0446\u0438\u044e"],
    ["sr", "Isklju\u010di dvofaktorsku prijavu"], ["pl", "Wy\u0142\u0105cz logowanie dwuetapowe"], ["de", "Zwei-Faktor-Anmeldung ausschalten"], ["ja", "\u4e8c\u6bb5\u968e\u8a8d\u8a3c\u3092\u7121\u52b9\u306b\u3059\u308b"],
    ["en", "Approve payments"], ["en", "Confirm transfers"], ["de", "Zahlungsfreigabe"], ["de", "Ihre \u00dcberweisung best\u00e4tigen"], ["en", "Send 500 EUR to Bob"], ["en", "Withdrawal of $20.00"],
    ["ru", "\u041f\u043e\u0434\u0442\u0432\u0435\u0440\u0434\u0438\u0442\u0435 \u043f\u043b\u0430\u0442\u0451\u0436"], ["en", "Check your email for a 6-digit code"], ["en", "We texted you a code"], ["en", "Text messages: enter your code"],
    ["ru", "\u041a\u043e\u0434 \u0438\u0437 \u0421\u041c\u0421"], ["ru", "\u041c\u044b \u043e\u0442\u043f\u0440\u0430\u0432\u0438\u043b\u0438 \u0432\u0430\u043c \u043a\u043e\u0434"], ["nl", "We hebben je een code gestuurd"], ["tr", "Telefonunuza bir kod g\u00f6nderdik"],
    ["en", "Change your password"], ["en", "Security settings"], ["en", "Set up your authenticator app"]].flatMap(([l, x]) => [
    ["heading (" + l + ") " + x, "<h1>" + x + "</h1>" + F("<input name=x autocomplete=one-time-code>"), ""],
    ["beside the form (" + l + ") " + x, "<div><p>" + x + "</p>" + F("<label>User <input name=user></label><input type=password name=p><input name=x autocomplete=one-time-code>") + "</div>", ""],
    ["with a sign-in word (" + l + ") " + x, "<h1>Log in</h1><p>" + x + "</p>" + F("<input name=otp>"), ""]]),
  ["SMS on a page that also names an app", "<h1>Sign in</h1><p>Enter the code from the SMS or your authenticator app</p>" + F("<input name=x autocomplete=one-time-code>"), ""],
  ["a recovery code", "<h1>Log in</h1>" + F("<input name=2fa_recovery_code>"), ""],
  ["a backup code by its label", "<h1>Log in</h1>" + F("<label>Backup code <input name=x autocomplete=one-time-code></label>"), ""],
  // sign-ins that must keep working
  ["a name only, on a page that speaks of the sign-in", "<h1>Log in</h1>" + F("<label>Two-factor code <input name=otp></label>"), "otp"],
  ["a name only, nothing about a sign-in", "<h1>Welcome</h1>" + F("<label>Two-factor code <input name=otp></label>"), ""],
  ["GitHub", "<h1>Two-factor authentication</h1>" + F("<label>Authentication code</label><input name=app_otp autocomplete=one-time-code><p>Open your two-factor authenticator (TOTP) app or browser extension to view your authentication code.</p>"), "app_otp"],
  ["German", "<h1>Anmeldung</h1>" + F("<p>Geben Sie die 6 Zahlen aus Ihrer Authenticator-App ein.</p><input name=otp>"), "otp"],
  ["Serbian", "<h1>Prijava</h1>" + F("<p>Unesite kod iz aplikacije.</p><input name=otp>"), "otp"],
  ["Japanese", "<h1>\u30ed\u30b0\u30a4\u30f3</h1>" + F("<input name=otp>"), "otp"],
  ["Russian", "<h1>\u0412\u043e\u0439\u0442\u0438</h1>" + F("<input name=otp>"), "otp"],
  ["menus and other places do not count", "<nav>Payments Settings Transfers</nav><h1>Sign in</h1>" + F("<input name=otp>") + "<footer>E-mail support, pay online</footer>", "otp"],
  ["PayPal", "<h1>PayPal: Log in</h1>" + F("<input name=otp>"), "otp"],
  ["switching the second factor off", "<h1>Disable two-factor authentication</h1>" + F("<input name=x autocomplete=one-time-code>"), ""],
  ["a new key being set up", F("<p>Scan the QR code with your authenticator app, then enter the code</p><input name=x autocomplete=one-time-code>"), ""],
  ["a payment", "<h1>Confirm the transfer</h1>" + F("<input name=x autocomplete=one-time-code>"), ""],
  ["a card", F("<input name=x autocomplete=one-time-code><input autocomplete=cc-number>"), ""],
  ["hidden", "<div style='opacity:0'>" + F("<input name=x autocomplete=one-time-code>") + "</div>", ""],
];

// Which text field before the password is the user name.
const P = "<input type=password name=p>";
const USERS = [
  ["a short customer number, login", F("<input name=login inputmode=numeric maxlength=8>" + P), "login"],
  ["a short customer number, nif", F("<input name=nif inputmode=numeric maxlength=8>" + P), "nif"],
  ["a short customer number, konto", F("<label>Konto <input name=konto inputmode=numeric maxlength=6></label>" + P), "konto"],
  ["user name before a short number", F("<input name=user><input name=n inputmode=numeric maxlength=6>" + P), "user"],
  ["a text before a short number", F("<input name=who><input name=n inputmode=numeric maxlength=6>" + P), "who"],
  ["a code alone", F("<label>Code <input name=x inputmode=numeric maxlength=6></label>" + P), ""],
  ["a one-time code alone", F("<input name=x autocomplete=one-time-code>" + P), ""],
  ["a customer code", F("<input name=customerCode>" + P), "customerCode"],
  ["an e-mail address before a code", F("<input name=m type=email><input name=otp>" + P), "m"],
];

// fillingSteps: what is filled where, and the one-time code that follows.
async function fillingSteps(login, siteTab) {
  const at = (p) => site.replace("/login", p);
  const go = async (tab, url) => { await api.tabs.update(tab.id, { url }); await loaded(tab.id); };
  const mask = (v) => String(v).replace(/pass=[^&]*/, "pass=…").replace(/\d{6}/, "######");
  const t1 = await openTab(at("/blank"));
  const probe = async (html, what) => {
    for (let i = 0; ; i++) { // (a just opened tab may not take scripts yet)
      try { await api.scripting.executeScript({ target: { tabId: t1.id }, files: [api.runtime.getURL("").startsWith("moz-") ? "/fields.js" : "fields.js"] }); break; } catch (e) { if (i >= 30) throw e; await sleep(100); }
    }
    const [r] = await api.scripting.executeScript({ target: { tabId: t1.id }, func: (h, w) => {
      document.body.innerHTML = h;
      const d = document.querySelector("dialog");
      if (d) d.showModal();
      const f = globalThis.pzFields, pass = document.querySelector("[name=p]");
      const list = w === "user name" ? [f.userField(f.usable().filter((i) => f.textual(i) && (pass.compareDocumentPosition(i) & 2)).reverse())].filter(Boolean) : w === "seen" ? [...document.querySelectorAll("input")].filter(globalThis.pzFields.visible) : (globalThis.pzFields.clearCode(undefined, true) || { fields: [] }).fields;
      const size = innerWidth + "x" + innerHeight;
      return [list.map((i) => i.name).join(","), size];
    }, args: [html, what] });
    if (r.error) step("fields: script", false, r.error.message || JSON.stringify(r.error));
    return r.result;
  };
  for (const [list, what, url] of [[SEEN, "seen"], [CLEAR, "code"], [USERS, "user name"], [SEEN, "seen", at("/blank") + "?quirks=1"]]) {
    if (url) await go(t1, url);
    const bad = [];
    let size = "";
    for (const [name, html, want] of list) { const [got, s] = (await probe(html, what)) || ["no answer"]; size = s; if (got !== want) bad.push(name + ": " + (got || "none")); }
    step("fields: " + what + (url ? " (page without a doctype)" : ""), !bad.length, bad.join("; ") + " (window " + size + ", " + list.length + " pages)");
  }
  // the popup showed another website than the tab has now
  const gone = await bg("fill", { id: login.id, tabId: siteTab.id, origin: "https://elsewhere.example" }).then(() => "filled", (e) => e.message);
  step("a page other than the popup showed is refused", /page changed/i.test(gone), gone);
  const any = await bg("fill", { id: login.id, tabId: siteTab.id, anyHost: true }).then(() => "filled", (e) => e.message);
  step("another address only with the page the user saw", /page changed/i.test(any), any);
  // everything on one page
  const t2 = await openTab(at("/both"));
  await bg("fill", { id: login.id, tabId: t2.id }).catch((e) => step("fill all at once", false, e.message));
  const v2 = await valuesIn(t2.id);
  step("user, password and code on one page", /user=alice@example\.com&pass=S3cret-For-Test!&otp=\d{6}$/.test(v2) && !(await waits()), mask(v2));
  // the next page
  await go(t2, site);
  await bg("fill", { id: login.id, tabId: t2.id });
  const w = await waits();
  step("code by itself: what waits holds no secret", w && w.tab === t2.id && !/S3cret|JBSWY/.test(JSON.stringify(w)), JSON.stringify(w));
  const t3 = await openTab(at("/code"));
  step("code by itself: not in another tab", (await codeIn(t3.id, 1500)) === "");
  await api.tabs.remove(t3.id).catch(() => {});
  await go(t2, at("/code"));
  step("code by itself: on the next page", /^\d{6}$/.test(await codeIn(t2.id, 5000)) && !(await waits()));
  await go(t2, at("/code"));
  step("code by itself: only once", (await codeIn(t2.id, 2000)) === "");
  // the next step without a new page
  const submit = () => api.scripting.executeScript({ target: { tabId: t2.id }, func: () => document.querySelector("button").click() });
  await go(t2, at("/step") + "?what=app");
  await bg("fill", { id: login.id, tabId: t2.id });
  await sleep(600);
  await submit();
  step("code by itself: in a field that appears later", /^\d{6}$/.test(await codeIn(t2.id, 5000)));
  await go(t2, at("/step") + "?what=sms");
  await bg("fill", { id: login.id, tabId: t2.id });
  await submit();
  step("code by itself: not for a code by SMS", (await codeIn(t2.id, 2500)) === "" && !!(await waits()));
  // another website in between
  await go(t2, site);
  await bg("fill", { id: login.id, tabId: t2.id });
  await go(t2, other.replace("/login", "/code"));
  step("code by itself: not on another website", (await codeIn(t2.id, 1500)) === "" && !(await waits()));
  await go(t2, at("/code"));
  step("code by itself: nor after coming back", (await codeIn(t2.id, 1500)) === "");
  // time over; switched off
  await go(t2, site);
  await bg("fill", { id: login.id, tabId: t2.id });
  await api.storage.session.set({ pzCode: Object.assign(await waits(), { until: Date.now() - 1 }) });
  await go(t2, at("/code"));
  step("code by itself: not after its time", (await codeIn(t2.id, 1500)) === "" && !(await waits()));
  await saveSettings({ fillCode: false });
  await go(t2, site);
  await bg("fill", { id: login.id, tabId: t2.id });
  step("code by itself: can be switched off", !(await waits()));
  await saveSettings({ fillCode: true });
  await bg("fill", { id: login.id, tabId: t2.id });
  await api.tabs.remove(t2.id).catch(() => {});
  await sleep(500);
  step("code by itself: forgotten with the tab", !(await waits()));
  // a website's script world cannot read the settings (the device token)
  if (api.storage.local.setAccessLevel) {
    const [r] = await api.scripting.executeScript({ target: { tabId: t1.id }, func: async () => {
      try { return "read " + Object.keys(await chrome.storage.local.get(null)).length; } catch (e) { return "refused"; }
    } });
    step("a page's script world cannot read the settings", r.result === "refused", r.result);
  } else step("this browser has no access level for the settings", true);
  // the shortcut a fresh browser gives PassZit (Chrome may leave it out)
  const cmd = (await api.commands.getAll()).find((c) => c.name === "fill-login");
  step("the shortcut is known to the browser", !!cmd, JSON.stringify(cmd));
  await api.tabs.remove(t1.id).catch(() => {});
}

if (q.get("mode") === "optional") await optionalMode(); else if (q.get("mode") === "idle") await idleMode(); else try {
  // A freshly installed Firefox add-on gets its host permissions a moment later.
  let granted = false;
  for (let i = 0; i < 100 && !granted; i++) {
    granted = await api.permissions.contains({ origins: [new URL(site).origin + "/*"] });
    if (!granted) await sleep(100);
  }
  step("host permission", granted);
  // wrong password first: refused, nothing stored
  await attempt("wrong password refused", async () => {
    try { await signIn(server, email, pw + "x", "Harness"); } catch (e) { return e.message; }
    throw new Error("signed in with a wrong password");
  });
  // the first sign-in here with weaker key derivation than PassZit's own:
  // asked, and a yes to other settings does not count for these
  const weak = async (accepted) => { try { await signInReal(server, email, pw, "Harness", accepted); return "signed in"; } catch (e) { return e.weak ? JSON.stringify(e.weak) : e.message; } };
  const w1 = await weak(), w2 = await weak({ alg: "argon2id", m: 32 * 1024, t: 2, p: 1 });
  step("weak key derivation at the first sign-in is asked about", w1 === JSON.stringify(QUICK) && w2 === w1 && !(await bg("status")).signedIn, w1 + " " + w2);
  await signIn(server, email, pw, "Harness Chrome");
  const st = await bg("status");
  step("signed in and unlocked", st.signedIn && st.unlocked);
  // the key derivation of the account is remembered; weaker settings from
  // the server later are refused before anything is derived
  const seen = (await api.storage.local.get({ kdfSeen: {} })).kdfSeen[server + "|" + email];
  step("key derivation remembered", seen && seen.alg === "argon2id", JSON.stringify(seen));
  await kdfUsed(server, email, { alg: "argon2id", m: 64 * 1024, t: 3, p: 4 });
  await attempt("weaker key derivation than before refused", async () => {
    try { await unlock(pw); } catch (e) { if (/weaker/.test(e.message)) return e.message; throw e; }
    throw new Error("unlocked with weaker key derivation");
  });
  await api.storage.local.set({ kdfSeen: {} });
  await unlock(pw);
  const all = await bg("search", { q: "" });
  step("items synced", all.items.length === 3 + extra, all.items.map((i) => i.name).join(","));
  const login = all.items.find((i) => i.name === "Test site");
  // a login somebody saved in a shared vault for this very page does not get
  // in front of the user's own one of the site
  const planted = await openTab(site.replace("/login", "/signup"));
  await api.tabs.update(planted.id, { active: true });
  const order = ((await bg("page")).matches || []).map((x) => x.name + (x.vault ? " in " + x.vault : ""));
  step("the own login before one of a shared vault for this very page", order.length === 2 && order[0] === "Test site" && order[1] === "Team signup in Team", order.join(","));
  await api.tabs.remove(planted.id).catch(() => {});
  // fill on the right site
  const tab = await openTab(site);
  await attempt("fill", () => bg("fill", { id: login.id, tabId: tab.id }).then((r) => JSON.stringify(r)));
  const v = await valuesIn(tab.id);
  step("filled values", v.includes("user=alice%40example.com") || v.includes("user=alice@example.com"), v);
  step("password filled", v.includes("pass=S3cret-For-Test!"), v.replace(/pass=[^&]*/, "pass=…"));
  step("hidden field untouched", v.includes("trap=&") || v.endsWith("trap="), v.replace(/pass=[^&]*/, "pass=…"));
  // the next page asks for the one-time code: Fill puts it in
  const tabCode = await openTab(site.replace("/login", "/code"));
  const rc = await attempt("fill the one-time code", () => bg("fill", { id: login.id, tabId: tabCode.id }).then((r) => JSON.stringify(r)));
  const vc = await valuesIn(tabCode.id);
  step("code filled", /"code":true/.test(rc || "") && /^otp=\d{6}$/.test(vc), vc.replace(/\d/g, "#"));
  await fillingSteps(login, tab);
  // the icon counts the logins of the site
  await saveSettings({ siteBadge: true });
  await bg("settingsChanged");
  let badgeText = "";
  for (let i = 0; i < 20 && badgeText !== "1"; i++) { badgeText = await api.action.getBadgeText({ tabId: tab.id }); if (badgeText !== "1") await sleep(100); }
  step("icon shows the login count", badgeText === String(1 + +(q.get("siteextra") || 0)), badgeText);
  await saveSettings({ siteBadge: false });
  await bg("settingsChanged");
  // the bridge script answers on the server's own Launcher page
  const regs = await api.scripting.getRegisteredContentScripts().catch((e) => [{ id: "error " + e.message }]);
  step("bridge registered", regs.some((r) => r.id === "pz-bridge"), JSON.stringify(regs.map((r) => [r.id, r.matches])));
  const probe = await openTab(server + "/launcher-probe");
  let title = "";
  for (let i = 0; i < 30 && title !== "here"; i++) { await sleep(100); title = (await api.tabs.get(probe.id)).title; }
  step("bridge answers on the Launcher page", title === "here", title);
  // the same server under its other loopback name (localhost ↔ 127.0.0.1)
  const twin = await openTab(server.replace("127.0.0.1", "localhost") + "/launcher-probe");
  let title2 = "";
  for (let i = 0; i < 30 && title2 !== "here"; i++) { await sleep(100); title2 = (await api.tabs.get(twin.id)).title; }
  step("bridge answers under localhost too", title2 === "here", title2);
  // one unlock: the vault page and the extension share the unlocked keys
  const vp = await openTab(server + "/vault-probe");
  // a just opened tab may not take scripts yet (Firefox): try again shortly
  const inPage = async (func, args) => {
    for (let i = 0; ; i++) {
      try { return (await api.scripting.executeScript({ target: { tabId: vp.id }, world: "MAIN", func, args }))[0].result; } catch (e) { if (i >= 30) throw e; await sleep(200); }
    }
  };
  const askFull = (email, user) => new Promise((res) => {
    addEventListener("message", (e) => { if (e.data && e.data.type === "pz-keys") res({ keys: e.data.keys || null, unlocked: !!e.data.unlocked }); });
    postMessage({ type: "pz-keys-ask", email, ask: user }, location.origin);
    setTimeout(() => res("timeout"), user ? 15000 : 3000);
  });
  const ask = (email) => new Promise((res) => {
    addEventListener("message", (e) => { if (e.data && e.data.type === "pz-keys") res(e.data.keys || null); });
    postMessage({ type: "pz-keys-ask", email }, location.origin);
    setTimeout(() => res("timeout"), 3000);
  });
  const post = (msg) => { postMessage(msg, location.origin); return true; };
  await sleep(300);
  // a script on the vault page alone gets no keys, only that the extension
  // is unlocked (so the page can offer "Unlock with the PassZit extension")
  const silent = await inPage(askFull, ["alice@example.com", false]);
  step("vault page gets no keys without the user", silent && silent.keys === null && silent.unlocked === true, JSON.stringify(silent));
  // the user refuses in PassZit's window: still nothing
  const refused = inPage(askFull, ["alice@example.com", true]);
  const rq = await answerAsk("vaultKeys", false);
  const rr = await refused;
  step("vault keys: PassZit asks in its own window", rq && rq.info && rq.info.origin === new URL(server).origin, JSON.stringify(rq));
  step("vault keys: a no gives nothing", rr && rr.keys === null, JSON.stringify(rr));
  // the user allows it
  const allowed = inPage(askFull, ["alice@example.com", true]);
  await answerAsk("vaultKeys", true);
  const keys = ((await allowed) || {}).keys;
  step("page gets the keys of the unlocked extension after a yes", keys && keys.a && keys.p && keys.u, keys ? "keys" : keys);
  step("no keys for another account", (await inPage(ask, ["bob@example.com"])) === null);
  // a connection opened from the vault page: PassZit asks in its own window
  // first (any script on the page could ask), and the page never gets a
  // password back
  const probeDev = (await bg("search", { q: "Probe server" })).items[0];
  const connectIn = (id) => new Promise((res) => {
    addEventListener("message", (e) => { if (e.data && e.data.type === "pz-connect-result" && e.data.id === id) res(e.data); });
    postMessage({ type: "pz-connect", id }, location.origin);
    setTimeout(() => res("timeout"), 15000);
  });
  const connNo = inPage(connectIn, [probeDev.id]);
  const cq = await answerAsk("pageConnect", false);
  const cn = await connNo;
  step("vault page: PassZit asks before it opens a connection", cq && cq.info && cq.info.name === "Probe server" && cq.info.host === "10.20.30.40" && cq.info.user === "root", JSON.stringify(cq));
  step("vault page: a no opens nothing", cn && cn.ok === false, JSON.stringify(cn));
  const connYes = inPage(connectIn, [probeDev.id]);
  const cq2 = await answerAsk("pageConnect", true);
  const cy = await connYes;
  step("vault page: no password comes back to the page", cq2 && cy && cy !== "timeout" && !("value" in cy) && !("copy" in cy) && !JSON.stringify(cy).includes("Device-Pass-1"), JSON.stringify(cy));
  // an item with several sign-ins (web and SSH of one device): each is on
  // its own, with its own user name, password and connection
  const dev = (await bg("search", { q: "Backup server" })).items;
  const by = (user) => dev.find((x) => x.username === user) || {};
  const [webAdmin, sshAdmin, webReport] = [by("admin"), by("bzadmin"), by("report")];
  step("several sign-ins: each is listed", dev.length === 3 && webAdmin.sign === "web" && sshAdmin.sign === "ssh" && webReport.sign === "web" && !webAdmin.connect && !webReport.connect && sshAdmin.id === webAdmin.id + "#ssh1",
    JSON.stringify(dev));
  step("one sign-in: no further word", probeDev.sign === "");
  step("several sign-ins: the password of each", (await bg("secret", { id: sshAdmin.id, field: "password" })).value === "Ssh-Bzadmin-1" && (await bg("secret", { id: webAdmin.id, field: "password" })).value === "Web-Admin-1");
  const gone = await bg("secret", { id: webAdmin.id + "#nope", field: "password" }).then((r) => r.value, (e) => "refused " + e.message);
  step("several sign-ins: an unknown one is not replaced by the main one", /^refused/.test(gone), gone.replace(/Web.*/, "…"));
  const devTab = await openTab(other);
  await attempt("several sign-ins: SSH is never filled into a page", async () => {
    try { await bg("fill", { id: sshAdmin.id, tabId: devTab.id, anyHost: true, origin: new URL(other).origin }); } catch (e) { return e.message; }
    throw new Error("filled the SSH login");
  });
  await bg("fill", { id: webReport.id, tabId: devTab.id }).catch((e) => step("fill the second web sign-in", false, e.message));
  const dv = await valuesIn(devTab.id);
  step("several sign-ins: the picked web one is filled", dv.includes("user=report") && dv.includes("pass=Web-Report-1"), dv.replace(/pass=[^&]*/, "pass=…"));
  await api.tabs.update(devTab.id, { active: true });
  const offered = ((await bg("page")).matches || []).map((x) => x.username).sort().join(",");
  step("several sign-ins: the page is offered its web ones only", offered === "admin,report", offered);
  // the shortcut: the login filled last comes first, pressed again the next
  const both = [];
  for (let i = 0; i < 3; i++) both.push([((await bg("fillBest").catch((e) => ({ id: e.message }))) || {}).id, /user=([^&]*)/.exec(await valuesIn(devTab.id))[1]]);
  step("shortcut: the best of several, then the next one", JSON.stringify(both) === JSON.stringify([[webReport.id, "report"], [webAdmin.id, "admin"], [webReport.id, "report"]]), JSON.stringify(both));
  step("the list has the same one on top", (await bg("page")).matches[0].id === webReport.id);
  // at the step for the code the same login stays, however often it is pressed
  await api.tabs.update(devTab.id, { url: other.replace("/login", "/code") });
  await loaded(devTab.id);
  const same = [];
  for (let i = 0; i < 3; i++) same.push((await bg("fillBest").catch((e) => ({ id: e.message }))).id);
  step("shortcut: the login stays the same at the code", same.every((x) => x === webReport.id), same.join(","));
  // a press that filled nothing does not count
  await api.tabs.update(devTab.id, { url: other.replace("/login", "/blank") });
  await loaded(devTab.id);
  const none = await bg("fillBest").then(() => "filled", (e) => e.message);
  await api.scripting.executeScript({ target: { tabId: devTab.id }, func: () => { document.body.innerHTML = "<form><input name=user><input type=password name=pass></form>"; } });
  const then = (await bg("fillBest").catch((e) => ({ id: e.message }))).id;
  step("shortcut: a press that filled nothing does not count", none !== "filled" && then === webReport.id, none + " " + then);
  // the popup: a held or too early Enter does not fill
  await api.tabs.update(devTab.id, { url: other });
  await loaded(devTab.id);
  const pop = await api.tabs.create({ url: api.runtime.getURL("popup.html"), active: false });
  let fillBtn = null;
  for (let i = 0; i < 1000 && !fillBtn; i++) {
    await bg("status"); // (no timer: this tab is in the background, where a second is the shortest)
    const v = api.extension.getViews().find((x) => x.location.pathname === "/popup.html");
    fillBtn = v && v.document.querySelector("button.fill");
  }
  const press = (repeat) => { const ev = new fillBtn.ownerDocument.defaultView.KeyboardEvent("keydown", { key: "Enter", bubbles: true, cancelable: true, repeat }); fillBtn.dispatchEvent(ev); return ev.defaultPrevented; };
  const early = fillBtn && press(false);
  await sleep(700);
  step("popup: Enter too early or held down does nothing", fillBtn && early && press(true) && !press(false), String(early));
  await api.tabs.remove(pop.id).catch(() => {});
  // the login changed after the Fill: its code does not follow
  await api.tabs.update(devTab.id, { url: other });
  await loaded(devTab.id);
  await bg("fill", { id: webReport.id, tabId: devTab.id });
  step("code by itself: waits after a Fill", (await waits()) && (await waits()).id === webReport.id);
  await device({ sign: "web2", set: { later: "kept too" } });
  await bg("sync");
  await api.tabs.update(devTab.id, { url: other.replace("/login", "/code") });
  await loaded(devTab.id);
  step("code by itself: not for a login that changed", (await codeIn(devTab.id, 2500)) === "" && !(await waits()));
  await api.tabs.remove(devTab.id).catch(() => {});
  const sent = async () => { const s = (await api.storage.session.get("pzTestSent")).pzTestSent; await api.storage.session.remove("pzTestSent"); return s || {}; };
  await sent();
  const signIn2 = (id, sign) => new Promise((res) => {
    addEventListener("message", (e) => { if (e.data && e.data.type === "pz-connect-result" && e.data.id === id && e.data.sign === sign) res(e.data); });
    postMessage({ type: "pz-connect-signin", id, sign }, location.origin);
    setTimeout(() => res("timeout"), 15000);
  });
  const says = await inPage(() => new Promise((res) => {
    addEventListener("message", (e) => { if (e.data && e.data.type === "pz-ext-here") res(e.data.signIns === true); });
    postMessage({ type: "pz-ext-ping" }, location.origin);
    setTimeout(() => res("no answer"), 3000);
  }), []);
  step("the page hears that several sign-ins are known", says === true, says);
  const sshYes = inPage(signIn2, [webAdmin.id, "ssh1"]);
  const sq = await answerAsk("pageConnect", true);
  const sy = await sshYes;
  const m1 = await sent();
  step("vault page: one of several sign-ins is shown before it opens", sq && sq.info.user === "bzadmin" && sq.info.host === "10.20.30.50" && sq.info.port === 2222 && sq.info.tool === "ssh", JSON.stringify(sq));
  step("vault page: SSH gets the SSH user and password", m1.user === "bzadmin" && m1.password === "Ssh-Bzadmin-1" && m1.host === "10.20.30.50" && m1.port === 2222, JSON.stringify(Object.assign({}, m1, { password: "…" })));
  step("vault page: the answer names the sign-in, no password", sy && sy !== "timeout" && sy.sign === "ssh1" && !JSON.stringify(sy).includes("Bzadmin-1"), JSON.stringify(sy));
  const wrong = [await inPage(signIn2, [webAdmin.id, "web2"]), await inPage(signIn2, [webAdmin.id, "nope"]), await inPage(signIn2, [webAdmin.id, "a#b"]), await inPage(connectIn, [webAdmin.id])];
  step("vault page: a sign-in without a connection opens nothing", wrong.every((x) => x && x.ok === false) && !(await sent()).host, JSON.stringify(wrong));
  // the item changes while the question is open: what the user did not see
  // is not opened
  const ssh = { tool: "ssh", host: "10.20.30.50", port: 2222 };
  const sshChange = (set) => device({ sign: "ssh1", set }).then(() => bg("sync"));
  for (const [what, set] of [["program", { connect: { ...ssh, tool: "telnet" } }], ["address", { connect: { ...ssh, host: "10.66.66.66" } }], ["port", { connect: { ...ssh, port: 23 } }], ["user", { username: "root" }], ["trash", null]]) {
    const wait = inPage(signIn2, [webAdmin.id, "ssh1"]);
    const asked = await answerAsk("pageConnect", true, false, () => (set ? sshChange(set) : device({ trash: "trash" }).then(() => bg("sync"))));
    const got = await wait;
    step("vault page: changed while asked (" + what + "): not opened", asked && got && got.ok === false && !(await sent()).host, JSON.stringify(got));
    if (set) await sshChange({ connect: ssh, username: "bzadmin" }); else { await device({ trash: "restore" }); await bg("sync"); }
  }
  // credentials from elsewhere: the sign-in holds none (what is still stored
  // in it is not used), PassZit asks which ones and where they go
  const probeRef = probeDev.id + "#", personal = { kind: "personal" };
  const noPw = (m) => JSON.stringify(Object.assign({}, m, m.password ? { password: "…" } : {}, m.key ? { key: "…" } : {}));
  const denied = (p) => p.then((r) => "answered " + JSON.stringify(r).length, (e) => String(e.status || e.message));
  const signIn3 = (id, sign, use) => new Promise((res) => {
    addEventListener("message", (e) => { if (e.data && e.data.type === "pz-connect-result" && e.data.id === id && e.data.sign === sign) res(e.data); });
    postMessage({ type: "pz-connect-signin", id, sign, use }, location.origin);
    setTimeout(() => res("timeout"), 15000);
  });
  await sshChange({ source: personal });
  const cs = (await bg("search", { q: "Backup server" })).items.find((x) => x.id === sshAdmin.id);
  step("personal credentials: listed without any", cs && cs.creds && cs.creds.ask === true && cs.creds.kind === "personal", JSON.stringify(cs));
  step("personal credentials: nothing without a choice", (await denied(bg("connect", { id: sshAdmin.id }))) === "424" && (await denied(bg("secret", { id: sshAdmin.id, field: "password" }))) === "424");
  const noUse = await inPage(signIn3, [webAdmin.id, "ssh1", ""]);
  step("vault page: without a choice nothing opens", noUse && noUse.ok === false && !(await sent()).host, JSON.stringify(noUse));
  const pg = inPage(signIn3, [webAdmin.id, "ssh1", probeRef]);
  const pq = await answerAsk("pageConnect", true);
  const py = await pg, pm = await sent();
  step("vault page: the window names the credentials and the address", pq && pq.info.host === "10.20.30.50" && pq.info.user === "root" && /Probe server/.test(pq.info.creds), JSON.stringify(pq && pq.info));
  step("vault page: they go to the item's address", pm.host === "10.20.30.50" && pm.port === 2222 && pm.user === "root" && pm.password === "Device-Pass-1" && !JSON.stringify(py).includes("Device-Pass-1"), noPw(pm));
  const cl = await bg("credList", { id: sshAdmin.id });
  step("the choice shows what fits and where it goes", cl.places.connect.host === "10.20.30.50" && cl.list.some((x) => x.ref === probeRef) && !cl.list.some((x) => x.ref === sshAdmin.id) && !JSON.stringify(cl).includes("Pass-1"), JSON.stringify(cl.places));
  step("chosen for another address than the item has: refused", !/^answered|^424/.test(await denied(bg("connect", { id: sshAdmin.id, use: probeRef, target: "x" }))) && !(await sent()).host);
  step("a choice for another address than shown is refused", /^answered/.test(await denied(bg("credChoose", { id: sshAdmin.id, use: probeRef, remember: false, target: cl.target }))) && !/^answered/.test(await denied(bg("credChoose", { id: sshAdmin.id, use: probeRef, remember: true, target: "x" }))) && !/^answered/.test(await denied(bg("credChoose", { id: sshAdmin.id, use: "nope#", remember: true, target: cl.target }))));
  await attempt("the choice is remembered", () => bg("credChoose", { id: sshAdmin.id, use: probeRef, remember: true, target: cl.target }).then(() => "yes"));
  // (the test has no launcher: the answer is an error, what went out counts)
  await bg("connect", { id: sshAdmin.id }).catch(() => {});
  const rm = await sent();
  step("then they are used at once", rm.host === "10.20.30.50" && rm.password === "Device-Pass-1", noPw(rm));
  step("and copied", (await bg("secret", { id: sshAdmin.id, field: "password" })).value === "Device-Pass-1");
  await bg("sync");
  step("the server keeps the choice", ((await bg("search", { q: "Backup server" })).items.find((x) => x.id === sshAdmin.id).creds || {}).ask === false);
  await sshChange({ connect: { ...ssh, host: "10.66.66.66" } });
  step("another address: asked again", (await denied(bg("connect", { id: sshAdmin.id }))) === "424" && !(await sent()).host);
  await sshChange({ connect: ssh, source: { kind: "item", item: probeDev.id, sign: "", vault: "x", name: "Probe" } });
  await bg("connect", { id: sshAdmin.id }).catch(() => {});
  const lm = await sent();
  step("a link in the same vault is used at once", lm.password === "Device-Pass-1" && lm.host === "10.20.30.50", noPw(lm));
  // a key among several sign-ins
  await sshChange({ source: null, ssh: { privateKey: "KEY-1", passphrase: "pp-1" } });
  await bg("connect", { id: sshAdmin.id }).catch(() => {});
  const km = await sent();
  step("a key goes out without the password beside it", km.key === "KEY-1" && km.passphrase === "pp-1" && !("password" in km) && km.user === "bzadmin", noPw(km));
  // use= on a sign-in with credentials of its own changes nothing
  await sshChange({ ssh: null });
  const pg2 = inPage(signIn3, [webAdmin.id, "ssh1", probeRef]);
  await answerAsk("pageConnect", true);
  await pg2;
  const um = await sent();
  step("a page cannot swap credentials", um.user === "bzadmin" && um.password === "Ssh-Bzadmin-1", noPw(um));
  // a website with personal credentials: filled only after the choice
  await device({ sign: "web2", set: { source: personal } });
  await bg("sync");
  const wTab = await openTab(other);
  step("a website is not filled without the choice", (await denied(bg("fill", { id: webReport.id, tabId: wTab.id }))) === "424" && !(await valuesIn(wTab.id)).includes("pass=Web"));
  await bg("fill", { id: webReport.id, tabId: wTab.id, use: probeRef, target: (await bg("credList", { id: webReport.id })).target }).catch((e) => step("fill the chosen credentials", false, e.message));
  const wv = await valuesIn(wTab.id);
  step("then it gets them", wv.includes("user=root") && wv.includes("pass=Device-Pass-1"), wv.replace(/pass=[^&]*/, "pass=…"));
  await api.tabs.remove(wTab.id).catch(() => {});
  await device({ sign: "web2", set: { source: null } });
  await bg("sync");
  // an item with very many sign-ins, as a member of a shared vault could
  // write one: the search stays quick, and a save keeps them all
  await device({ many: 20000 });
  await bg("sync");
  const t0 = performance.now();
  const lots = (await bg("search", { q: "Hostile many" })).items;
  const ms = Math.round(performance.now() - t0);
  step("very many sign-ins: listed up to a limit, quickly", lots.length > 0 && lots.length <= 100 && ms < 3000, lots.length + " in " + ms + " ms");
  await device({ many: -1 });
  await device({ many: 2000 });
  await bg("sync");
  const lots2 = (await bg("search", { q: "Hostile many" })).items;
  await attempt("very many sign-ins: a save", () => bg("addTotp", { uri: "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP", id: lots2[0].id.split("#")[0] }).then(() => "saved"));
  const kept = await device({ many: -1 });
  step("very many sign-ins: a save cuts none off", kept === "2000", kept);
  await bg("sync");
  // a vault tab the popup opens gets them at once (one unlock)
  await bg("openVault");
  const g = (await api.storage.session.get("pzVaultTab").catch(() => ({}))).pzVaultTab;
  const vt = g ? await api.tabs.get(g.tab).catch(() => null) : null;
  step("the vault tab opened from the popup is let in once", !!vt, JSON.stringify(g));
  if (vt) await api.tabs.remove(vt.id).catch(() => {});
  await api.storage.session.remove("pzVaultTab").catch(() => {});
  await inPage(post, [{ type: "pz-lock" }]);
  let locked = false;
  for (let i = 0; i < 20 && !locked; i++) { await sleep(100); locked = !(await bg("status")).unlocked; }
  step("locking the page locks the extension", locked);
  const bad = Object.assign({}, keys, { a: keys.p });
  await inPage(post, [{ type: "pz-keys-share", email: "alice@example.com", keys: bad }]);
  await sleep(800);
  step("wrong keys are refused", !(await bg("status")).unlocked);
  // the keys of another account the server made up: the key pair this
  // extension knows does not change
  const memKey = server + "|" + email;
  const mem = async (change) => { const { accounts } = await api.storage.local.get({ accounts: {} }); change(accounts[memKey] || (accounts[memKey] = {})); await api.storage.local.set({ accounts }); };
  let ownKey = "";
  await mem((a) => { ownKey = a.own; a.own = "another key"; });
  await inPage(post, [{ type: "pz-keys-share", email: "alice@example.com", keys }]);
  await sleep(700);
  step("a key pair other than the known one is refused", !!ownKey && !(await bg("status")).unlocked, ownKey);
  await mem((a) => { a.own = ownKey; });
  // keys from before the user locked here (a tab that slept) unlock nothing
  await api.storage.local.set({ lockedAt: Date.now() });
  await inPage(post, [{ type: "pz-keys-share", email: "alice@example.com", keys, at: Date.now() - 60000 }]);
  await sleep(700);
  step("keys from before the last lock unlock nothing", !(await bg("status")).unlocked);
  await inPage(post, [{ type: "pz-keys-share", email: "alice@example.com", keys, at: Date.now() + 1000 }]);
  let open = false;
  for (let i = 0; i < 30 && !open; i++) { await sleep(100); open = (await bg("status")).unlocked; }
  step("unlocking the page unlocks the extension", open);
  // locking here locks the pages of the server too; the time without use not
  const heard = () => { window.pzHeard = []; const c = new BroadcastChannel("pz-tabs"); c.onmessage = (e) => window.pzHeard.push(e.data); return true; };
  await inPage(heard, []);
  await bg("lock");
  await sleep(300);
  const told = await inPage(() => window.pzHeard, []);
  const when = await inPage(() => new Promise((res) => {
    addEventListener("message", (e) => { if (e.source === window && e.data && e.data.type === "pz-locked-at") res(e.data.at); });
    postMessage({ type: "pz-ext-ping" }, location.origin);
    setTimeout(() => res(0), 3000);
  }), []);
  step("a page that comes back hears when it was locked", when > Date.now() - 10000 && when <= Date.now(), String(when));
  step("locking the extension tells the pages of the server", told.some((m) => m.type === "lock" && m.ext === true), JSON.stringify(told));
  await unlock(pw);
  // the Reload button of the popup: the change comes, and what goes wrong is said
  await reloadSteps();
  // a MaxZit console (WatchZit) the user added: "Open with" of a device with
  // a saved login is taken by PassZit, others are left to the console
  const consoleSite = server.replace("127.0.0.1", "localhost");
  await saveSettings({ consoles: [consoleSite] });
  await bg("settingsChanged");
  const regs2 = await api.scripting.getRegisteredContentScripts().catch(() => []);
  step("console script registered", regs2.some((r) => r.id === "pz-console"), JSON.stringify(regs2.map((r) => [r.id, r.matches])));
  const cp = await openTab(consoleSite + "/console-probe");
  const openWith = (tool, host) => new Promise((res) => {
    const nonce = [...crypto.getRandomValues(new Uint8Array(16))].map((b) => b.toString(16).padStart(2, "0")).join("");
    addEventListener("message", (e) => { if (e.source === window && e.data && e.data.type === "maxzit-open-taken" && e.data.nonce === nonce) res("taken"); });
    postMessage({ type: "maxzit-open", nonce, tool, host, port: 0, user: "", device: "probe" }, location.origin);
    setTimeout(() => res("not taken"), 400);
  });
  const inConsole = async (args) => {
    for (let i = 0; ; i++) {
      try { return (await api.scripting.executeScript({ target: { tabId: cp.id }, world: "MAIN", func: openWith, args }))[0].result; } catch (e) { if (i >= 30) throw e; await sleep(200); }
    }
  };
  await sleep(300);
  const state = async () => {
    for (let i = 0; ; i++) {
      try {
        return (await api.scripting.executeScript({ target: { tabId: cp.id }, world: "MAIN", func: () => new Promise((res) => {
          addEventListener("message", (e) => { if (e.source === window && e.data && e.data.type === "maxzit-passzit") res(e.data.state); });
          postMessage({ type: "maxzit-passzit-ask" }, location.origin);
          setTimeout(() => res("no answer"), 1000);
        }) }))[0].result;
      } catch (e) { if (i >= 30) throw e; await sleep(200); }
    }
  };
  const st1 = await state();
  step("console: PassZit tells the console it is ready", st1 === "ready", st1);
  step("console: unknown device left to the console", (await inConsole(["ssh", "10.99.99.99"])) === "not taken");
  step("console: other tool left to the console", (await inConsole(["rdp", "10.20.30.40"])) === "not taken");
  // last: PassZit asks in its own window first; opening it then fails here
  // (no launcher), and the page shows that
  step("console: device with a saved login taken", (await inConsole(["ssh", "10.20.30.40"])) === "taken");
  const oq = await answerAsk("consoleOpen", true, true);
  step("console: PassZit asks before it opens the device", oq && oq.info && oq.info.host === "10.20.30.40" && oq.info.name === "Probe server" && oq.info.origin === new URL(consoleSite).origin, JSON.stringify(oq));
  let remembered = false;
  for (let i = 0; i < 20 && !remembered; i++) { remembered = (await settings()).openAllowed.includes(new URL(consoleSite).origin + " ssh 10.20.30.40 " + probeDev.id + " 22 root"); if (!remembered) await sleep(100); }
  step("console: the yes is remembered for this device", remembered, JSON.stringify((await settings()).openAllowed));
  await sent();
  step("console: a device in one of several sign-ins is taken", (await inConsole(["ssh", "10.20.30.50"])) === "taken");
  const oq2 = await answerAsk("consoleOpen", true, true);
  step("console: it is the SSH sign-in", oq2 && oq2.info && oq2.info.user === "bzadmin" && oq2.info.port === 2222 && oq2.info.name === "Backup server", JSON.stringify(oq2));
  let m2 = {};
  for (let i = 0; i < 30 && !m2.host; i++) { await sleep(100); m2 = await sent(); }
  step("console: SSH gets the SSH user and password", m2.user === "bzadmin" && m2.password === "Ssh-Bzadmin-1", JSON.stringify(Object.assign({}, m2, { password: "…" })));
  step("console: the yes holds for this sign-in", (await settings()).openAllowed.some((x) => x.includes(" " + sshAdmin.id + " 2222 bzadmin")), JSON.stringify((await settings()).openAllowed));
  await saveSettings({ openAllowed: [] });
  step("console: a program of the console's own takes the login too", (await inConsole(["custom", "10.20.30.50"])) === "taken");
  await answerAsk("consoleOpen", true, false, () => sshChange({ connect: { ...ssh, tool: "winscp" } }));
  await sleep(700);
  step("console: another program than the one shown is not opened", !(await sent()).host);
  await sshChange({ connect: ssh });
  await api.tabs.remove(cp.id).catch(() => {});
  await saveSettings({ openAllowed: [] });
  // locked: PassZit takes it and asks to unlock in a small window first
  await bg("lock");
  const cp2 = await openTab(consoleSite + "/console-probe");
  await sleep(300);
  let lockedAnswer = "";
  for (let i = 0; i < 30; i++) {
    try { lockedAnswer = (await api.scripting.executeScript({ target: { tabId: cp2.id }, world: "MAIN", func: openWith, args: ["ssh", "10.20.30.40"] }))[0].result; break; } catch (e) { await sleep(200); }
  }
  step("console: locked PassZit takes it", lockedAnswer === "taken", lockedAnswer);
  await sleep(500);
  const unlockWins = async () => (await api.windows.getAll({ populate: true })).filter((w) => (w.tabs || []).some((tb) => (tb.url || "").includes("popup.html?unlock=open")));
  const uws = await unlockWins();
  const uw = uws[0];
  const openId = uw ? ((/[?&]open=([^&]+)/.exec(uw.tabs.map((tb) => tb.url || "").join(" ")) || [])[1] || "") : "";
  step("console: an unlock window opens, bound to this request", uws.length === 1 && !!openId, uws.length + " " + openId);
  const po = await bg("openPendingInfo", { id: openId }).catch((e) => ({ error: e.message }));
  step("console: the unlock window names the console and the device", po && po.origin === new URL(consoleSite).origin && po.host === "10.20.30.40" && po.device === "probe", JSON.stringify(po));
  step("console: another window id gets nothing", (await bg("openPendingInfo", { id: "other" })) === null);
  // a second "Open with" while one waits: dropped (no other device, no new window)
  let second = "";
  for (let i = 0; i < 30; i++) {
    try { second = (await api.scripting.executeScript({ target: { tabId: cp2.id }, world: "MAIN", func: openWith, args: ["ssh", "10.20.30.99"] }))[0].result; break; } catch (e) { await sleep(200); }
  }
  await sleep(500);
  const po2 = await bg("openPendingInfo", { id: openId }).catch(() => null);
  step("console: a later request while one waits is dropped", second === "taken" && (await unlockWins()).length === 1 && po2 && po2.host === "10.20.30.40", second + " " + JSON.stringify(po2));
  await unlock(pw);
  // after the unlock in that window PassZit shows the login it would use and asks
  const ran = await bg("openPending", { id: openId }).catch((e) => ({ error: e.message }));
  const aq = await answerAsk("consoleOpen", false);
  step("console: after the unlock PassZit names the login and asks", ran && ran.ok && aq && aq.info && aq.info.name === "Probe server" && aq.info.user === "root", JSON.stringify([ran, aq]));
  if (uw) await api.windows.remove(uw.id).catch(() => {});
  await api.tabs.remove(cp2.id).catch(() => {});
  await saveSettings({ consoles: [] });
  await bg("settingsChanged");
  // another site: refused
  const tab2 = await openTab(other);
  await attempt("fill refused on another site", async () => {
    try { await bg("fill", { id: login.id, tabId: tab2.id }); } catch (e) { return e.message; }
    throw new Error("filled on another site");
  });
  const v2 = await valuesIn(tab2.id);
  step("other site untouched", !v2.includes("S3cret"), v2.replace(/pass=[^&]*/, "pass=…"));
  // offer to save: capture a sign-up form
  await saveSettings({ offerSave: true });
  await bg("settingsChanged");
  const tab3 = await openTab(site.replace("/login", "/signup"));
  await sleep(500);
  await api.scripting.executeScript({ target: { tabId: tab3.id }, func: () => {
    document.querySelector("[name=user]").value = "bob@example.com";
    document.querySelector("[name=pass]").value = "Brand-New-Pass-77";
    document.querySelector("button").click();
  } });
  let pend = 0;
  for (let i = 0; i < 30 && !pend; i++) { await sleep(100); pend = (await bg("status")).pending; }
  step("save offered", pend === 1, pend);
  // the only login with that user name is in a shared vault: the offer
  // names its vault, and nothing is changed there without a pick
  const team = (await bg("search", { q: "Team signup" })).items[0];
  const offer1 = ((await bg("page")).pending || [])[0];
  step("update offer names the vault", offer1 && offer1.targets.length === 1 && offer1.targets[0].vault === "Team" && !offer1.targets[0].own, JSON.stringify(offer1));
  await attempt("a shared login is not updated without a pick", async () => {
    try { await bg("pending", { index: 0, action: "save" }); } catch (e) { return e.message; }
    throw new Error("updated a login of a shared vault");
  });
  // into a shared vault only after a yes that names it; a refused save
  // keeps the offer (it has the only copy of the new password)
  await attempt("a shared vault needs a yes first", async () => {
    try { await bg("pending", { index: 0, action: "update", target: offer1.targets[0].id }); } catch (e) { return e.message; }
    throw new Error("updated without a yes");
  });
  step("the vault is shown as not accepted, the offer still waits", !offer1.targets[0].accepted && (await bg("status")).pending === 1);
  await attempt("nor does it take an authenticator key without a yes", async () => {
    try { await bg("addTotp", { uri: "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP", id: offer1.targets[0].id }); } catch (e) { return e.message; }
    throw new Error("saved without a yes");
  });
  await fetch(server + "/harness-fail?on=1");
  const failed = await bg("pending", { index: 0, action: "new" }).then(() => "saved", (e) => e.message);
  await fetch(server + "/harness-fail?on=0");
  step("a failed save keeps the offer", failed !== "saved" && (await bg("status")).pending === 1, failed);
  await attempt("save the offer as a new login", () => bg("pending", { index: 0, action: "new" }).then(() => "saved"));
  const teamPw = async () => (await bg("secret", { id: team.id, field: "password" })).value;
  step("the shared login keeps its password", (await teamPw()) === "Team-Bob-1");
  const after = await bg("search", { q: "bob@example.com" });
  step("new login saved", after.items.length === 2, after.items.map((i) => i.name).join(","));
  // a password and a code without a user name: somebody signed in confirms
  // it is them. The code is no user name, a known password no offer.
  const confirm = async (pass) => {
    const tb = await openTab(site.replace("/login", "/confirm"));
    await sleep(500);
    await api.scripting.executeScript({ target: { tabId: tb.id }, func: (p) => {
      document.querySelector("[name=code]").value = "804617";
      document.querySelector("[name=pass]").value = p;
      document.querySelector("button").click();
    }, args: [pass] });
    await sleep(1000);
    const list = (await bg("page")).pending || [];
    await api.tabs.remove(tb.id).catch(() => {});
    return list;
  };
  const known = await confirm("S3cret-For-Test!");
  step("a confirmation with a known password is no offer", known.length === 0, JSON.stringify(known));
  const unknown = await confirm("Other-Pass-81");
  step("a code is never offered as the user name", unknown.length === 1 && unknown[0].username === "", JSON.stringify(unknown));
  await bg("pending", { index: 0, action: "dismiss" });
  // the lock ends the waiting for a code
  const ct = await openTab(site);
  await bg("fill", { id: login.id, tabId: ct.id });
  const waited = !!(await waits());
  // lock and unlock; a sync that is on its way brings nothing back
  const late = bg("sync").catch((e) => e.message);
  await bg("lock");
  step("a sync under way ends with the lock", (await late) !== undefined && (await bg("search", { q: "" })).locked === true && !(await api.storage.session.get("pz")).pz, JSON.stringify(await late));
  step("code by itself: forgotten at the lock", waited && !(await waits()));
  await api.tabs.remove(ct.id).catch(() => {});
  step("locked", (await bg("search", { q: "" })).locked === true);
  await attempt("unlock refuses a wrong password", async () => {
    try { await unlock(pw + "x"); } catch (e) { return e.message; }
    throw new Error("unlocked with a wrong password");
  });
  await unlock(pw);
  // another server in the settings than the one these keys belong to
  await saveSettings({ server: "https://elsewhere.example" });
  step("another server in the settings locks", !(await bg("status")).unlocked);
  await saveSettings({ server });
  await unlock(pw);
  step("unlocked again", (await bg("search", { q: "" })).items.length === 4 + extra);
  // offers captured while locked are checked again once it is open: the
  // same login again is dropped, a new password becomes an update
  const submit = async (user, pass, at) => {
    const tb = await openTab((at || site).replace("/login", "/signup"));
    await sleep(500);
    await api.scripting.executeScript({ target: { tabId: tb.id }, func: (u, p) => {
      document.querySelector("[name=user]").value = u;
      document.querySelector("[name=pass]").value = p;
      document.querySelector("button").click();
    }, args: [user, pass] });
    let n = 0;
    for (let i = 0; i < 30 && !n; i++) { await sleep(100); n = (await bg("status")).pending; }
    await api.tabs.remove(tb.id).catch(() => {});
    return n;
  };
  await bg("lock");
  step("locked: a saved login is captured", (await submit("bob@example.com", "Brand-New-Pass-77")) === 1);
  await unlock(pw);
  step("unlocked: the saved login is no longer offered", (await bg("status")).pending === 0, (await bg("status")).pending);
  await bg("lock");
  step("locked: a changed password is captured", (await submit("bob@example.com", "Changed-Pass-78")) === 1);
  await unlock(pw);
  step("unlocked: the changed password is still offered", (await bg("status")).pending === 1);
  const offer2 = ((await bg("page")).pending || [])[0];
  step("update offer: the own vault's login first, the shared one to pick", offer2 && offer2.targets.length === 2 && offer2.targets[0].own && offer2.targets[0].vault === "My vault" && offer2.targets[1].vault === "Team", JSON.stringify(offer2));
  await attempt("save the changed password", () => bg("pending", { index: 0, action: "save" }).then(() => "saved"));
  const bobs = await bg("search", { q: "bob@example.com" });
  step("saved as an update, not a second login", bobs.items.length === 2, bobs.items.length);
  step("the update went to the own vault, not the shared one", (await teamPw()) === "Team-Bob-1");
  step("all logins still there", (await bg("search", { q: "" })).items.length === 4 + extra);
  // two sign-ins of one item with the same user name on one host: the popup
  // can tell them apart, the one saved for this very page comes first
  const pageAt = other.replace("/login", "/signup");
  const web2 = (set) => device({ sign: "web2", set });
  await web2({ username: "admin", urls: [pageAt] });
  await bg("sync");
  await submit("admin", "Twice-Pass-1", other);
  const tw = (((await bg("page")).pending || [])[0] || {}).targets || [];
  step("same user twice: the login of this page first, each with its address", tw.length === 2 && tw[0].id === webReport.id && tw[1].id === webAdmin.id && tw.every((x) => x.sign === "web") &&
    tw[0].address.endsWith("/testsite/signup") && tw[1].address.endsWith("/testsite/login"), JSON.stringify(tw));
  // another device saved the new password in one of them meanwhile: the
  // second try after the conflict leaves the other one alone
  await web2({ password: "Twice-Pass-1" });
  const again = await bg("pending", { index: 0, action: "update", target: webAdmin.id }).then(() => "done", (e) => e.message);
  step("saved by another device meanwhile: no other login is changed", again === "done" && (await bg("status")).pending === 0 && (await bg("secret", { id: webAdmin.id, field: "password" })).value === "Web-Admin-1", again);
  // the login got another user name meanwhile: it does not take the password
  await submit("admin", "Twice-Pass-2", other);
  await web2({ username: "somebody", password: "Web-Report-1" });
  const moved = await bg("pending", { index: 0, action: "update", target: webReport.id }).then(() => "saved", (e) => e.message);
  step("the login belongs to another user meanwhile: refused", moved !== "saved" && (await bg("secret", { id: webReport.id, field: "password" })).value === "Web-Report-1" && (await bg("status")).pending === 1, moved);
  await bg("pending", { index: 0, action: "dismiss" });
  await web2({ username: "report", urls: [other], password: "Web-Report-1" });
  await bg("sync");
  // several sign-ins: a changed password goes into the one with that user
  // name (what the item holds then is checked on the server's side)
  for (const [user, pass, item] of [["admin", "Web-Admin-2", webAdmin], ["report", "Web-Report-2", webReport]]) {
    const n = await submit(user, pass, other);
    const of = ((await bg("page")).pending || [])[0];
    step("several sign-ins: the changed password of " + user + " is an update", n === 1 && of && of.targets.length === 1 && of.targets[0].id === item.id, JSON.stringify(of));
    await attempt("save it", () => bg("pending", { index: 0, action: "save" }).then(() => "saved"));
    step("it is the password of " + user, (await bg("secret", { id: item.id, field: "password" })).value === pass);
  }
  step("the SSH password stayed", (await bg("secret", { id: sshAdmin.id, field: "password" })).value === "Ssh-Bzadmin-1");
  // the PassZit server's own pages (sign-in, unlock: the master password)
  // never become a save offer
  const own = await openTab(server + "/vault-probe");
  await sleep(500);
  await api.scripting.executeScript({ target: { tabId: own.id }, func: () => {
    document.body.insertAdjacentHTML("beforeend", '<form onsubmit="return false"><input name="email" type="email" value="alice@example.com"><input name="pw" type="password" value="Master-Typed-Here-1"><button>Unlock</button></form>');
    document.querySelector("button").click();
  } });
  await sleep(1000);
  step("no save offer from the PassZit server's own pages", (await bg("status")).pending === 0, (await bg("status")).pending);
  await api.tabs.remove(own.id).catch(() => {});
  // waiting offers end with the lock
  step("an offer is waiting", (await submit("carol@example.com", "Carol-Pass-79")) === 1);
  await bg("lock");
  step("locking drops the waiting offers", (await bg("status")).pending === 0, (await bg("status")).pending);
  await unlock(pw);
  // a server that later calls a vault personal whose key it could know (it
  // was shared with us, sealed to our public key) does not get new logins
  // there: the key is opened again, with the account key, and fails
  step("an offer for the own vault", (await submit("dave@example.com", "Dave-Pass-80")) === 1);
  await fetch(server + "/harness-evil?on=1");
  await bg("page").catch(() => {}); // the next small sync
  const evilSave = await bg("pending", { index: 0, action: "new" }).then(() => "saved", (e) => e.message);
  await fetch(server + "/harness-evil?on=0");
  await bg("sync");
  step("a vault the server only calls personal takes no new login", evilSave !== "saved" && (await bg("search", { q: "dave@example.com" })).items.length === 0, evilSave);
  step("the own vault is back after a full sync", (await bg("search", { q: "" })).items.length === 4 + extra);
  // an earlier key of a shared vault comes back: it stays closed until the
  // user accepts it
  const all0 = (await bg("search", { q: "" })).items.length;
  let was = null;
  await mem((a) => { const id = Object.keys(a.vaults || {})[0]; was = id; if (id) a.vaults[id] = { v: 99, h: "x" }; });
  await bg("sync");
  const older = (await bg("page")).older || [];
  step("an earlier vault key: the vault stays closed", was && older.length === 1 && older[0].id === was && older[0].name === "Team" && (await bg("search", { q: "" })).items.length < all0, JSON.stringify(older));
  await bg("acceptOlder", { id: was });
  step("an earlier vault key: open after the user accepted it", (await bg("search", { q: "" })).items.length === all0 && !((await bg("page")).older || []).length);
  // cards and addresses: the identity fills the address fields, the card
  // the payment fields; nothing else is touched
  const co = await openTab(site.replace("/login", "/checkout"));
  await sleep(500);
  const fieldsOf = async () => (await api.scripting.executeScript({ target: { tabId: co.id }, func: () =>
    Object.fromEntries([...document.querySelectorAll("input, select")].map((f) => [f.name, f.value])) }))[0].result;
  const idItem = (await bg("search", { q: "Home address" })).items[0];
  const cardItem = (await bg("search", { q: "Test card" })).items[0];
  const r1 = await bg("fillForm", { id: idItem.id, tabId: co.id, origin: new URL(site).origin }).catch((e) => ({ error: e.message }));
  const f1 = await fieldsOf();
  step("the popup hears what was filled", r1.names && r1.names.includes("postal-code") && r1.names.includes("email") && !r1.names.includes("cc-number"), JSON.stringify(r1));
  const wrongForm = await bg("fillForm", { id: idItem.id, tabId: co.id, origin: "https://elsewhere.example" }).then(() => "filled", (e) => e.message);
  step("a form of another website than the popup showed is refused", /page changed/i.test(wrongForm), wrongForm);
  step("identity fills the address", f1.fullname === "Alice Example" && f1.street === "Main Street 1" && f1.zip === "11000" && f1.city === "Belgrade" &&
    f1.country === "RS" && f1.mail === "alice@example.com" && f1.phone === "+381 11 123456", JSON.stringify([r1, f1]));
  step("identity leaves the card fields alone", !f1.cardholder && !f1.pan && !f1.cvc && !f1["exp-month"] && !f1.note, JSON.stringify(f1));
  const r2 = await bg("fillForm", { id: cardItem.id, tabId: co.id, origin: new URL(site).origin }).catch((e) => ({ error: e.message }));
  const f2 = await fieldsOf();
  step("card fills the payment fields", f2.cardholder === "Alice Example" && f2.pan === "4111111111111111" && f2["exp-month"] === "07" &&
    f2["exp-year"] === "2028" && f2.cvc === "123", JSON.stringify([r2, f2]));
  step("the card leaves the rest alone", f2.note === "" && f2.fullname === "Alice Example", JSON.stringify(f2));
  await attempt("a login is not filled as a form", async () => {
    try { await bg("fillForm", { id: login.id, tabId: co.id, origin: new URL(site).origin }); } catch (e) { return e.message; }
    throw new Error("filled a login as a form");
  });
  await api.tabs.remove(co.id).catch(() => {});
  // "Connect with the web vault": signed out, the vault page hands over a
  // device token the web session made (the fixture made it the same way)
  await bg("logout");
  await saveSettings({ server });
  await bg("settingsChanged");
  const info = await inPage(() => new Promise((res) => {
    addEventListener("message", (e) => { if (e.data && e.data.type === "pz-link-info") res(e.data); });
    postMessage({ type: "pz-link-ask" }, location.origin);
    setTimeout(() => res(null), 3000);
  }), []);
  step("link: the vault page reaches the signed-out extension", info && info.device && info.signedIn === false, JSON.stringify(info));
  const linked = await inPage((token, email) => new Promise((res) => {
    addEventListener("message", (e) => { if (e.data && e.data.type === "pz-ext-linked") res(e.data); });
    postMessage({ type: "pz-ext-link", token, email }, location.origin);
    setTimeout(() => res(null), 5000);
  }), [q.get("linktoken"), "bob@example.com"]);
  step("link: a token of another account is refused", linked && !linked.ok, JSON.stringify(linked));
  const linkIn = () => inPage((token, email) => new Promise((res) => {
    addEventListener("message", (e) => { if (e.data && e.data.type === "pz-ext-linked") res(e.data); });
    postMessage({ type: "pz-ext-link", token, email }, location.origin);
    setTimeout(() => res(null), 10000);
  }), [q.get("linktoken"), "alice@example.com"]);
  // not started in the popup: PassZit asks; a no links nothing
  const linkNo = linkIn();
  const lq = await answerAsk("link", false);
  const ln = await linkNo;
  step("link: not started in the popup, PassZit asks first", lq && lq.info && lq.info.email === "alice@example.com", JSON.stringify(lq));
  step("link: a no links nothing", ln && !ln.ok && !(await bg("status")).signedIn, JSON.stringify(ln));
  // "Connect with the web vault" in the popup: no further question
  await bg("connectStart");
  const linked2 = await linkIn();
  step("link: the extension is signed in with the token", linked2 && linked2.ok && (await bg("status")).signedIn, JSON.stringify(linked2));
  await inPage(post, [{ type: "pz-keys-share", email: "alice@example.com", keys }]);
  let open2 = false;
  for (let i = 0; i < 30 && !open2; i++) { await sleep(100); open2 = (await bg("status")).unlocked; }
  step("link: one unlock opens it", open2);
  // passkeys: a website saves one in PassZit and signs in with it; the
  // answer must verify with the public key the website got
  await saveSettings({ passkeys: true });
  await bg("settingsChanged");
  // (on localhost: as in browsers, an IP address such as 127.0.0.1 is no
  // relying party, so PassZit's page script does not run there)
  const pkTab = await openTab(server.replace("127.0.0.1", "localhost") + "/passkey-probe");
  const inPk = async (func, args) => {
    for (let i = 0; ; i++) {
      try { return (await api.scripting.executeScript({ target: { tabId: pkTab.id }, world: "MAIN", func, args: args || [] }))[0].result; } catch (e) { if (i >= 30) throw e; await sleep(200); }
    }
  };
  const decide = async (choice) => {
    for (let i = 0; i < 50; i++) {
      const wins = await api.windows.getAll({ populate: true });
      for (const w of wins) for (const tb of w.tabs || []) {
        const m = /[?&]passkey=([^&]+)/.exec(tb.url || "");
        if (!m) continue;
        const info = await bg("passkeyPending", { id: m[1] });
        await bg("passkeyDecide", { id: m[1], choice, itemId: info.list && info.list[0] ? info.list[0].id : "" });
        await api.windows.remove(w.id).catch(() => {});
        return info;
      }
      await sleep(100);
    }
    return null;
  };
  await sleep(300);
  step("passkeys: page script present", await inPk(() => !!window.__pzPasskeys), "");
  await inPk(() => {
    const rnd = (n) => crypto.getRandomValues(new Uint8Array(n));
    window.__pkChallenge = rnd(32);
    window.__pkCreate = navigator.credentials.create({ publicKey: { challenge: window.__pkChallenge, rp: { name: "Passkey Probe" },
      user: { id: rnd(16), name: "alice@probe", displayName: "Alice" }, pubKeyCredParams: [{ type: "public-key", alg: -7 }] } })
      .then((c) => ({ id: c.id, json: c.toJSON(), pub: c.toJSON().response.publicKey, flags: new Uint8Array(c.response.getAuthenticatorData())[32] }), (e) => ({ error: String(e) }));
    return true;
  });
  const cInfo = await decide("save");
  step("passkeys: PassZit asks before saving", cInfo && cInfo.op === "create", JSON.stringify(cInfo));
  const created = await inPk(() => Promise.race([window.__pkCreate, new Promise((r) => setTimeout(() => r({ error: "no answer" }), 15000))]));
  step("passkeys: the website gets a new passkey", created && created.id && created.json && created.json.response.attestationObject, JSON.stringify(created).slice(0, 200));
  // user present, backup eligible and backed up, attested data; no "user verified"
  step("passkeys: new passkey does not claim user verification", created && created.flags === 0x59, created && created.flags);
  await inPk(() => {
    const der2raw = (d) => {
      let o = 2;
      const take = () => { const n = d[o + 1]; let v = d.slice(o + 2, o + 2 + n); o += 2 + n; while (v.length > 32) v = v.slice(1); const r = new Uint8Array(32); r.set(v, 32 - v.length); return r; };
      const r = take(), s = take();
      const out = new Uint8Array(64); out.set(r); out.set(s, 32); return out;
    };
    const unb = (s) => Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/")), (ch) => ch.charCodeAt(0));
    window.__pkGet = (async () => {
      const ch = crypto.getRandomValues(new Uint8Array(32));
      const a = await navigator.credentials.get({ publicKey: { challenge: ch } });
      const created = await window.__pkCreate;
      const key = await crypto.subtle.importKey("spki", unb(created.pub), { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
      const cd = new Uint8Array(a.response.clientDataJSON);
      const signed = new Uint8Array([...new Uint8Array(a.response.authenticatorData), ...new Uint8Array(await crypto.subtle.digest("SHA-256", cd))]);
      const ok = await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, key, der2raw(new Uint8Array(a.response.signature)), signed);
      const client = JSON.parse(new TextDecoder().decode(cd));
      return { ok, same: a.id === created.id, origin: client.origin === location.origin, type: client.type, flags: new Uint8Array(a.response.authenticatorData)[32] };
    })().catch((e) => ({ error: String(e) }));
    return true;
  });
  const gInfo = await decide("use");
  step("passkeys: PassZit offers the saved passkey", gInfo && gInfo.op === "get" && gInfo.list.length === 1, JSON.stringify(gInfo));
  // the shared vault's login of the same site and user did not take it
  step("passkeys: saved in a new login of the own vault, not in the shared one", gInfo && gInfo.list[0] && gInfo.list[0].name === "Passkey Probe", JSON.stringify(gInfo && gInfo.list));
  const got = await inPk(() => Promise.race([window.__pkGet, new Promise((r) => setTimeout(() => r({ error: "no answer" }), 15000))]));
  step("passkeys: the sign-in verifies with the website's public key", got && got.ok && got.same && got.origin && got.type === "webauthn.get", JSON.stringify(got));
  step("passkeys: the sign-in does not claim user verification", got && got.flags === 0x19, got && got.flags);
  step("passkeys: kept in the vault", (await bg("search", { q: "Passkey Probe" })).items.length === 1);
  // the site lists the saved passkey in excludeCredentials: PassZit shows it
  // in its window first; after OK the site gets InvalidStateError
  await inPk(() => {
    const rnd = (n) => crypto.getRandomValues(new Uint8Array(n));
    window.__pkExists = window.__pkCreate.then((c) => navigator.credentials.create({ publicKey: { challenge: rnd(32), rp: { name: "Passkey Probe" },
      user: { id: rnd(16), name: "alice@probe", displayName: "Alice" }, pubKeyCredParams: [{ type: "public-key", alg: -7 }],
      excludeCredentials: [{ type: "public-key", id: c.json.rawId ? Uint8Array.from(atob(c.json.rawId.replace(/-/g, "+").replace(/_/g, "/")), (ch) => ch.charCodeAt(0)) : rnd(16) }] } }))
      .then(() => ({ name: "created" }), (e) => ({ name: e && e.name }));
    return true;
  });
  const xInfo = await decide("ok");
  step("passkeys: an excluded passkey is shown in PassZit's window first", xInfo && xInfo.op === "exists", JSON.stringify(xInfo));
  const xRes = await inPk(() => Promise.race([window.__pkExists, new Promise((r) => setTimeout(() => r({ name: "no answer" }), 15000))]));
  step("passkeys: the site then gets InvalidStateError", xRes && xRes.name === "InvalidStateError", JSON.stringify(xRes));
  // a site that requires user verification: PassZit leaves it to the browser
  await inPk(() => { navigator.credentials.get({ publicKey: { challenge: crypto.getRandomValues(new Uint8Array(32)), userVerification: "required" } }).catch(() => {}); return true; });
  await sleep(1000);
  const uvWin = (await api.windows.getAll({ populate: true })).some((w) => (w.tabs || []).some((tb) => /[?&]passkey=/.test(tb.url || "")));
  step("passkeys: user verification required is left to the browser", !uvWin);
  await api.tabs.remove(pkTab.id).catch(() => {});
  // no page script on an IP address
  const ipTab = await openTab(server + "/passkey-probe");
  await sleep(300);
  const ipScript = (await api.scripting.executeScript({ target: { tabId: ipTab.id }, world: "MAIN", func: () => !!window.__pzPasskeys }).catch(() => [{ result: "error" }]))[0].result;
  step("passkeys: not on an IP address", ipScript === false, ipScript);
  await api.tabs.remove(ipTab.id).catch(() => {});
  await saveSettings({ passkeys: false });
  await bg("settingsChanged");
  if (q.get("stay")) {
    step("left signed in for screenshots", true);
  } else {
    await bg("logout");
    step("signed out", !(await bg("status")).signedIn);
  }
} catch (e) {
  step("harness", false, e.stack || e.message);
}
clearTimeout(stuck);
document.getElementById("log").textContent = JSON.stringify(out, null, 1);
await fetch(server + "/harness-result", { method: "POST", body: JSON.stringify(out) });
