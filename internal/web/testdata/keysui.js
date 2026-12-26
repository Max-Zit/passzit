// Drives security keys in My account (see TestKeysInBrowser).
const out = { steps: [] };
const step = (name, ok, info) => out.steps.push({ name, ok: !!ok, info: info === undefined ? "" : String(info) });
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const cfg = await (await fetch("/drive.json")).json();
let w = null;
const doc = () => w.document;

async function until(what, fn, ms = 30000) {
  const end = Date.now() + ms;
  for (;;) {
    let v = null;
    try { v = fn(); } catch (e) { /* the page is loading */ }
    if (v) return v;
    if (Date.now() > end) throw new Error("not seen: " + what + " — page says: " + ((doc().querySelector("dialog[open]:last-of-type") || doc().querySelector("main") || doc().body || {}).innerText || "").replace(/\s+/g, " ").slice(0, 900));
    await sleep(100);
  }
}
const shown = (e) => e.getClientRects().length > 0;
// the dialog on top, else the page
const top = () => [...doc().querySelectorAll("dialog[open]")].pop() || doc();
const byText = (sel, text, root) => [...(root || top()).querySelectorAll(sel)].find((e) => shown(e) && !e.disabled && e.textContent.trim() === text);
const press = async (text, sel = "button") => (await until("button " + text, () => byText(sel, text))).click();
const label = async (text, root) => (await until("button " + text, () => [...((root ? root() : top()) || doc().createElement("i")).querySelectorAll("button")].find((b) => shown(b) && b.getAttribute("aria-label") === text))).click();
const type = (input, v) => { input.value = v; input.dispatchEvent(new w.Event("input", { bubbles: true })); input.dispatchEvent(new w.Event("change", { bubbles: true })); };

const buf = (s) => Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0)).buffer;
const b64 = (b) => btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const code = async (secret) => (await fetch("/drive/code" + (secret ? "?secret=" + secret : ""))).text();
const list = () => [...doc().querySelectorAll(".factors li b")].map((b) => b.textContent).join();

try {
  w = window.open("/login", "vault", "width=1400,height=850");
  const f = await until("sign-in form", () => doc().getElementById("f-login"));
  await sleep(500);
  type(f.email, cfg.email); type(f.password, cfg.pw);
  f.querySelector("button.primary").click();
  await until("the vault", () => w.location.pathname.startsWith("/vault") && doc().querySelector(".vlist"));
  const errors = [];
  // the page after each change is a new one: the key is plugged in again
  const plug = async (what, names) => {
    await until(what, () => w.location.pathname === "/account" && list() === names && !doc().getElementById("key-add").hidden);
    if (w.plugged) return;
    w.plugged = true;
    w.addEventListener("error", (e) => errors.push(e.message));
    w.addEventListener("unhandledrejection", (e) => errors.push(String(e.reason && e.reason.message || e.reason)));
    const ask = async (o, rp, more) => (await fetch("/drive/key?" + new URLSearchParams(Object.assign({ rp, origin: w.location.origin, challenge: b64(o.challenge) }, more)))).json();
    Object.defineProperty(w.navigator, "credentials", { configurable: true, value: {
      create: async ({ publicKey: o }) => { const r = await ask(o, o.rp.id, { new: 1 }); return { rawId: buf(r.id), response: { clientDataJSON: buf(r.client_data), attestationObject: buf(r.attestation) } }; },
      get: async ({ publicKey: o }) => { const r = await ask(o, o.rpId); return { rawId: buf(r.id), response: { clientDataJSON: buf(r.client_data), authenticatorData: buf(r.authenticator_data), signature: buf(r.signature) } }; },
    } });
  };
  w.location.href = "/account#2fa";
  await plug("the account page", "Authenticator app");
  step("nothing says that keys do not work", doc().getElementById("key-unsupported").hidden);

  await press("Add a security key");
  await until("the question", () => top().querySelector("[name=password]"));
  step("no key to confirm with yet", !byText("button", "Use a security key"));
  type(top().querySelector("[name=name]"), "YubiKey");
  type(top().querySelector("[name=password]"), cfg.pw);
  await press("Next");
  const err = await until("the error", () => { const x = top().querySelector(".flash.err"); return x && !x.hidden && x; });
  step("the password alone is not enough", /Enter a code/.test(err.textContent), err.textContent);
  type(top().querySelector("[name=code]"), await code());
  await press("Next");
  await plug("the new key", "Authenticator app,YubiKey");
  step("the key is added", true);

  await press("Add an authenticator app");
  await until("the question", () => top().querySelector("[name=password]"));
  type(top().querySelector("[name=password]"), cfg.pw);
  await press("Use a security key");
  await until("the new app, confirmed with the key", () => top().querySelector("svg.qr"));
  type(top().querySelector("[name=code]"), await code(top().querySelector("code.secret").textContent.replace(/\s/g, "")));
  await press("Add");
  await plug("the new app", "Authenticator app,Authenticator app,YubiKey");
  step("a key confirms", true);

  await until("the buttons", () => doc().querySelector("[data-key-remove]:not([hidden])"));
  doc().querySelector("[data-key-remove]").click();
  await until("the question", () => top().querySelector("[name=password]"));
  type(top().querySelector("[name=password]"), cfg.pw); type(top().querySelector("[name=code]"), await code());
  await press("Remove");
  await until("no key", () => list() === "Authenticator app,Authenticator app");
  step("the key is removed", true);
  step("nothing failed", !errors.length, errors.join(" | "));
} catch (e) {
  step("driver", false, e && e.stack || e);
}
await fetch("/drive/result", { method: "POST", body: JSON.stringify(out) });
