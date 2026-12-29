// Drives one-time codes and authenticator apps (see TestCodesInBrowser).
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


const row = (name) => [...doc().querySelectorAll("#vlist-items li")].find((l) => l.querySelector(".vname b, .vfname") && l.querySelector(".vname b, .vfname").textContent === name);
const names = () => [...doc().querySelectorAll("#vlist-items li")].map((l) => (l.querySelector(".vname b, .vfname") || {}).textContent);
const nav = (name) => [...doc().querySelectorAll(".vfilters a")].find((a) => a.querySelector("span").textContent === name);
const click = (e, o) => e.dispatchEvent(new w.MouseEvent("click", Object.assign({ bubbles: true, cancelable: true }, o)));
// drag tells whether the place took it
function drag(from, to) {
  const dataTransfer = new w.DataTransfer();
  const ev = (t, n) => { const e = new w.DragEvent(t, { bubbles: true, cancelable: true, dataTransfer }); n.dispatchEvent(e); return e; };
  if (!from.draggable) return "not draggable";
  ev("dragstart", from);
  if (dataTransfer.types.some((x) => x !== "application/x-passzit-move")) return "carries " + dataTransfer.types;
  const took = ev("dragover", to).defaultPrevented;
  const mark = doc().querySelectorAll(".vdrop").length;
  if (took) ev("drop", to);
  ev("dragend", from);
  return took ? "took " + mark : "refused";
}
const say = (data) => w.dispatchEvent(new w.MessageEvent("message", { data, source: w, origin: w.location.origin }));
const gone = (what) => until(what, () => !doc().querySelector("dialog[open]"));
const tags = (n) => [...row(n).querySelectorAll(".vtag")].map((x) => x.textContent).join();
const menu = () => until("the menu", () => doc().querySelector(".vmenu"));
const lines = (m) => [...m.querySelectorAll("a")].map((a) => [...a.children].map((x) => x.textContent).filter(Boolean).join(" ")).join();
const chip = (n) => { const c = [...doc().querySelectorAll(".kchip")].find((x) => x.querySelector("span").textContent === n); return c ? c.querySelector("small").textContent : ""; };
const details = async (n) => { await label("Details", () => row(n)); return until("the details", () => doc().querySelector("dialog[open] .vview")); };
const edit = async (n) => { await label("Edit", () => row(n)); return until("the editor", () => doc().querySelector("dialog[open] .veditor")); };

const pickRow = (name) => [...top().querySelectorAll(".vpick label")].find((l) => l.querySelector("b").textContent === name);

const toastWith = (text) => until("the message " + text, () => [...doc().querySelectorAll(".toast")].find((x) => x.textContent.includes(text)));
const near = (a, b) => Math.abs(a - b) <= 1;
const button = (n, name) => [...row(n).querySelectorAll(".vacts button")].find((b) => b.getAttribute("aria-label") === name);
const CODE = "Copy the one-time code";

try {
  w = window.open("/login", "vault", "width=1400,height=850");
  const f = await until("sign-in form", () => doc().getElementById("f-login"));
  await sleep(500);
  const errors = [], copied = [];
  type(f.email, cfg.email); type(f.password, cfg.pw);
  f.querySelector("button.primary").click();
  await until("the vault", () => w.location.pathname.startsWith("/vault") && nav("Team") && row("Web code"));
  const watch = () => {
    w.addEventListener("error", (e) => errors.push(e.message));
    w.addEventListener("unhandledrejection", (e) => errors.push(String(e.reason && e.reason.message || e.reason)));
  };
  watch();
  let clip = null;
  Object.defineProperty(w.navigator, "clipboard", { configurable: true, value: { writeText: async (v) => { copied.push(v); }, readText: async () => "", read: async () => { if (!clip) throw new Error("no"); return clip; } } });
  const totp = await import("/static/pz/totp.js"), qr = await import("/static/pz/qr.js");
  // the code of now or of a moment ago
  const isNow = async (key, v) => { const c = totp.parse(key); return v === (await totp.code(c)).value || v === (await totp.code(c, Date.now() - 4000)).value; };

  step("a code button only where there is a key", button("Web code", CODE) && !button("No code", CODE) && !button("Edited", CODE));
  button("Web code", CODE).click();
  await toastWith("The code is copied");
  step("the button copies the current code", await isNow(cfg.web, copied.at(-1)), copied.at(-1));
  step("linked credentials bring their code", !!button("Linked", CODE));
  button("Linked", CODE).click();
  await until("the code of the linked credentials", () => copied.length === 2);
  step("the code of the linked credentials", await isNow(cfg.two, copied.at(-1)));
  const LONG = "Everything there is on one long name of a server";
  button(LONG, CODE).click();
  let m = await menu();
  step("several codes are offered by name", m.querySelectorAll("a").length === 2, lines(m));
  m.querySelectorAll("a")[1].click();
  await until("the second code", () => copied.length === 3);
  step("the chosen code is copied", await isNow(cfg.two, copied.at(-1)));

  // the size of the buttons, in a wide and a narrow window
  for (const width of [1400, 800]) {
    w.resizeTo(width, 850);
    await sleep(400);
    for (const n of ["Web code", LONG, "Linked"]) {
      const a = row(n).querySelector("a"), before = row("No code").getBoundingClientRect().height;
      a.dispatchEvent(new w.MouseEvent("click", { bubbles: true, cancelable: true }));
      await sleep(60);
      const line = a.getBoundingClientRect(), bs = [...a.querySelectorAll(".vacts button")].map((b) => ({ b: b.getBoundingClientRect(), i: b.querySelector(".ic").getBoundingClientRect(), many: !!b.querySelector("small") }));
      const ok = near(line.height, before) && bs.every(({ b, i, many }) => near(b.height, 36) && (many || near(b.width, 36)) && near(i.width, 24) && near(i.top - b.top, b.bottom - i.bottom) &&
        (many || near(i.left - b.left, b.right - i.right)) && b.top >= line.top - 1 && b.bottom <= line.bottom + 1 && b.left >= line.left && b.right <= line.right + 1) && bs.every(({ b }, k) => !k || b.left >= bs[k - 1].b.right);
      step("the buttons of " + n + " at " + w.innerWidth, ok, JSON.stringify([before, line, bs]));
    }
  }
  const fold = row("Folder"), facts = fold.querySelector(".vfacts");
  facts.style.display = "flex";
  const fl = fold.getBoundingClientRect(), fb = [...facts.querySelectorAll("button")].map((b) => [b.getBoundingClientRect(), b.querySelector(".ic").getBoundingClientRect()]);
  step("the buttons of a folder", fb.length >= 3 && fb.every(([b, i]) => near(b.width, 34) && near(b.height, 34) && near(i.width, 23) && near(i.left - b.left, b.right - i.right) && b.top >= fl.top - 1 && b.bottom <= fl.bottom + 1), JSON.stringify([fl, fb]));
  facts.style.display = "";
  w.resizeTo(1400, 850);
  await sleep(300);

  // the key for another phone
  await details("Web code");
  await label("Add to another phone");
  const code = await until("the QR code", () => top().querySelector("svg.qr"));
  const img = new Image();
  img.src = "data:image/svg+xml;base64," + btoa(new XMLSerializer().serializeToString(code).replace("<svg ", '<svg width="600" height="600" '));
  await img.decode();
  const cv = Object.assign(document.createElement("canvas"), { width: 600, height: 600 });
  cv.getContext("2d").drawImage(img, 0, 0, 600, 600);
  const png = await new Promise((r) => cv.toBlob(r, "image/png"));
  const read = await qr.readQR(png);
  step("the QR code holds the key", read.length === 1 && totp.parse(read[0]).secret === "JBSWY3DPEHPK3PXP" && /BackupZit:admin/.test(read[0]), read.join());
  step("the key is there to type", /JBSW Y3DP EHPK 3PXP/.test(top().textContent));
  await label("Close");
  await until("the details again", () => !doc().querySelector("svg.qr"));
  await label("Close");
  await gone("closed");

  // the editor
  let d = await edit("Edited");
  const key = d.querySelector("[name=totp]"), note = d.querySelector(".vkeynote"), live = d.querySelector(".vkeycode");
  type(key, "491 441");
  step("a code instead of the key is explained", /looks like a code/.test(note.textContent) && live.hidden, note.textContent);
  type(key, "not a key!");
  step("a wrong key is named", /not valid/.test(note.textContent));
  type(key, "jbsw y3dp ehpk 3pxp");
  await until("the live code", () => /^\d{3} \d{3}$/.test(live.querySelector("code").textContent));
  step("the code is shown at once", !note.textContent && !live.hidden && await isNow("JBSWY3DPEHPK3PXP", live.querySelector("code").textContent.replace(" ", "")));
  clip = [{ types: ["image/png"], getType: async () => png }];
  await press("Paste a screenshot");
  await until("the key of the picture", () => /^otpauth:/.test(key.value));
  step("a pasted screenshot is read", totp.parse(key.value).secret === "JBSWY3DPEHPK3PXP" && !live.hidden);
  clip = null;
  await press("Paste a screenshot");
  await toastWith("Press Ctrl+V");
  type(key, "JBSWY3DPEHPK3PXP");
  const more = d.querySelector(".vkeymore");
  more.open = true;
  const [digits, algorithm] = more.querySelectorAll("select"), period = more.querySelector("input");
  type(digits, "8"); type(period, "60"); type(algorithm, "SHA-256");
  await sleep(200);
  step("other settings give another code", live.querySelector("code").textContent.length === 8, key.value);
  // chosen before the key, and an address that brings its own
  type(key, "otpauth://totp/A:b?secret=GEZDGNBVGY3TQOJQ&digits=7&period=45");
  step("an address brings its values", digits.value === "7" && period.value === "45" && algorithm.value === "SHA-1");
  type(key, "JBSWY3DPEHPK3PXP");
  step("another plain key has the usual ones", digits.value === "6" && period.value === "30", key.value);
  type(key, ""); type(digits, "8"); type(algorithm, "SHA-256"); type(period, "5");
  step("a wrong number of seconds goes back", period.value === "30");
  type(period, "60");
  type(key, "JBSWY3DPEHPK3PXP");
  await sleep(200);
  step("values chosen before the key stay", digits.value === "8" && period.value === "60" && live.querySelector("code").textContent.length === 8 && key.value === "JBSWY3DPEHPK3PXP");
  await press("Save");
  await gone("saved");

  // names in the address
  const parse = totp.parse, addr = (k, n, u) => totp.address(parse(k), n, u);
  step("a label with a prefix keeps it", addr("otpauth://totp/ACME:bob?secret=JBSWY3DPEHPK3PXP", "My server", "x").startsWith("otpauth://totp/ACME:bob?secret=JBSWY3DPEHPK3PXP&algorithm=SHA1"));
  step("a plain key is named after the item", addr("JBSWY3DPEHPK3PXP", "My: server", "root").startsWith("otpauth://totp/My%20%20server:root?"), addr("JBSWY3DPEHPK3PXP", "My: server", "root"));
  const long = addr("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", "\u0428".repeat(200), "\u7528".repeat(200));
  const drawn = await qr.drawQR(long);
  step("a very long name gives a QR code too", !!drawn && long.length < 600, long.length);

  // a key of an import that PassZit cannot use does not stop other changes
  d = await edit("Imported Steam");
  type(d.querySelector("[name=username]"), "changed");
  await press("Save");
  await gone("saved with the unusable key");

  // personal credentials not chosen yet: the code is offered, the choice stays
  nav("Team").click();
  await until("the team", () => row("Mine"));
  const n0 = copied.length;
  step("the code of credentials not chosen yet", !!button("Mine", CODE));
  button("Mine", CODE).click();
  await until("the question", () => doc().querySelector("dialog[open].vcreddlg"));
  pickRow("Domain admin").click();
  await press("Use");
  await until("the code of the chosen ones", () => copied.length > n0);
  step("the code of the chosen ones", await isNow(cfg.two, copied.at(-1)));
  step("nothing failed in the vault", !errors.length, errors.join(" | "));

  // the authenticator apps of the account
  w.location.href = "/account#2fa";
  const add = await until("the account page", () => w.location.pathname === "/account" && doc().getElementById("app-add") && !doc().getElementById("app-add").hidden && doc().getElementById("app-add"));
  watch();
  step("the only app cannot be removed", doc().querySelector("[data-app-remove]").hidden);
  step("keys are explained on an address without a name", !doc().getElementById("key-unsupported").hidden && doc().getElementById("key-add").hidden);
  add.click();
  await until("the question", () => doc().querySelector("dialog[open] [name=password]"));
  type(top().querySelector("[name=password]"), "wrong-password-1"); type(top().querySelector("[name=code]"), "123456");
  await press("Next");
  const wrong = await until("the error", () => { const x = top().querySelector(".flash.err"); return x && !x.hidden && x; });
  step("a wrong password is refused", /master password is wrong/.test(wrong.textContent), wrong.textContent);
  type(top().querySelector("[name=password]"), cfg.pw); type(top().querySelector("[name=code]"), await (await fetch("/drive/code")).text());
  await press("Next");
  await until("the new key", () => top().querySelector("svg.qr"));
  const secret = top().querySelector("code.secret").textContent.replace(/\s/g, "");
  type(top().querySelector("[name=name]"), "Tablet");
  type(top().querySelector("[name=code]"), await (await fetch("/drive/code?secret=" + secret)).text());
  await press("Add");
  const list = () => [...doc().querySelectorAll(".factors li b")].map((b) => b.textContent).join();
  await until("both apps", () => list() === "Authenticator app,Tablet");
  await until("the buttons", () => doc().querySelectorAll("[data-app-remove]:not([hidden])").length === 2);
  step("the new app is listed", true, list());
  doc().querySelector("[data-app-rename]").click();
  type(await until("the name", () => doc().querySelector("dialog[open] [name=name]")), "My phone");
  await press("Save");
  await until("the new name", () => list() === "My phone,Tablet");
  await until("the buttons", () => doc().querySelectorAll("[data-app-remove]:not([hidden])").length === 2);
  doc().querySelectorAll("[data-app-remove]")[1].click();
  await until("the question", () => doc().querySelector("dialog[open] [name=password]"));
  type(top().querySelector("[name=password]"), cfg.pw); type(top().querySelector("[name=code]"), await (await fetch("/drive/code")).text());
  await press("Remove");
  await until("one app", () => list() === "My phone");
  step("the app is removed", true);
  // the recovery key: the second one needs a code too
  const rec = async (id, code) => {
    (await until("the button", () => { const b = doc().getElementById(id); return b && !b.hidden && b; })).click();
    await until("the question", () => doc().querySelector("dialog[open] [name=password]"));
    type(top().querySelector("[name=password]"), cfg.pw); type(top().querySelector("[name=code]"), code);
    top().querySelector("button[type=submit]").click();
  };
  const now = async () => (await fetch("/drive/code")).text();
  const rkey = () => { const x = doc().getElementById("rkey-text"); return shown(x) ? x.textContent : ""; };
  await rec("rkey-new", await now());
  const key1 = await until("the recovery key", rkey);
  await rec("rkey-new", "000000");
  await until("the error", () => { const x = top().querySelector(".flash.err"); return x && !x.hidden && /code is wrong/i.test(x.textContent); });
  step("no new recovery key with a wrong code", rkey() === key1);
  await press("Cancel");
  await rec("rkey-new", await now());
  await until("another recovery key", () => rkey() && rkey() !== key1);
  step("a new recovery key", /^[A-Z2-7]{4}(-[A-Z2-7]{4}){7}$/.test(rkey()), rkey().length);
  w.location.reload(); // (the page knows of the key then)
  await until("the page again", () => doc().getElementById("rkey-remove") && !doc().getElementById("rkey-remove").hidden);
  watch();
  await rec("rkey-remove", await now());
  await until("no recovery key", () => w.location.hash === "#recovery" && doc().getElementById("rkey-new") && !doc().getElementById("rkey-remove"));
  step("the recovery key is removed", true);
  step("nothing failed on the account page", !errors.length, errors.join(" | "));
} catch (e) {
  step("driver", false, e && e.stack || e);
}
await fetch("/drive/result", { method: "POST", body: JSON.stringify(out) });
