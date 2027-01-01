// Drives the web vault like a person for the findings of 0.9.23 (see
// TestReview0923InBrowser).
const out = { steps: [] };
const step = (name, ok, info) => out.steps.push({ name, ok: !!ok, info: info === undefined ? "" : String(info) });
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const cfg = await (await fetch("/drive.json")).json();
let w = null;
const doc = () => w.document;

async function until(what, fn, ms = 12000) {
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
const type = (input, v) => { input.value = v; input.dispatchEvent(new w.Event("input", { bubbles: true })); input.dispatchEvent(new w.Event("change", { bubbles: true })); };
const label = async (text, root) => (await until("button " + text, () => [...((root ? root() : top()) || doc().createElement("i")).querySelectorAll("button")].find((b) => shown(b) && b.getAttribute("aria-label") === text))).click();
const byLabel = (text, root) => [...(root || top()).querySelectorAll("button")].find((b) => shown(b) && !b.disabled && b.getAttribute("aria-label") === text);
// what the extension's bridge script would say on the page
const say = (data) => w.dispatchEvent(new w.MessageEvent("message", { data, source: w, origin: w.location.origin }));
const ask = async (what) => (await fetch("/drive/ask?what=" + what)).json();
const inVault = () => until("the vault", () => w.location.pathname.startsWith("/vault") && [...doc().querySelectorAll("nav a")].find((a) => a.textContent.includes("Team")));
const row = (name) => [...doc().querySelectorAll("#vlist-items li")].find((x) => x.textContent.includes(name));
const openItem = async (name) => { await until(name, () => row(name)); await label("Details", () => row(name)); await until("its details", () => doc().querySelector("#vdetail")); };
const errors = [];
const watch = () => { w.addEventListener("error", (e) => errors.push(e.message)); w.addEventListener("unhandledrejection", (e) => errors.push(String(e.reason && e.reason.message || e.reason))); };

try {
  w = window.open("/login", "vault", "width=1200,height=850");
  const f = await until("sign-in form", () => doc().getElementById("f-login"));
  await sleep(500);
  type(f.email, cfg.email);
  type(f.password, cfg.pw);
  f.querySelector("button.primary").click();
  await inVault();
  watch();

  // another type: what goes is named first
  await openItem("Mine");
  await press("Edit");
  const sel = await until("the type", () => top().querySelector("select[name=type]"));
  type(sel, "note");
  await press("Save");
  const q = await until("the question", () => top().innerText.includes("With the new type") && top());
  step("a new type names what is deleted", q.innerText.includes("Password") && q.innerText.includes("User name") && q.innerText.includes("Websites"), q.innerText);
  await press("Cancel");
  await sleep(200);
  step("without a yes nothing is saved", (await ask("mine")).type === "login");
  type(top().querySelector("select[name=type]"), "login");
  await press("Save");
  await until("the editor is closed", () => !doc().querySelector(".veditdlg"));
  step("the same type asks nothing", (await ask("mine")).type === "login");
  for (let b = byLabel("Close"); b; b = byLabel("Close")) { b.click(); await sleep(200); }

  // with further sign-ins: to a key names the main one, a key that gets a
  // further one loses nothing and asks nothing
  const close = async () => { for (let b = byLabel("Close"); b; b = byLabel("Close")) { b.click(); await sleep(200); } };
  await openItem("Two ways");
  await press("Edit");
  type(await until("the type", () => top().querySelector("select[name=type]")), "sshkey");
  await press("Save");
  const q2 = await until("the question", () => top().innerText.includes("With the new type") && top());
  step("to a key with further sign-ins: the main one is named, the others not", /: User name, Password, Websites\./.test(q2.innerText), q2.innerText);
  await press("Cancel");
  await press("Cancel");
  await close();
  await openItem("A key");
  await press("Edit");
  await press("Add another sign-in");
  (await until("the menu", () => [...doc().querySelectorAll("a")].find((a) => shown(a) && a.textContent.trim() === "Credentials"))).click();
  const b3 = await until("the new sign-in", () => top().querySelector(".vsignbox"));
  type(b3.querySelector("[name=s_username]"), "second");
  await press("Save");
  await until("saved or asked", () => !doc().querySelector(".veditdlg") || top().innerText.includes("With the new type"));
  step("a key with a further sign-in asks nothing", !doc().querySelector(".veditdlg"), top().innerText && top().innerText.slice(0, 200));
  await close();

  // a new item whose first answer is lost is there once
  await press("New item");
  (await until("the kinds", () => top().querySelector("button.kind"))).click();
  type(await until("the name", () => top().querySelector("input[name=name]")), "Once only");
  await ask("lose");
  await press("Save");
  await until("an error", () => { const e = doc().querySelector(".veditor .flash.err"); return e && !e.hidden && e.textContent; });
  type(top().querySelector("input[name=name]"), "Once only, changed");
  await press("Save");
  await until("saved", () => !doc().querySelector(".veditdlg"));
  const n = await ask("count");
  step("a second try after a lost answer makes no second item", n.count === 1 && n.name === "Once only, changed", JSON.stringify(n));
  for (let b = byLabel("Close"); b; b = byLabel("Close")) { b.click(); await sleep(200); }

  // the end of an access stays to the minute when only the rights change
  [...doc().querySelectorAll("nav a")].find((a) => a.textContent.includes("Team")).click();
  await label("Members and settings");
  const bob = () => [...top().querySelectorAll("tr")].find((r) => r.textContent.includes("bob@example.com"));
  const box = (v) => bob().querySelector("input[value=" + v + "]");
  await until("bob", bob);
  const end = (await ask("bob")).expires_at;
  const clicked = async (v, want) => { box(v).click(); for (let i = 0; i < 100 && (await ask("bob")).rights !== want; i++) await sleep(100); await until("bob again", bob); return ask("bob"); };
  let b1 = await clicked("edit", "edit");
  b1 = await clicked("edit", "view");
  step("rights changed twice, the end stays", !!end && b1.expires_at === end && b1.rights === "view", end + " " + JSON.stringify(b1));
  const quick = bob();
  quick.querySelector("input[value=edit]").click();
  quick.querySelector("input[value=edit]").click();
  await sleep(1500);
  await until("bob again", bob);
  b1 = await ask("bob");
  step("two quick clicks both count", b1.rights === "view" && b1.expires_at === end && !doc().body.innerText.includes("in the meantime"), JSON.stringify(b1));
  const date = bob().querySelector("input[type=date]");
  type(date, "");
  await until("the question", () => top().innerText.includes("Remove the end of the access?"));
  await press("Cancel");
  await sleep(300);
  step("the end goes only after a yes", (await ask("bob")).expires_at === end && bob().querySelector("input[type=date]").value !== "");
  // somebody else changed it meanwhile
  await ask("otherend");
  const now2 = (await ask("bob")).expires_at;
  box("edit").click();
  await until("refused", () => doc().body.innerText.includes("in the meantime"));
  await sleep(300);
  const b2 = await ask("bob");
  step("a change from an old dialog changes nothing", now2 !== end && b2.expires_at === now2 && b2.rights === "view", JSON.stringify(b2));
  await label("Close");

  // who used it: a copy that is sent
  await openItem("Shared login");
  await press("Send a copy");
  await until("the secret", () => [...doc().querySelectorAll("textarea")].some((x) => x.value.includes("old-secret")));
  let used = {};
  for (let i = 0; i < 50 && used.copy !== 1; i++) { await sleep(100); used = await ask("uses"); }
  step("sending a copy counts as use", used.copy === 1, JSON.stringify(used));
  for (let b = byLabel("Close"); b; b = byLabel("Close")) { b.click(); await sleep(200); }

  // the extension was locked while this tab was away
  const reload = async (at) => {
    const old = doc();
    w.location.reload();
    await until("the page again", () => doc() !== old && doc().readyState === "complete");
    for (let i = 0; i < 30; i++) { say({ type: "pz-ext-here", signIns: true, creds: true }); say({ type: "pz-locked-at", at }); await sleep(50); }
  };
  const since = Number(w.sessionStorage.getItem("pz.since"));
  w.localStorage.setItem("pz.ext", "1");
  await reload(since - 1000);
  await inVault();
  step("keys from after the lock stay", !!w.sessionStorage.getItem("pz.keys"));
  await reload(Date.now());
  const pw = await until("the unlock form", () => doc().querySelector(".unlock input[name=password]"));
  step("keys from before a lock of the extension are forgotten", !w.sessionStorage.getItem("pz.keys"));
  type(pw, cfg.pw);
  doc().querySelector(".unlock button[type=submit]").click();
  await inVault();
  await sleep(500);
  say({ type: "pz-locked-at", at: Number(w.sessionStorage.getItem("pz.since")) - 1 });
  await sleep(500);
  step("unlocked again it stays open", !!w.sessionStorage.getItem("pz.keys") && !doc().querySelector(".unlock"));

  // an emergency contact asks for the master password and a code
  w.location.href = "/account";
  await until("My account", () => w.location.pathname === "/account" && doc().querySelector("#pz-emergency select[aria-label=Person]"));
  watch();
  const pick = doc().querySelector("#pz-emergency select[aria-label=Person]");
  const addContact = async () => { type(pick, [...pick.options].find((o) => o.textContent === "bob@example.com").value); byText("button", "Add", doc().getElementById("pz-emergency")).click(); return until("the proof", () => top().tagName === "DIALOG" && top().querySelector("input[name=code]") && top()); };
  let p = await addContact();
  step("the question names the person and the key", p.innerText.includes("bob@example.com") && p.innerText.includes("Fingerprint"), p.innerText);
  type(p.querySelector("input[name=password]"), "wrong-password-1");
  type(p.querySelector("input[name=code]"), cfg.code);
  await press("Add");
  await until("refused", () => { const e = top().querySelector(".flash.err"); return e && !e.hidden; });
  step("a wrong password adds nobody", (await ask("contacts")).count === 0);
  type(p.querySelector("input[name=password]"), cfg.pw);
  type(p.querySelector("input[name=code]"), cfg.code);
  await press("Add");
  await until("added", () => !doc().querySelector("dialog[open]") && doc().querySelector("#pz-emergency table") && doc().querySelector("#pz-emergency table").innerText.includes("bob@example.com"));
  step("with both it is added", (await ask("contacts")).count === 1);
  // a lock of the extension reaches this page too
  say({ type: "pz-locked-at", at: Date.now() });
  await until("the keys are gone", () => !w.sessionStorage.getItem("pz.keys"));
  step("My account forgets older keys", true);
  step("no script errors", errors.length === 0, errors.join(" | "));
} catch (e) {
  step("driver", false, e.stack || e.message);
}
await fetch("/drive/result", { method: "POST", body: JSON.stringify(out) });
