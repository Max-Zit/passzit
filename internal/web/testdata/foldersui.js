// Drives the folders of the vault (see TestFoldersInBrowser).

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
const dlg = () => { const d = top(); return d.tagName === "DIALOG" && d.querySelector("select[name=to_vault]") ? d : null; };
const picked = (s) => s.options[s.selectedIndex].textContent;
const gone = (what) => until(what, () => !doc().querySelector("dialog[open]"));

const signIn = async (email, pw, ready) => {
  const f = await until("sign-in form", () => doc().getElementById("f-login") && !doc().getElementById("f-login").hidden && doc().getElementById("f-login"));
  await sleep(500);
  type(f.email, email);
  type(f.password, pw);
  f.querySelector("button.primary").click();
  await until("the vault", () => w.location.pathname.startsWith("/vault") && row(ready));
};
const list = (want, what) => step(what, names().join() === want, names().join());
const fold = (n) => row(n).querySelector(".vfolder").click();
const number = (n) => row(n).querySelector(".vfolder small").textContent;

try {
  w = window.open("/login", "vault", "width=1400,height=850");
  await signIn(cfg.email, cfg.pw, "Office");
  list("Empty,Office,Odd type,Shop", "all folders are closed at first");
  step("a closed folder says how much is in it", number("Office") === "1" && number("Empty") === "0", number("Office"));
  fold("Office");
  list("Empty,Office,Rack,Odd type,Shop", "one level opens");
  fold("Rack");
  list("Empty,Office,Rack,Router,Odd type,Shop", "and the next");
  // what is kept: ids only, and nothing of it goes to the server
  const kept = Object.keys(w.localStorage).filter((k) => k.startsWith("pz.folders:")).map((k) => w.localStorage.getItem(k)).join();
  step("only ids are kept", /^\["[0-9a-f-]{36}","[0-9a-f-]{36}"\]$/.test(kept) && !doc().cookie.includes("folder"), kept);
  w.location.reload();
  await sleep(300);
  await until("the vault again", () => row("Office"));
  list("Empty,Office,Rack,Router,Odd type,Shop", "a reload keeps them open");
  await label("Close all folders", () => doc().querySelector(".vlist-title"));
  list("Empty,Office,Odd type,Shop", "close all");
  await label("Open all folders", () => doc().querySelector(".vlist-title"));
  list("Empty,Office,Rack,Router,Odd type,Shop", "open all");
  fold("Office"); // the first click opens or chooses it
  if (names().includes("Rack")) fold("Office");
  list("Empty,Office,Odd type,Shop", "closed again");
  // a search finds what is in a closed folder, and changes nothing
  const s = doc().querySelector(".vsearch");
  type(s, "router");
  await until("the result", () => names().join() === "Router");
  type(s, "");
  await until("the list", () => names().includes("Office"));
  list("Empty,Office,Odd type,Shop", "the search changed nothing");
  // an unknown type named like a part of JavaScript opens
  row("Odd type").querySelector("a").dispatchEvent(new w.MouseEvent("dblclick", { bubbles: true, cancelable: true }));
  const d = await until("the details", () => top().tagName === "DIALOG" && top());
  step("an odd type has details", d.querySelector("h2") && d.innerText.includes("Odd type"), d.innerText.slice(0, 200));
  await label("Close");
  await gone("closed");
  // the clock of the server
  const c1 = doc().getElementById("clock").textContent;
  await sleep(1300);
  const c2 = doc().getElementById("clock").textContent;
  step("the clock ticks", /^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d$/.test(c2) && c1 !== c2, c1 + " " + c2);
  const here = new Date(), pad = (n) => String(n).padStart(2, "0"); // the test server is this computer
  step("in the zone of the server", c2.slice(0, 16) === here.getFullYear() + "-" + pad(here.getMonth() + 1) + "-" + pad(here.getDate()) + " " + pad(here.getHours()) + ":" + pad(here.getMinutes()) || here.getSeconds() < 3, c2 + " / " + here);

  // a damaged item in a vault that needs a new key
  nav("Team").click();
  await until("Team", () => row("Servers"));
  await press("Replace the key now");
  const ask = await until("the question", () => top().tagName === "DIALOG" && top());
  step("the damaged item is named", ask.innerText.includes("cannot be decrypted: 1."), ask.innerText);
  await press("Delete forever");
  await until("the new key", () => !doc().querySelector("dialog[open]") && !byText("button", "Replace the key now", doc()) && row("Servers"));
  step("the rest is there", number("Servers") === "1", number("Servers"));

  // a copied secret: a lock does not leave it, not even for the next page
  nav("Personal vault") && nav("Personal vault").click();
  await sleep(200);

  // a second tab: a sign-out in the first one empties it
  const other = window.open("/vault", "other", "width=1200,height=800");
  await until("the other tab", () => other.document.querySelector("#vlist-items li, #f-unlock, input[type=password]"));
  const pw2 = other.document.querySelector("input[type=password]");
  if (pw2) {
    pw2.value = cfg.pw; pw2.dispatchEvent(new other.Event("input", { bubbles: true }));
    pw2.form.requestSubmit();
    await until("the other vault", () => other.document.querySelector("#vlist-items li"));
  }
  doc().querySelector("#pz-logout button").click();
  await until("the other tab is empty", () => !other.document.querySelector("#vlist-items li"), 10000);
  step("a sign-out empties the other tabs", true);
  other.close();
  // another account of the same browser has its own folders, and the first one's stay
  w.location.href = "/login";
  await sleep(500);
  await signIn(cfg.email2, cfg.pw2, "Bobs");
  step("another account starts closed", names().join() === "Bobs", names());
  doc().querySelector("#pz-logout button").click();
  await sleep(500);
  await signIn(cfg.email, cfg.pw, "Office");
  fold("Office");
  list("Empty,Office,Rack,Router,Odd type,Shop", "Rack was left open, also after a sign-out");
} catch (e) {
  step("driver", false, e.stack || e);
}
await fetch("/drive/result", { method: "POST", body: JSON.stringify(out) });
