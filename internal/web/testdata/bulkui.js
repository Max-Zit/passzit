// Drives selecting several items, changing them together, duplicating and the
// clean-up (see TestBulkInBrowser).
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
const openAll = () => { const b = doc().querySelector(".foldall"); if (b && b.getAttribute("aria-label") === "Close all folders") b.click(); if (doc().querySelector(".foldall")) doc().querySelector(".foldall").click(); };
const tags = (n) => [...row(n).querySelectorAll(".vtag")].map((x) => x.textContent).join();
const menu = () => until("the menu", () => doc().querySelector(".vmenu"));
const lines = (m) => [...m.querySelectorAll("a")].map((a) => [...a.children].map((x) => x.textContent).filter(Boolean).join(" ")).join();
const chip = (n) => { const c = [...doc().querySelectorAll(".kchip")].find((x) => x.querySelector("span").textContent === n); return c ? c.querySelector("small").textContent : ""; };
const details = async (n) => { await label("Details", () => row(n)); return until("the details", () => doc().querySelector("dialog[open] .vview")); };
const edit = async (n) => { await label("Edit", () => row(n)); return until("the editor", () => doc().querySelector("dialog[open] .veditor")); };

const toastWith = (text) => until("the message " + text, () => [...doc().querySelectorAll(".toast")].find((x) => x.textContent.includes(text)));
const bar = () => doc().getElementById("vmarks");
const boxOf = (n) => row(n).querySelector(".vbox");
const marked = () => [...doc().querySelectorAll("#vlist-items li.marked .vname b")].map((x) => x.textContent).join();
const tick = (name) => { const l = [...top().querySelectorAll(".vbulk > label")].find((x) => x.textContent.trim() === name); l.querySelector("input").click(); return l.nextElementSibling; };

try {
  w = window.open("/login", "vault", "width=1400,height=850");
  const f = await until("sign-in form", () => doc().getElementById("f-login"));
  await sleep(500);
  const errors = [], opened = [], copied = [];
  type(f.email, cfg.email); type(f.password, cfg.pw);
  f.querySelector("button.primary").click();
  await until("the vault", () => w.location.pathname.startsWith("/vault") && nav("Team") && row("Dev"));
  openAll();
  w.addEventListener("error", (e) => errors.push(e.message));
  w.addEventListener("unhandledrejection", (e) => errors.push(String(e.reason && e.reason.message || e.reason)));
  w.open = (u) => { opened.push(u); return null; };
  Object.defineProperty(w.navigator, "clipboard", { configurable: true, value: { writeText: async (v) => { copied.push(v); }, readText: async () => "" } });

  // "Select": boxes, all shown ones, with the search
  step("no boxes before", !doc().querySelector("#vlist-items .vbox"));
  await press("Select");
  await until("the boxes", () => boxOf("Dev"));
  step("the bar is there with nothing in it", shown(bar()) && /0 of \d+ selected/.test(bar().innerText) && !byText("button", "Delete", bar()), bar().innerText);
  click(row("Dev").querySelector("a"));
  click(boxOf("Note"));
  step("a click marks, on the row and on the box", marked() === "Dev,Note", marked());
  row("Dev").querySelector("a").dispatchEvent(new w.MouseEvent("dblclick", { bubbles: true, cancelable: true }));
  step("a double click opens nothing meanwhile", !opened.length && !doc().querySelector("dialog[open]"));
  click(boxOf("Note")); click(row("Dev").querySelector("a"));
  step("and takes back", marked() === "");
  click(boxOf("Old stuff"));
  step("a folder marks what is in it", marked() === "In folder A,In folder B" && boxOf("Old stuff").getAttribute("aria-checked") === "true", marked());
  click(boxOf("Old stuff"));
  type(doc().querySelector(".vsearch"), "forum");
  await sleep(150);
  click(bar().querySelector(".vbox"));
  step("all shown ones", marked() === "Forum 1,Forum 2,Forum 3", marked());
  type(doc().querySelector(".vsearch"), "dev");
  await sleep(150);
  step("it says that marked ones are not shown", /\+ 3 not shown here/.test(bar().innerText), bar().innerText);
  type(doc().querySelector(".vsearch"), "");
  await sleep(150);
  step("they stay marked", marked() === "Forum 1,Forum 2,Forum 3");

  // far down the list the bar is still there, below the menu of the page
  w.scrollTo(0, doc().documentElement.scrollHeight);
  await sleep(300);
  const del = byText("button", "Delete", bar()), dr = del.getBoundingClientRect(), hit = doc().elementFromPoint(dr.left + 8, dr.top + 8);
  step("the bar stays in reach", w.scrollY > 100 && dr.top >= 60 && del.contains(hit), w.scrollY + " " + dr.top + " " + (hit && hit.className));
  w.scrollTo(0, 0);
  // to the trash with one question, and back
  await press("Delete");
  await until("the question", () => /Move 3 items to the trash/.test(top().innerText));
  step("it names them and who uses them", /Forum 1/.test(top().innerText) && /1 other items? take/.test(top().innerText), top().innerText.replace(/\s+/g, " "));
  await press("Cancel");
  await gone("cancelled");
  step("Cancel deletes nothing", !!row("Forum 1") && marked() === "Forum 1,Forum 2,Forum 3");
  await press("Delete");
  await until("the question", () => /Move 3 items/.test(top().innerText));
  await press("Move to the trash");
  await gone("deleted");
  await until("gone", () => !row("Forum 1") && !row("Forum 3"));
  await toastWith("3 items are in the trash");
  await press("Undo");
  await until("the question", () => /Restore 3 items/.test(top().innerText));
  await press("Restore");
  await gone("restored");
  await until("back", () => row("Forum 1") && row("Forum 2") && row("Forum 3"));
  step("Undo brings them back", true);
  // the trash: several restored or deleted for good
  type(doc().querySelector(".vsearch"), "forum"); await sleep(150);
  click(bar().querySelector(".vbox"));
  await press("Delete"); await press("Move to the trash"); await gone("deleted");
  type(doc().querySelector(".vsearch"), ""); await sleep(100);
  click(nav("Trash"));
  await until("the trash", () => row("Forum 1") && row("Gone before"));
  if (!boxOf("Forum 1")) await press("Select");
  await until("the boxes", () => boxOf("Forum 1"));
  step("nothing marked in the trash yet", marked() === "", marked());
  click(boxOf("Forum 1")); click(boxOf("Forum 2"));
  step("the bar of the trash", !!byText("button", "Restore", bar()) && !!byText("button", "Delete forever", bar()) && !byText("button", "Edit…", bar()), bar().innerText);
  await press("Delete forever");
  await until("the question", () => /for good/.test(top().innerText));
  await press("Delete forever", "dialog button");
  await gone("purged");
  await until("gone", () => !row("Forum 1"));
  click(boxOf("Forum 3"));
  await press("Restore"); await until("the question", () => /Restore Forum 3/.test(top().innerText)); await press("Restore", "dialog button");
  await gone("restored");
  click(nav("My vault"));
  await until("the vault", () => row("Dev"));
  step("one restored, the others gone", !!row("Forum 3") && !row("Forum 1") && !row("Forum 2"), names());

  // changed together
  if (!boxOf("Dev")) await press("Select");
  await until("the boxes", () => boxOf("www.a.example"));
  for (const n of ["www.a.example", "www.b.example", "Two users"]) click(boxOf(n));
  await press("Edit…");
  await until("the editor", () => /Edit 3 items/.test(top().innerText));
  await press("Change 3 items");
  await until("the refusal", () => /Tick what should change/.test(top().innerText));
  type(tick("In the name").querySelector("[name=b_find]"), "www.");
  type(tick("Folder").querySelector("select"), [...top().querySelectorAll("[name=b_folder] option")].find((o) => o.textContent === "Old stuff").value);
  type(tick("User name").querySelector("input"), "same");
  step("several sign-ins are left out of the user name", /2 logins with one sign-in/.test(top().innerText));
  await press("Change 3 items");
  await gone("changed");
  await until("renamed", () => row("a.example") && row("b.example"));
  step("name, folder and user of all", row("a.example").dataset.in === row("Two users").dataset.in && row("a.example").dataset.in && row("a.example").querySelector("small").textContent === "same" && /one, two/.test(row("Two users").querySelector("small").textContent), row("Two users").querySelector("small").textContent);
  await press("Done");
  step("Done puts the boxes away", !doc().querySelector("#vlist-items .vbox") && bar().hidden);

  // duplicate: nothing is made before Save
  const before = names().length;
  await details("Dev");
  await press("Duplicate");
  let d = await until("the editor", () => doc().querySelector("dialog[open] .veditor"));
  step("the copy is filled in", d.querySelector("[name=name]").value === "Dev (copy)" && d.querySelector("[name=password]").value === "Dev-1" && d.querySelector("[name=connect_host]").value === "10.0.0.9", d.querySelector("[name=name]").value);
  step("it says what stays behind", /Files copied along: 1/.test(d.innerText) && /the passkey/.test(d.innerText) && /automatic change/.test(d.innerText), d.innerText.slice(0, 200));
  await press("Cancel");
  await gone("cancelled");
  step("Cancel makes nothing", names().length === before && !row("Dev (copy)"));
  await details("Dev");
  await press("Duplicate");
  d = await until("the editor", () => doc().querySelector("dialog[open] .veditor"));
  type(d.querySelector("[name=password]"), "Dev-2");
  await press("Save");
  await until("the copy", () => row("Dev (copy)"));
  await gone("saved");

  // the clean-up
  click(nav("Clean up"));
  await until("the findings", () => /Clean up My vault/.test(top().innerText));
  const nums = [...top().querySelectorAll(".vclean .badge")].map((x) => x.textContent).join();
  step("the findings", nums === "2,5,1", nums + " " + top().innerText.replace(/\s+/g, " "));
  await press("Select the extra ones");
  await until("only those", () => doc().querySelector(".vonly"));
  step("the extra ones are marked, not the fuller ones beside them", marked() === "Shop,Shop old" && names().join() === "Shop,Shop kept,Shop old,Shop with note", marked() + " / " + names());
  await press("Delete"); await press("Move to the trash"); await gone("deleted");
  await press("Show everything");
  await until("everything", () => row("Dev"));
  step("the others are still there", !!row("Shop with note") && !!row("Shop kept"), names());
  step("no script errors", !errors.length, errors.join(" | "));
} catch (e) {
  step("driver", false, e && e.stack || e);
}
await fetch("/drive/result", { method: "POST", body: JSON.stringify(out) });
