// Drives the arranging of the vault (see TestArrangeInBrowser): dragging,
// moving, the websites of devices and the widths.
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
const gone = async (what) => { await until(what, () => !doc().querySelector("dialog[open]")); await sleep(200); }; // (the list is drawn after the dialog)
const openAll = () => { const b = doc().querySelector(".foldall"); if (b && b.getAttribute("aria-label") === "Close all folders") b.click(); if (doc().querySelector(".foldall")) doc().querySelector(".foldall").click(); };

try {
  w = window.open("/login", "vault", "width=1400,height=850");
  const f = await until("sign-in form", () => doc().getElementById("f-login"));
  await sleep(500);
  const errors = [];
  type(f.email, cfg.email);
  type(f.password, cfg.pw);
  f.querySelector("button.primary").click();
  await until("the vault", () => w.location.pathname.startsWith("/vault") && nav("Team") && row("Proxmox"));
  openAll();
  w.addEventListener("error", (e) => errors.push(e.message));
  w.addEventListener("unhandledrejection", (e) => errors.push(String(e.reason && e.reason.message || e.reason)));

  // icons, tags and the websites of devices
  const tag = (n) => (row(n).querySelector(".vtag") || {}).textContent;
  step("tags", tag("Proxmox") === "SSH" && tag("Shop") === "Web" && tag("Multi") === "Credentials", [tag("Proxmox"), tag("Shop"), tag("Multi")]);
  const color = (n) => row(n).querySelector(".vicon svg.art path").getAttribute("fill");
  step("kinds have their own color", color("Proxmox") !== color("Shop") && color("Shop") !== color("Multi"), color("Proxmox") + " " + color("Shop"));
  const opened = [];
  w.open = (u) => { opened.push(u); return null; };
  await label("Open the website", () => row("Proxmox"));
  step("the website of a device opens", opened.join() === "https://10.0.0.1:8006/", opened);
  step("no website, no button", !row("Plain SSH").querySelector("[aria-label='Open the website']"));
  await label("Open one of 2 websites", () => row("Router"));
  let m = await until("the menu", () => doc().querySelector(".vmenu"));
  step("only http and https are offered", [...m.querySelectorAll("a")].map((a) => a.href).join() === "https://10.0.0.2/,http://10.0.0.2:81/", m.innerText);
  const box = m.getBoundingClientRect();
  step("the menu is on the page", box.left >= 0 && box.right <= w.innerWidth && box.bottom <= w.innerHeight);
  m.dispatchEvent(new w.KeyboardEvent("keydown", { key: "Escape", bubbles: true }));
  step("Escape closes the menu", !doc().querySelector(".vmenu"));

  // dragging: always asks; Cancel moves nothing
  let r = drag(row("Proxmox").querySelector("a"), row("Office").querySelector(".vfolder"));
  let d = await until("the question", dlg);
  step("a drop on a folder asks", r === "took 1" && picked(d.querySelector("[name=to_folder]")) === "Office" && d.innerText.includes("Move Proxmox?"), r + " " + d.innerText);
  await press("Cancel");
  await gone("cancelled");
  step("Cancel moves nothing", names().join() === "Office,Rack,Router,Multi,Plain SSH,Proxmox,Shop", names());
  step("where it is already is no target", drag(row("Shop").querySelector("a"), row("Multi").querySelector("a")) === "refused");
  step("a vault that may only be read takes nothing", drag(row("Shop").querySelector("a"), nav("Read only")) === "refused");
  step("a folder does not go into itself", drag(row("Office").querySelector(".vfolder"), row("Rack").querySelector(".vfolder")) === "refused" && drag(row("Office").querySelector(".vfolder"), row("Router").querySelector("a")) === "refused");
  // from the folder to the top, by dropping on an item there
  r = drag(row("Router").querySelector("a"), row("Shop").querySelector("a"));
  d = await until("the question", dlg);
  await press("Move");
  await gone("moved");
  step("out of the folder", names().join() === "Office,Rack,Multi,Plain SSH,Proxmox,Router,Shop", names());
  drag(row("Router").querySelector("a"), row("Rack").querySelector(".vfolder"));
  await until("the question", dlg);
  await press("Move");
  await gone("moved back");
  step("into the folder", names().join() === "Office,Rack,Router,Multi,Plain SSH,Proxmox,Shop", names());

  // the space bar marks as well
  row("Shop").querySelector("a").dispatchEvent(new w.KeyboardEvent("keydown", { key: " ", bubbles: true, cancelable: true }));
  step("the space bar marks", doc().getElementById("vmarks").innerText.includes("1 selected"));
  doc().body.dispatchEvent(new w.KeyboardEvent("keydown", { key: "Escape", bubbles: true }));
  step("Escape ends the marking", doc().getElementById("vmarks").hidden);

  // several at once into a folder of another vault, with who will see them
  click(row("Proxmox").querySelector("a"));
  click(row("Shop").querySelector("a"), { ctrlKey: true });
  step("two are marked", doc().getElementById("vmarks").innerText.includes("2 selected"), doc().getElementById("vmarks").innerText);
  click(row("Multi").querySelector("a"));
  step("a plain click ends the marking", doc().getElementById("vmarks").hidden);
  click(row("Proxmox").querySelector("a"));
  click(row("Shop").querySelector("a"), { shiftKey: true });
  r = drag(row("Shop").querySelector("a"), nav("Team"));
  d = await until("the question", dlg);
  step("another vault says who sees it", d.innerText.includes("Everyone with access to the vault Team will see it.") && d.innerText.includes("Move 2 items?"), d.innerText);
  const fs = d.querySelector("[name=to_folder]");
  type(fs, [...fs.options].find((o) => o.textContent === "Servers").value);
  await press("Move");
  await gone("moved to Team");
  step("two left the vault", names().join() === "Office,Rack,Router,Multi,Plain SSH", names());

  // a whole folder: the server fails in the middle, the rest goes on later
  const real = w.fetch;
  let calls = 0;
  w.fetch = (u, o) => (String(u).includes("/move") && ++calls === 2 ? Promise.resolve(new w.Response('{"error":"busy","message":"in trouble"}', { status: 503, headers: { "Content-Type": "application/json" } })) : real.call(w, u, o));
  row("Office").querySelector("[aria-label='Move the folder']").click(); // (shown on hover)
  d = await until("the question", dlg);
  step("a folder says what is in it", d.innerText.includes("2 items and folders"), d.innerText);
  const vs = d.querySelector("[name=to_vault]");
  step("only vaults that can be changed", [...vs.options].map((o) => o.textContent).join() === "My vault,Team", vs.innerText);
  type(vs, [...vs.options].find((o) => o.textContent === "Team").value);
  const f2 = d.querySelector("[name=to_folder]");
  type(f2, [...f2.options].find((o) => o.textContent === "Servers").value);
  await press("Move");
  await until("the failure", () => d.innerText.includes("1 of 3 moved.") && d.innerText.includes("in trouble"));
  await press("Try again");
  await gone("the rest");
  step("a move that stopped goes on", names().join() === "Multi,Plain SSH", names());
  nav("Team").click();
  await until("Team", () => row("Servers"));
  openAll();
  step("the folder is there with everything", names().join() === "Ring 1,In the ring,Ring 2,Servers,Office,Rack,Router,Proxmox,Shop", names());
  step("folders that hold each other are shown", !!row("Ring 1") && !!row("Ring 2") && !!row("In the ring"), names());
  nav("Read only").click();
  await until("Read only", () => row("Locked"));
  step("a vault that may only be read gives nothing", !row("Locked").querySelector("a").draggable);
  nav("My vault").click();
  await until("My vault", () => row("Multi"));

  // the editor keeps the lines of a field nobody touched
  await label("Edit", () => row("Multi"));
  const nm = await until("the editor", () => top().querySelector("input[name=name]"));
  type(nm, "Multi 2");
  await press("Save");
  await gone("saved");

  // widths
  const width = (s) => Math.round(doc().querySelector(s).getBoundingClientRect().width);
  const list0 = width(".vlist");
  step("the list takes the whole window", Math.abs(doc().querySelector(".vlist").getBoundingClientRect().right - (doc().documentElement.clientWidth - 28)) <= 1);
  const pull = (sel, dx) => {
    const h = doc().querySelector(sel), b = h.getBoundingClientRect(), o = (x) => ({ bubbles: true, cancelable: true, button: 0, clientX: x, clientY: b.top + 40 });
    h.dispatchEvent(new w.PointerEvent("pointerdown", o(b.left + 5)));
    doc().dispatchEvent(new w.PointerEvent("pointermove", o(b.left + 5 + dx)));
    doc().dispatchEvent(new w.PointerEvent("pointerup", o(b.left + 5 + dx)));
  };
  pull(".vs-menu", 90);
  step("the vault menu gets wider", width(".vfilters") === 300 && width(".vlist") === list0 - 90, width(".vfilters") + " " + width(".vlist"));
  pull(".vs-list", -200);
  step("the list gets narrower", width(".vlist") === list0 - 290, width(".vlist"));
  pull(".vs-menu", -220);
  step("pulled small, the menu folds", width(".vfilters") === 38, width(".vfilters"));
  w.location.reload();
  await sleep(300);
  await until("the vault again", () => row("Multi 2"));
  step("the widths stay", width(".vfilters") === 38 && width(".vlist") === list0 - 290, width(".vfilters") + " " + width(".vlist"));
  await label("Show the vault menu");
  step("the menu is back", width(".vfilters") === 300, width(".vfilters"));
  for (const s of [".vs-menu", ".vs-list"]) doc().querySelector(s).dispatchEvent(new w.MouseEvent("dblclick", { bubbles: true }));
  step("a double click gives the usual widths", width(".vfilters") === 210 && width(".vlist") === list0, width(".vfilters") + " " + width(".vlist"));
  step("no script errors", errors.length === 0, errors.join(" | "));
} catch (e) {
  step("driver", false, e.stack || e.message);
}
await fetch("/drive/result", { method: "POST", body: JSON.stringify(out) });
