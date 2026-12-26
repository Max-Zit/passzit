// Drives items with several sign-ins (see TestSignInsInBrowser).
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

try {
  w = window.open("/login", "vault", "width=1400,height=850");
  const f = await until("sign-in form", () => doc().getElementById("f-login"));
  await sleep(500);
  const errors = [], copied = [], posted = [], opened = [];
  type(f.email, cfg.email);
  type(f.password, cfg.pw);
  f.querySelector("button.primary").click();
  await until("the vault", () => w.location.pathname.startsWith("/vault") && nav("Team") && row("Two"));
  w.addEventListener("error", (e) => errors.push(e.message));
  w.addEventListener("unhandledrejection", (e) => errors.push(String(e.reason && e.reason.message || e.reason)));
  Object.defineProperty(w.navigator, "clipboard", { configurable: true, value: { writeText: async (v) => { copied.push(v); }, readText: async () => copied[copied.length - 1] || "" } });
  w.open = (u) => { opened.push(u); return null; };
  w.addEventListener("message", (e) => { if (e.data && /^pz-connect/.test(e.data.type)) posted.push(e.data); });

  step("an item with a strange program is shown", !!row("Strange") && !!row("Strange 2"));
  step("every kind has its tag", tags("Two") === "SSH,Web" && tags("One") === "Web", tags("Two"));
  step("the chips count it under each kind", chip("SSH") === "3" && chip("Websites") === "4" && chip("All") === "9", [chip("SSH"), chip("Websites"), chip("All")]);
  step("both users are shown", row("Two").querySelector("small").textContent === "admin, bzadmin", row("Two").querySelector("small").textContent);

  // copying asks which one
  await label("Copy the password", () => row("Two"));
  let m = await menu();
  step("the menu names them", lines(m) === "Web admin,SSH bzadmin", lines(m));
  m.querySelectorAll("a")[1].click();
  await until("copied", () => copied.length === 1);
  step("the chosen password is copied", copied[0] === "Ssh-1", copied);
  await label("Copy the user name", () => row("Two"));
  (await menu()).querySelectorAll("a")[0].click();
  await until("copied", () => copied.length === 2);
  step("the chosen user is copied", copied[1] === "admin");
  await label("Copy the password", () => row("One"));
  await until("copied", () => copied.length === 3);
  step("one sign-in copies at once", copied[2] === "One-1" && !doc().querySelector(".vmenu"));

  // connecting names the sign-in; an older extension is not asked
  await label("Connect with SSH", () => row("Two"));
  await until("a message", () => [...doc().querySelectorAll(".toast.bad")].pop());
  say({ type: "pz-ext-here" });
  await sleep(200);
  await label("Connect with SSH", () => row("Two"));
  await until("the update hint", () => [...doc().querySelectorAll(".toast.bad")].some((x) => x.textContent.includes("0.9.10")));
  step("an older extension is not asked", posted.length === 0, JSON.stringify(posted));
  say({ type: "pz-ext-here", signIns: true });
  await sleep(200);
  await label("Connect with SSH", () => row("Two"));
  await until("the request", () => posted.length === 1);
  step("the right sign-in is opened", posted[0].type === "pz-connect-signin" && posted[0].sign === "s1", JSON.stringify(posted));
  say({ type: "pz-connect-result", id: posted[0].id, sign: "s1", ok: true, onClipboard: "password", copied: false });
  await until("copied", () => copied.length === 4);
  step("its password goes to the clipboard, not the main one", copied[3] === "Ssh-1", copied[3]);
  await label("Open the website", () => row("Two"));
  step("the website opens", opened.join() === "https://10.0.0.1:8443/", opened);

  // details: a block for each
  let d = await details("Two");
  const blocks = [...d.querySelectorAll(".vsign")];
  step("a block for each sign-in", blocks.length === 2 && /admin/.test(blocks[0].innerText) && /bzadmin/.test(blocks[1].innerText) && /10\.0\.0\.1/.test(blocks[1].innerText));
  await press("Send a copy");
  m = await menu();
  step("a copy asks which one", lines(m) === "Web admin,SSH bzadmin,All sign-ins", lines(m));
  m.querySelectorAll("a")[1].click();
  let ta = await until("the link dialog", () => top().querySelector("textarea"));
  step("only that one goes out", ta.value.includes("Ssh-1") && !ta.value.includes("Web-1"), ta.value);
  await label("Close");
  await label("Close");
  await gone("closed");

  // the editor: another password goes into the history of its sign-in
  d = await edit("Two");
  let box = d.querySelector(".vsignbox");
  step("the editor has both", d.querySelector("[name=password]").value === "Web-1" && box.querySelector("[name=s_password]").value === "Ssh-1");
  type(box.querySelector("[name=s_password]"), "Ssh-2");
  await press("Save");
  await gone("saved");
  d = await details("Two");
  step("the history is in its block", !d.querySelectorAll(".vsign")[0].querySelector(".vhist") && !!d.querySelectorAll(".vsign")[1].querySelector(".vhist"));
  // the former password back again: the other sign-in is not touched
  d.querySelectorAll(".vsign")[1].querySelector(".vhist").open = true;
  await label("Restore", () => d.querySelectorAll(".vsign")[1]);
  await press("Restore");
  await until("restored", () => [...doc().querySelectorAll(".toast")].some((x) => /current one again/.test(x.textContent)));
  await label("Close");
  await gone("closed");
  d = await edit("One");
  await press("Add another sign-in");
  (await menu()).querySelectorAll("a")[1].click();
  box = await until("the new sign-in", () => d.querySelector(".vsignbox"));
  step("the address is taken over", box.querySelector("[name=s_connect_host]").value === "10.0.0.2" && box.querySelector("[name=s_kind]").value === "ssh", box.querySelector("[name=s_connect_host]").value);
  type(box.querySelector("[name=s_username]"), "sshuser");
  type(box.querySelector("[name=s_password]"), "Added-1");
  type(box.querySelector("[name=s_connect_host]"), "bad host!");
  await press("Save");
  await until("the refusal", () => shown(d.querySelector(".flash.err")));
  step("a wrong address is refused", /address/.test(d.querySelector(".flash.err").textContent));
  type(box.querySelector("[name=s_connect_host]"), "10.0.0.2");
  // one added and left empty is not kept
  await press("Add another sign-in");
  (await menu()).querySelectorAll("a")[3].click();
  const last = [...d.querySelectorAll(".vsignbox")].pop();
  step("credentials without an address", last.querySelector("[name=s_kind]").value === "cred" && !shown(last.querySelector("[name=s_connect_host]")));
  await press("Save");
  await gone("saved");
  step("the tag of the new one", tags("One") === "SSH,Web", tags("One"));

  // merging
  click(row("Plain").querySelector("a"));
  click(row("One").querySelector("a"), { ctrlKey: true });
  await until("the marks", () => shown(doc().getElementById("vmarks")));
  step("a note cannot be merged", !byText("button", "Merge into one item", doc()) && !/null/.test(doc().getElementById("vmarks").textContent), doc().getElementById("vmarks").textContent);
  await press("Clear the selection");
  click(row("Backup - 10.0.0.3 - SSH").querySelector("a"));
  click(row("Backup - 10.0.0.3 - Web").querySelector("a"), { ctrlKey: true });
  await press("Merge into one item");
  d = await until("the question", () => doc().querySelector("dialog[open] input[name=name]"));
  step("the name they share", d.value === "Backup - 10.0.0.3", d.value);
  step("what comes out is shown", /admin/.test(top().innerText) && /bzadmin/.test(top().innerText) && /merged item: 1/.test(top().innerText), top().innerText.replace(/\s+/g, " "));
  await press("Cancel");
  await gone("closed");
  step("Cancel merges nothing", !!row("Backup - 10.0.0.3 - SSH"));
  await press("Merge into one item");
  await until("the question", () => doc().querySelector("dialog[open] input[name=name]"));
  await press("Merge");
  await gone("merged");
  await until("one item", () => row("Backup - 10.0.0.3") && !row("Backup - 10.0.0.3 - SSH"));
  step("one item with both", tags("Backup - 10.0.0.3") === "SSH,Web");
  click(row("Same B").querySelector("a"));
  click(row("Same A").querySelector("a"), { ctrlKey: true });
  await press("Merge into one item");
  await until("the question", () => doc().querySelector("dialog[open] input[name=name]"));
  step("the same credentials are one sign-in", top().querySelectorAll(".vmove-list li").length === 1);
  await press("Merge");
  await gone("merged");

  // search finds the user of a further sign-in; the health check counts it
  type(doc().querySelector(".vsearch"), "sshuser");
  await sleep(200);
  step("the search finds it", names().join() === "One", names());
  type(doc().querySelector(".vsearch"), "");
  click(nav("Password health"));
  await until("the health check", () => /strong, unique/.test(top().innerText));
  step("every sign-in is checked", /of 10 logins/.test(top().innerText), top().innerText.replace(/\s+/g, " ").slice(0, 120));
  await label("Close");

  // the modules by themselves: hostile data, merging, export
  const { tidyItem, signIns, signInData, withSignIn } = await import("/static/pz/item.js");
  const h = tidyItem({ type: "login", login: { username: "m", urls: 5 }, logins: [null, 7, { id: "a b", username: 3, urls: "x", connect: "no" }, { id: "ok", connect: { tool: "ssh", host: 9, port: "99999" }, history: "x" }, { id: "ok", username: "twin" }] });
  const ids = h.logins.map((x) => x.id);
  step("hostile sign-ins are put right", h.logins.length === 3 && new Set(ids).size === 3 && ids.every((x) => /^[A-Za-z0-9_-]{1,40}$/.test(x)) && h.logins[0].username === "3" && h.logins[1].connect.port === 0, JSON.stringify(h.logins));
  step("tidying twice changes nothing", tidyItem(h) === h);
  step("a list that is none", signIns(tidyItem({ type: "login", login: {}, logins: "x" })).length === 1 && signIns({ type: "note", logins: [{ id: "a" }] }).length === 1);
  step("an unknown sign-in is nobody's", signInData(h, "nope") === null && signInData(h, "__proto__") === null);
  const back = withSignIn(h, "ok", Object.assign({}, signInData(h, "ok"), { login: { username: "u", password: "p", totp: "", urls: [] } }));
  step("one changed, the others stay", back.logins[1].password === "p" && back.logins[0] === h.logins[0] && back.login === h.login);
  const { mergePlan } = await import("/static/pz/signins.js");
  const it = (id, data) => ({ id, vault_id: "v", data: Object.assign({ type: "login", name: id, notes: "", fields: [] }, data) });
  const cred = { username: "r", password: "p", urls: [] }, dev = { tool: "ssh", host: "h", port: 0 };
  let p = mergePlan([it("a", { login: cred, connect: dev }), it("b", { login: cred, connect: dev, rotation: { method: "linux", days: 30 } })]);
  step("the automatic change is kept", !p.data.logins && p.data.rotation && p.data.rotation.days === 30, JSON.stringify(p.data));
  p = mergePlan([it("a", { login: { username: "", password: "", urls: [] }, doc: { file: { id: "x" } } }), it("b", { login: cred, connect: dev })]);
  step("no empty main sign-in", p.keep.id === "a" && !p.data.logins && p.data.login.username === "r" && p.data.connect.host === "h", JSON.stringify(p.data));
  p = mergePlan([it("a", { login: { username: "x", password: "1", urls: ["https://h"] } }), it("b", { login: { username: "y", password: "2", urls: [] }, connect: dev })]);
  step("other credentials never get into the main connection", !p.data.connect && p.data.logins[0].connect.host === "h" && p.data.logins[0].password === "2");
  step("two passkeys are refused", !!mergePlan([it("a", { login: cred, passkey: {} }), it("b", { login: cred, passkey: {} })]).error);
  const { exportCSV, detect } = await import("/static/pz/transfer.js");
  const csv = detect(exportCSV([{ type: "login", name: "Two", login: { username: "a", password: "1", urls: [] }, logins: [{ id: "s", username: "b", password: "2" }] }]));
  step("a CSV file has a line for each", csv.items.length === 2 && csv.items[1].login.username === "b" && csv.items[1].login.password === "2", JSON.stringify(csv.items));
  step("no script errors", !errors.length, errors.join(" | "));
} catch (e) {
  step("driver", false, e && e.stack || e);
}
await fetch("/drive/result", { method: "POST", body: JSON.stringify(out) });
