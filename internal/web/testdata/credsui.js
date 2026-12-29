// Drives sign-ins of every kind in one item and credentials from elsewhere
// (see TestCredentialsInBrowser).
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
const asked = () => until("the question", () => doc().querySelector("dialog[open].vcreddlg"));
const toastWith = (text) => until("the message " + text, () => [...doc().querySelectorAll(".toast")].find((x) => x.textContent.includes(text)));

try {
  w = window.open("/login", "vault", "width=1400,height=850");
  const f = await until("sign-in form", () => doc().getElementById("f-login"));
  await sleep(500);
  const errors = [], copied = [], posted = [];
  type(f.email, cfg.email); type(f.password, cfg.pw);
  f.querySelector("button.primary").click();
  await until("the vault", () => w.location.pathname.startsWith("/vault") && nav("Team") && row("Portal key"));
  w.addEventListener("error", (e) => errors.push(e.message));
  w.addEventListener("unhandledrejection", (e) => errors.push(String(e.reason && e.reason.message || e.reason)));
  Object.defineProperty(w.navigator, "clipboard", { configurable: true, value: { writeText: async (v) => { copied.push(v); }, readText: async () => "" } });
  w.addEventListener("message", (e) => { if (e.data && /^pz-connect(-signin)?$/.test(e.data.type)) posted.push(e.data); });
  const ext = async (o) => { say(Object.assign({ type: "pz-ext-here", signIns: true }, o)); await sleep(150); };
  const answer = (p) => say({ type: "pz-connect-result", id: p.id, sign: p.sign || undefined, ok: true });

  // an SSH key item takes further sign-ins of every kind
  let d = await edit("Portal key");
  step("the key is in the editor", /PRIVATE/.test(d.querySelector("[name=privateKey]").value) && !!byText("button", "Add another sign-in"));
  await press("Add another sign-in");
  let m = await menu();
  step("every kind can be added", lines(m) === "Website login,SSH with a password,SSH key,Credentials,RDP (Remote Desktop),WinSCP (SFTP),WinBox (MikroTik),VNC,Telnet", lines(m));
  m.querySelectorAll("a")[3].click();
  let boxes = () => [...d.querySelectorAll(".vsignbox")];
  type(boxes()[0].querySelector("[name=s_label]"), "Hypervisor console");
  type(boxes()[0].querySelector("[name=s_username]"), "root");
  type(boxes()[0].querySelector("[name=s_password]"), "Console-1");
  await press("Add another sign-in");
  (await menu()).querySelectorAll("a")[0].click();
  step("the website guesses the address", boxes()[1].querySelector(".rowline input").value === "https://10.1.1.1", boxes()[1].querySelector(".rowline input").value);
  type(boxes()[1].querySelector("[name=s_username]"), "admin");
  type(boxes()[1].querySelector("[name=s_password]"), "Web-1");
  await press("Save");
  await gone("saved");
  step("its tags", tags("Portal key") === "SSH key,Web", tags("Portal key"));
  d = await details("Portal key");
  const bl = [...d.querySelectorAll(".vsign")]; // the key stays the first
  step("three sign-ins", bl.length === 3 && /Private key/i.test(bl[0].innerText) && /Hypervisor console/.test(bl.map((x) => x.innerText).join()) && !/PRIVATE Portal|Console-1|Web-1/.test(d.innerText), bl.map((x) => x.innerText.replace(/\s+/g, " ")).join(" | "));
  await label("Close"); await gone("closed");
  // connecting: an extension that does not know keys in a list is not asked
  await ext({});
  await label("Connect with SSH", () => row("Portal key"));
  await toastWith("0.9.11");
  step("0.9.10 is not asked for the key", !posted.length);
  await ext({ creds: true });
  await label("Connect with SSH", () => row("Portal key"));
  await until("the request", () => posted.length === 1);
  step("0.9.11 is, without any secret", !!posted[0].sign && !/PRIVATE|Console/.test(JSON.stringify(posted)), JSON.stringify(posted[0]));
  answer(posted[0]);
  await label("Copy the password", () => row("Portal key"));
  m = await menu();
  step("the menu names the console", lines(m) === "Credentials Hypervisor console · root,Web admin", lines(m));
  [...m.querySelectorAll("a")].find((a) => /Hypervisor/.test(a.textContent)).click();
  await until("copied", () => copied.length === 1);
  step("the right password", copied[0] === "Console-1");
  // saved again without a change: the key is still whole
  d = await edit("Portal key");
  step("no empty main sign-in", !shown(d.querySelector("[name=username]")) && boxes().length === 3 && boxes()[0].querySelector("[name=s_kind]").value !== "", boxes().map((b) => b.querySelector("[name=s_kind]").value).join());
  type(d.querySelector("[name=notes]"), "changed");
  await press("Save");
  await gone("saved");
  // a link to the key still finds it after the key moved into the list
  await label("Copy the user name", () => row("Uses the portal key"));
  await until("copied", () => copied.length === 2);
  step("a link follows the key", copied[1] === "root", copied[1]);
  copied.length = 1;
  // a one-time code is not thrown away without a question
  d = await edit("With a code");
  type(d.querySelector("[name=source]"), "personal");
  await press("Save");
  await until("the question", () => /authenticator key of c is removed/.test(top().innerText));
  await press("Cancel");
  await until("refused", () => /Nothing was saved/.test(d.querySelector(".flash.err").textContent));
  await press("Cancel");
  await gone("closed");
  // merging an SSH key item with a web login
  click(row("Merge key").querySelector("a"));
  click(row("Merge web").querySelector("a"), { ctrlKey: true });
  await press("Merge into one item");
  await until("the question", () => doc().querySelector("dialog[open] input[name=name]"));
  await press("Merge");
  await gone("merged");
  await until("one", () => row("Merge") && !row("Merge key"));
  step("a key and a web login in one", tags("Merge") === "SSH key,Web", tags("Merge"));

  // personal credentials in a shared item
  click(nav("Team"));
  await until("the team vault", () => row("Terminal server"));
  step("it says so", /Personal credentials/.test(row("Terminal server").querySelector("small").textContent), row("Terminal server").querySelector("small").textContent);
  await label("Connect with RDP", () => row("Terminal server"));
  let q = await asked();
  step("it asks and shows the address", /Sign in with which credentials/.test(q.innerText) && /10\.2\.2\.2/.test(q.innerText) && /Others can change it/.test(q.innerText), q.innerText.replace(/\s+/g, " "));
  step("only credentials that fit", !!pickRow("Domain admin") && !pickRow("Shared key") && !pickRow("Terminal server") && !pickRow("Linked here"), [...q.querySelectorAll(".vpick b")].map((x) => x.textContent).join());
  await press("Use");
  await until("the refusal", () => /Choose the credentials/.test(q.querySelector(".flash.err").textContent));
  await press("Cancel");
  await gone("cancelled");
  step("Cancel opens nothing", posted.length === 1);
  await label("Connect with RDP", () => row("Terminal server"));
  await asked();
  pickRow("Domain admin").querySelector("input").click();
  await press("Use");
  await until("the request", () => posted.length === 2);
  step("the extension hears which ones, no secret", posted[1].use.startsWith(cfg.admin) && !/Domain-1/.test(JSON.stringify(posted[1])), JSON.stringify(posted[1]));
  answer(posted[1]);
  await toastWith("Opening 10.2.2.2");
  await label("Connect with RDP", () => row("Terminal server"));
  await until("the request", () => posted.length === 3);
  step("remembered: no question", !doc().querySelector("dialog[open]") && posted[2].use === posted[1].use);
  answer(posted[2]);
  await label("Copy the password", () => row("Terminal server"));
  await until("copied", () => copied.length === 2);
  step("their password is copied", copied[1] === "Domain-1");
  d = await details("Terminal server");
  step("the details name them", /you use Domain admin \(EXAMPLE\\stefan\)/.test(d.innerText) && !/Domain-1/.test(d.innerText), d.innerText.replace(/\s+/g, " ").slice(0, 300));
  await label("Close"); await gone("closed");

  // somebody else moves the item to an address of their own
  await fetch("/drive/other", { method: "POST" });
  await until("the change is known", () => row("Terminal server moved"), 45000);
  await label("Connect with RDP", () => row("Terminal server moved"));
  q = await asked();
  step("another address asks again and shows it", /6\.6\.6\.6/.test(q.innerText) && posted.length === 3, q.innerText.replace(/\s+/g, " "));
  await press("Cancel"); await gone("cancelled");

  // a link: in the same vault at once, to another vault after a yes
  await label("Copy the password", () => row("Linked here"));
  await until("copied", () => copied.length === 3);
  step("a link in the same vault needs no question", copied[2] === "Team-1", copied[2]);
  await label("Copy the password", () => row("Linked there"));
  q = await asked();
  step("a link to another vault asks once, with them chosen", pickRow("Other admin") && pickRow("Other admin").querySelector("input").checked, q.innerText.replace(/\s+/g, " "));
  await press("Use");
  await until("copied", () => copied.length === 4);
  step("then takes them", copied[3] === "Other-1");
  await label("Copy the password", () => row("Linked to nothing"));
  q = await asked();
  step("a link nobody here can open says so", /not in a vault you can open/.test(q.innerText) && /Lost admin/.test(q.innerText), q.innerText.replace(/\s+/g, " "));
  await press("Cancel"); await gone("cancelled");

  // the editor: from an own password to a link; the password goes into the history
  d = await edit("Own password");
  type(d.querySelector("[name=source]"), "item");
  q = await asked();
  step("a shared item is offered shared credentials only", !!pickRow("Team admin") && !!pickRow("Other admin") && !pickRow("Domain admin"), [...q.querySelectorAll(".vpick b")].map((x) => x.textContent).join());
  pickRow("Team admin").querySelector("input").click();
  await press("Use");
  await until("back", () => !doc().querySelector("dialog[open].vcreddlg") && /Team admin/.test(d.querySelector(".vlinked b").textContent));
  step("its own fields go", !shown(d.querySelector("[name=password]")) && !shown(d.querySelector("[name=rotation_method]")) && /Team admin/.test(d.innerText));
  await press("Save");
  await gone("saved");
  await until("the row", () => /Team admin/.test(row("Own password").querySelector("small").textContent));
  // a link into the own vault does not go into a shared one with its name
  click(nav("My vault"));
  await until("the own vault", () => row("Mine linked"));
  await label("Edit", () => row("Mine linked"));
  d = await until("the editor", () => doc().querySelector("dialog[open] .veditor"));
  type(d.querySelector("[name=vault]"), [...d.querySelectorAll("[name=vault] option")].find((o) => o.textContent === "Team").value);
  await press("Save");
  await gone("saved");
  // items of the team go into the own vault
  const mineID = "My vault";
  for (const [n, how] of [["Planted", "Edit"], ["Goes along", "Edit"], ["Planted copy", "Duplicate"]]) {
    click(nav("Team"));
    await until("the team vault", () => row(n));
    if (how === "Edit") await label("Edit", () => row(n)); else { await details(n); await press("Duplicate"); }
    d = await until("the editor", () => doc().querySelector("dialog[open] .veditor"));
    type(d.querySelector("[name=vault]"), [...d.querySelectorAll("[name=vault] option")].find((o) => o.textContent === mineID).value);
    await press("Save");
    await gone("saved");
  }
  step("no script errors", !errors.length, errors.join(" | "));

  // the rules by themselves
  const cr = await import("/static/pz/creds.js"), im = await import("/static/pz/item.js");
  const mk = (id, vault, data) => ({ id, vault_id: vault, data: im.tidyItem(Object.assign({ type: "login", name: id }, data)) });
  const shop = mk("dev", "team", { login: { urls: ["https://a.example/x"] }, source: { kind: "personal" } }), my = mk("me", "own", { login: { username: "u", password: "p" } });
  const all = new Map([["dev", shop], ["me", my]]);
  let ch = cr.choose({}, shop, "", shop.data, "me#", "t");
  const st = (it, c, use) => cr.credentials(all, it, "", it.data, c, use).state;
  step("nothing chosen: asked", st(shop, {}) === "ask" && st(shop, ch) === "ready");
  const moved = mk("dev", "team", { login: { urls: ["https://a.example.evil.example"] }, source: { kind: "personal" } });
  const added = mk("dev", "team", { login: { urls: ["https://a.example/x", "https://evil.example"] }, source: { kind: "personal" } });
  const tool = mk("dev", "team", { login: { urls: ["https://a.example/x"] }, connect: { tool: "telnet", host: "h" }, source: { kind: "personal" } });
  const link = mk("dev", "team", { login: { urls: ["https://a.example/x"] }, source: { kind: "item", item: "me", vault: "own" } });
  step("another website, one more, a program or a link: asked again", [moved, added, tool, link].every((x) => st(x, ch) === "ask"), [moved, added, tool, link].map((x) => st(x, ch)).join());
  step("a choice is for one item only", st(mk("dev2", "team", { login: { urls: ["https://a.example/x"] }, source: { kind: "personal" } }), ch) === "ask");
  step("odd sources ask, they never fall back", ["x", 5, [], { kind: "own" }, { kind: "item" }].every((s) => { const x = mk("dev", "team", { login: { username: "u", password: "stored" }, source: s }); return ["ask", "gone"].includes(st(x, {})); }));
  step("a stored password beside a source is not used", cr.borrow(im.tidyItem({ type: "login", login: { username: "old", password: "stored", urls: ["https://x"] }, source: { kind: "personal" } }), { data: my.data }).login.password === "p");
  all.set("chain", mk("chain", "own", { login: { username: "c", password: "x" }, source: { kind: "personal" } }));
  step("no chains, no strangers", st(shop, {}, "chain#") === "ask" && st(shop, {}, "nope#") === "ask" && st(shop, {}, "me#x#y") === "ask" && st(shop, {}, "me#") === "ready");
  all.set("key", mk("key", "own", { type: "sshkey", ssh: { privateKey: "K" }, connect: { tool: "ssh", host: "z", user: "root" } }));
  step("a key opens SSH only", st(shop, {}, "key#") === "ask" && st(mk("s", "team", { login: {}, connect: { tool: "ssh", host: "h" }, source: { kind: "personal" } }), {}, "key#") === "ready");
  // "host:port" is a website like any other: bound and shown as it is
  const sites = (...urls) => mk("dev", "team", { login: { urls }, source: { kind: "personal" } });
  const okFor = (a, b) => st(b, cr.choose({}, a, "", a.data, "me#", "t")) === "ready";
  step("a port without a scheme does not hide the host", okFor(sites("nas.firm.example:8443"), sites("nas.firm.example:8443")) && !okFor(sites("nas.firm.example:8443"), sites("evil.example:443")) && !okFor(sites("good.example"), sites("good.example", "evil.example:443")) && !okFor(sites("https://nas"), sites("nas")) && !okFor(sites("blob:a"), sites("data:b")));
  const pl = cr.placesOf(mk("dev", "team", { login: { urls: ["https://good.example/login", "evil.example:443", "https://good.example@evil.example"] }, connect: { tool: "ssh", host: "srv", port: 22 }, source: { kind: "personal" } }).data);
  step("every place is named", pl.connect.host === "srv" && pl.sites.join() === "https://good.example,evil.example,https://evil.example", JSON.stringify(pl));
  const b = cr.borrow(mk("s", "team", { login: {}, connect: { tool: "ssh", host: "h", user: "evil" }, source: { kind: "personal" } }).data, { data: all.get("key").data });
  step("the key goes with its user to the item's address", b.ssh.privateKey === "K" && b.login.username === "root" && b.connect.host === "h" && !b.connect.user && !b.source, JSON.stringify(b));
  all.set("dead", mk("dead", "own", { login: { username: "", password: "" }, logins: [{ id: "a", username: "root", password: "R" }, { id: "k", username: "u", ssh: { privateKey: "K" } }] }));
  step("an emptied sign-in is not replaced by another account", st(mk("s", "team", { login: {}, connect: { tool: "ssh", host: "h" }, source: { kind: "personal" } }), {}, "dead#") === "ask");
  const { mergePlan } = await import("/static/pz/signins.js");
  const mi = (id, d) => Object.assign(mk(id, "own", d), { data: im.tidyItem(Object.assign({ type: "login", name: id, notes: "", fields: [] }, d)) });
  const mp = mergePlan([mi("rdp", { login: { urls: [] }, connect: { tool: "rdp", host: "h", port: 0 }, source: { kind: "item", item: "adm", sign: "", vault: "own", name: "adm" } }), mi("adm", { login: { username: "a", password: "p", urls: [] } })]);
  const src = (mp.data.source || (mp.data.logins || []).map((x) => x.source).find(Boolean)), target = src && im.signInData(mp.data, src.sign);
  step("merging a device with its credentials keeps the link", src && src.item === mp.keep.id && target && target.login.password === "p", JSON.stringify(mp.data));
  const hostile = cr.tidyChoices({ list: { a: 1, b: { from: 1 }, "x#": { from: "a#", to: "t", link: "", at: 5 } } });
  step("a damaged list of choices is put right", Object.keys(hostile).join() === "x#");
} catch (e) {
  step("driver", false, e && e.stack || e);
}
await fetch("/drive/result", { method: "POST", body: JSON.stringify(out) });
