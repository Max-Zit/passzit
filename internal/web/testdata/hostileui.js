// Drives the web vault in a second window like a person, while items hold what
// another member wrote and the server answers what it should not (see
// TestHostileContentInBrowser).
const out = { steps: [] };
const step = (name, ok, info) => { out.steps.push({ name, ok: !!ok, info: info === undefined ? "" : String(info) }); fetch("/drive/step?s=" + encodeURIComponent((ok ? "ok " : "FAIL ") + name + " " + (info || ""))); };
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
const label = async (text, root) => (await until("button " + text, () => [...((root ? root() : top()) || doc().createElement("i")).querySelectorAll("button")].find((b) => shown(b) && b.getAttribute("aria-label") === text))).click();
const type = (input, v) => { input.value = v; input.dispatchEvent(new w.Event("input", { bubbles: true })); input.dispatchEvent(new w.Event("change", { bubbles: true })); };

const mode = (m) => fetch("/drive/mode?m=" + m);
const writes = async () => (await fetch("/drive/writes")).json();
const page = () => doc().body.innerText;
const open = async (vault) => { (await until("vault " + vault, () => [...doc().querySelectorAll("nav a")].find((a) => a.textContent.includes(vault)))).click(); await sleep(300); };
const row = (name) => [...doc().querySelectorAll("#vlist-items li")].find((x) => x.textContent.includes(name));
const signIn = async () => {
  const f = await until("sign-in form", () => doc().getElementById("f-login"));
  await sleep(500);
  type(f.email, cfg.email); type(f.password, cfg.pw);
  f.querySelector("button.primary").click();
  await until("the vault", () => w.location.pathname.startsWith("/vault") && [...doc().querySelectorAll("nav a")].find((a) => a.textContent.includes("Team")));
};
const step1 = async (name, fn) => { try { await fn(); } catch (e) { step(name, false, e.message); return; } if (!out.steps.some((s) => s.name === name)) step(name, true); };
const same = (name, ok, info) => { if (!ok) throw new Error(info || name); };

try {
  w = window.open("/login", "vault", "width=1200,height=850");
  await signIn();
  const errors = [];
  w.addEventListener("error", (e) => errors.push(e.message));
  w.addEventListener("unhandledrejection", (e) => errors.push(String(e.reason && e.reason.message || e.reason)));

  await step1("items with nonsense inside do not stop the list", async () => {
    await open("Team");
    await until("all three", () => row("Planted") && row("Second") && row("7"));
    await label("Details", () => row("7"));
    await until("the odd item", () => page().includes("Edit"));
  });
  await step1("a planted file is shown as damaged and removing it removes nothing else", async () => {
    await open("Team");
    await label("Details", () => row("Planted"));
    await until("damaged", () => page().includes("This file is damaged."));
    await mode("");
    const li = await until("the file", () => [...doc().querySelectorAll("ul.vfiles li")].find((x) => x.textContent.includes("invoice.pdf")));
    li.querySelector("button[aria-label=Remove]").click();
    await press("Remove");
    await until("it is gone", () => !page().includes("invoice.pdf"));
    const l = await writes();
    same("", !l.some((x) => x.startsWith("DELETE")), "sent " + l.filter((x) => x.startsWith("DELETE")).join(" "));
  });
  await step1("saving the documentation removes no vault", async () => {
    await mode("");
    await press("Write documentation");
    const ed = await until("the editor", () => doc().querySelector(".docedit"));
    ed.focus();
    ed.textContent = "How to restart it";
    await press("Save");
    await until("saved", () => top().tagName === "DIALOG" && !doc().querySelector(".docedit") && top().innerText.includes("How to restart it"));
    const l = await writes();
    same("", !l.some((x) => x.startsWith("DELETE")), "sent " + l.filter((x) => x.startsWith("DELETE")).join(" "));
    await label("Close");
  });
  await step1("a save without an answer keeps the attached file", async () => {
    await open("My vault");
    await label("Details", () => row("Mine"));
    const input = await until("the file input", () => doc().querySelector("input[type=file][multiple]"));
    await mode("lost");
    const dt = new w.DataTransfer();
    dt.items.add(new w.File(["hello"], "notes.txt", { type: "text/plain" }));
    input.files = dt.files;
    input.dispatchEvent(new w.Event("change", { bubbles: true }));
    await until("the file in the item", () => page().includes("notes.txt"));
    await mode("");
  });
  const star = () => [...doc().querySelectorAll("button")].find((b) => shown(b) && b.title === "Favorite");
  await step1("the own vault does not become a shared one", async () => {
    await open("My vault");
    await label("Details", () => row("Mine"));
    await until("star", star);
    await mode("personal");
    for (let i = 0; i < 45 && !(await writes()).some((x) => x.startsWith("SYNC")); i++) await sleep(1000); // the page asks for news every 30 seconds
    await sleep(1000);
    same("", (await writes()).some((x) => x.startsWith("SYNC")), "the page did not ask");
    const s = star();
    same("", s || page().includes("cannot be opened") || page().includes("cannot be decrypted"), "neither the item nor a message: " + page().slice(0, 600));
    if (s) { s.click(); await sleep(1500); }
    const l = await writes();
    same("", !l.some((x) => x.startsWith("PUT /api/items/")), "saved while the vault had another key");
    step("  what the page asked", true, l.join(" ").slice(0, 200));
    await mode("");
    w.location.reload();
    await until("unlocked again or the vault", () => doc().getElementById("f-login") || doc().querySelector("input[type=password]") || row("Mine") || [...doc().querySelectorAll("nav a")].find((a) => a.textContent.includes("Team")));
  });
  await step1("the vault is whole after the server tells the truth again", async () => {
    const p = [...doc().querySelectorAll("input[type=password]")].find(shown);
    if (p) { type(p, cfg.pw); p.form.querySelector("button.primary, button").click(); }
    await open("My vault");
    await until("Mine", () => row("Mine"));
    await open("Team");
    await until("Planted", () => row("Planted"));
  });
  await step1("a shared vault with another key under the same version stays closed", async () => {
    await mode("older");
    await label("Members and settings");
    await label("Close");
    w.location.reload();
    await sleep(1500);
    const p = [...doc().querySelectorAll("input[type=password]")].find(shown);
    if (p) { type(p, cfg.pw); p.form.querySelector("button.primary, button").click(); }
    await until("the navigation", () => [...doc().querySelectorAll("nav a")].find((a) => a.textContent.includes("Team")));
    const all = [...doc().querySelectorAll("nav a")];
    const v = all.find((a) => a.textContent.includes("Victim") || a.textContent.includes("Shared vault"));
    v.click();
    await until("the warning", () => page().includes("came back with an earlier key"));
    await mode("");
  });
  await step1("one person with two keys gets no vault key, the own vault goes to nobody", async () => {
    await mode("twice");
    w.location.reload();
    await sleep(1500);
    const p = [...doc().querySelectorAll("input[type=password]")].find(shown);
    if (p) { type(p, cfg.pw); p.form.querySelector("button.primary, button").click(); }
    await open("Team");
    await sleep(4000);
    const q = [...doc().querySelectorAll("dialog[open] button")].find((b) => b.textContent.trim() === "Continue");
    if (q) { q.click(); await sleep(1500); }
    const l = await writes();
    same("", !l.some((x) => x.startsWith("PUT /api/vaults/")), "sealed: " + l.filter((x) => x.startsWith("PUT /api/vaults/")).map((x) => x.slice(0, 80)).join(" "));
    await mode("");
  });
  await step1("no new key while the server still lists the one who was removed", async () => {
    await open("Team");
    await mode("still");
    await label("Members and settings");
    const r = await until("bob", () => [...top().querySelectorAll("tr")].find((x) => x.textContent.includes("bob@example.com")));
    await label("Remove", () => r);
    await press("Remove");
    await until("told", () => page().includes("still lists the one who was removed"));
    const l = await writes();
    same("", !l.some((x) => x.includes("/rotate")), "a new key was made");
    await mode("");
  });
  step("no script errors", errors.length === 0, errors.join(" | "));
} catch (e) {
  step("driver", false, e.stack || e.message);
}
await fetch("/drive/result", { method: "POST", body: JSON.stringify(out) });
