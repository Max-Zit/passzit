// Drives the web vault in a second window like a person (see
// TestVaultInBrowser): only clicks and typing, no calls into its modules.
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

try {
  w = window.open("/login", "vault", "width=1200,height=850");
  const f = await until("sign-in form", () => doc().getElementById("f-login"));
  await sleep(500);
  const errors = [];
  const watch = () => { w.addEventListener("error", (e) => errors.push(e.message)); w.addEventListener("unhandledrejection", (e) => errors.push(String(e.reason && e.reason.message || e.reason))); };
  type(f.email, cfg.email);
  type(f.password, cfg.pw);
  f.querySelector("button.primary").click();
  await until("the vault", () => w.location.pathname.startsWith("/vault") && [...doc().querySelectorAll("nav a")].find((a) => a.textContent.includes("Team")));
  watch();
  step("signed in and unlocked", true);

  // another device saves, then this page saves something of its own: the
  // change with the lower revision still arrives
  await label("Details", () => { const e = [...doc().querySelectorAll("#vlist-items li")].find((x) => x.textContent.includes("Mine")); return e; });
  const star = await until("the star", () => [...doc().querySelectorAll("button")].find((b) => shown(b) && b.title === "Favorite" && b.getAttribute("aria-pressed") === "false"));
  await sleep(1500);
  await fetch("/drive/edit?what=own");
  if (doc().body.innerText.includes("Other changed")) throw new Error("the change is there before this page asked");
  star.click();
  await until("the star is on", () => [...doc().querySelectorAll("button")].find((b) => b.title === "Favorite" && b.getAttribute("aria-pressed") === "true"));
  await until("the other device's change", () => doc().body.innerText.includes("Other changed"), 45000);
  step("a change of another device between own saves arrives", true);

  // Team: take bob out and add carol in the same dialog
  [...doc().querySelectorAll("nav a")].find((a) => a.textContent.includes("Team")).click();
  await label("Members and settings");
  const row = await until("bob's row", () => [...top().querySelectorAll("tr")].find((r) => r.textContent.includes("bob@example.com")));
  await label("Remove", () => row);
  await fetch("/drive/edit?what=shared"); // while the question is open
  await press("Remove");
  await until("bob is gone", () => top().tagName === "DIALOG" && top().querySelector("select[aria-label=Person]") && ![...top().querySelectorAll("tr")].some((r) => r.textContent.includes("bob@example.com")));
  step("bob is out, the vault has a new key", doc().body.innerText.includes("the vault has a new key"), doc().body.innerText.match(/[^\n]*new key[^\n]*/));
  const pick = top().querySelector("select[aria-label=Person]");
  type(pick, [...pick.options].find((o) => o.textContent.startsWith("carol@example.com")).value);
  await press("Add");
  await sleep(200);
  await press("Add"); // the question about the fingerprint
  await until("carol's row", () => [...top().querySelectorAll("tr")].find((r) => r.textContent.includes("carol@example.com")));
  step("carol is in", true);
  await label("Close");

  // export with the right and a wrong master password
  await press("Export", "nav a, a");
  const master = await until("export dialog", () => top().querySelector("input[autocomplete=current-password]"));
  const [p1, p2] = top().querySelectorAll("input[autocomplete=new-password]");
  type(master, "wrong-password-1"); type(p1, "Export-Password-1"); type(p2, "Export-Password-1");
  await press("Export");
  await until("wrong password refused", () => top().innerText.includes("The current master password is wrong."));
  type(master, cfg.pw);
  await press("Export");
  await until("exported", () => !doc().querySelector("dialog[open]"));
  step("export", true);
  step("no script errors in the vault", errors.length === 0, errors.join(" | "));

  // emergency access: everything the vault of bob holds, files too
  w.location.href = "/account";
  await until("My account", () => w.location.pathname === "/account" && doc().getElementById("pz-emergency"));
  watch();
  await press("Open the vault");
  const em = await until("bob's vault", () => { const d = top(); return d.tagName === "DIALOG" && d.innerText.includes("Vault of bob@example.com") && d; });
  const txt = em.innerText;
  const missing = ["Router", "Lab", "admin@router", "One-time code", "Bank card", "Ana Holder", "12/2030", "Dr Bob B", "Key of the server", "ssh-ed25519 AAAA", "Inventory", "Linked device", "Router login", "42", "SSH · root@10.0.0.1:22", "manual.txt", "Open the documentation", "damaged): 1"].filter((x) => !txt.includes(x));
  step("emergency access shows every kind", missing.length === 0, "missing: " + missing.join(", "));
  step("secrets stay hidden until shown", !txt.includes("router-secret") && !txt.includes("4111111111111111") && !txt.includes("PRIVATE KEY"));
  await until("the one-time code", () => /\b\d{6} \(\d+ s\)/.test(em.innerText));
  await press("Open the documentation");
  await until("bob's documentation", () => top() !== em && top().innerText.includes("Restart it with the red button."));
  step("the documentation of the vault opens", true);
  top().querySelector("button[aria-label=Close]").click();
  let saved = "";
  const blobURL = w.URL.createObjectURL;
  w.URL.createObjectURL = (b) => { b.text().then((x) => { saved += x; }); return blobURL.call(w.URL, b); };
  await label("Download");
  await until("the file", () => saved === "the manual");
  step("a file of the vault opens", true);

  // inactivity counts on this page too: the keys go, the page loads again
  if (!w.sessionStorage.getItem("pz.keys")) throw new Error("no keys on My account");
  w.localStorage.setItem("pz.active", String(Date.now() - 16 * 60000));
  doc().body.dispatchEvent(new w.MouseEvent("mousedown", { bubbles: true }));
  await until("locked on My account", () => !w.sessionStorage.getItem("pz.keys") && !doc().querySelector("dialog[open]"));
  step("the inactivity lock works outside the vault", true);
  step("no script errors on My account", errors.length === 0, errors.join(" | "));

  // recovery: the last step fails once, the form is back and works
  w.location.href = "/logout-not-needed";
  await sleep(300);
  w.location.href = "/recover";
  const r = await until("recovery form", () => doc().getElementById("f-recover"));
  await sleep(500);
  type(r.email, cfg.email); type(r.recovery, cfg.recovery); type(r.password, "Recovered-Password-1"); type(r.password2, "Recovered-Password-1");
  r.querySelector("button.primary").click();
  await until("the failure and the form", () => doc().body.innerText.includes("in trouble") && shown(r));
  step("a failed last step shows the form again", true);
  r.querySelector("button.primary").click();
  await until("recovered", () => shown(doc().querySelector("section[data-step=recovered]")));
  step("recovered with the same ticket", true);
} catch (e) {
  step("driver", false, e.stack || e.message);
}
await fetch("/drive/result", { method: "POST", body: JSON.stringify(out) });
