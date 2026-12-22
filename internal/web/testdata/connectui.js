// Added to every page of PassZit by TestConnectInBrowser: goes through a
// FullZit connection like a person, only with clicks and typing. It runs
// again on each page and keeps its place in the session storage.
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const report = (name, ok, info) => fetch("/drive/step", { method: "POST", body: JSON.stringify({ name, ok: !!ok, info: String(info === undefined ? "" : info) }) });
const cfg = await (await fetch("/drive.json")).json();
const at = (k) => sessionStorage.getItem("drive-" + k);
const mark = (k) => sessionStorage.setItem("drive-" + k, "1");
const shown = (e) => e.getClientRects().length > 0;
const top = () => [...document.querySelectorAll("dialog[open]")].pop() || document;
async function until(what, fn, ms = 20000) {
  const end = Date.now() + ms;
  for (;;) {
    const v = fn();
    if (v) return v;
    if (Date.now() > end) throw new Error("not seen: " + what + " — page says: " + ((top().body || top()).innerText || "").replace(/\s+/g, " ").slice(0, 700));
    await sleep(80);
  }
}
const button = (text, sel = "button") => until("button " + text, () => [...top().querySelectorAll(sel)].find((b) => shown(b) && !b.disabled && (b.textContent.trim() === text || b.getAttribute("aria-label") === text)));
const type = (i, v) => { i.value = v; i.dispatchEvent(new Event("input", { bubbles: true })); i.dispatchEvent(new Event("change", { bubbles: true })); };
const errors = [];
addEventListener("error", (e) => errors.push(e.message));
addEventListener("unhandledrejection", (e) => errors.push(String(e.reason && e.reason.message || e.reason)));
addEventListener("securitypolicyviolation", (e) => errors.push("CSP " + e.violatedDirective + " " + e.blockedURI));

try {
  if (location.pathname === "/login") {
    if (at("signed-in")) throw new Error("asked to sign in again: " + location.href);
    mark("signed-in");
    const f = await until("sign-in form", () => document.getElementById("f-login"));
    await sleep(500);
    type(f.email, cfg.email); type(f.password, cfg.pw);
    f.querySelector("button.primary").click();
  } else if (location.pathname === "/connect") {
    const form = await until("the form", () => document.querySelector("form[action='/connect']"));
    const code = async () => type(form.code, await (await fetch("/drive/code")).text());
    if (!at("wrong")) {
      mark("wrong");
      await report("the page is there after the sign-in, without the address to approve", form.addr && !document.querySelector("main").innerText.includes(cfg.fullzit));
      type(form.addr, "fullzit.example.org"); await code();
      (await button("Allow")).click();
    } else if (!at("first")) {
      mark("first");
      await report("a wrong address is refused", document.querySelector("main").innerText.includes("This is not the address"));
      type(form.addr, cfg.fullzit); await code();
      form.vaults.click();
      await report("nothing is ticked by itself", form.vaults.checked);
      (await button("Allow")).click();
    } else {
      mark("again");
      const text = document.querySelector("main").innerText;
      await report("again: known, still signed in, with a warning about the vaults", !form.addr && text.includes(cfg.fullzit) && text.includes("with 1 vault(s)") && !form.vaults.checked, text.slice(0, 300));
      await code(); form.vaults.click();
      (await button("Allow")).click();
    }
  } else if (location.pathname === "/vault" && !at("shared")) {
    mark("shared");
    const box = await until("the vaults to share", () => [...top().querySelectorAll("label.check")].find((l) => l.textContent.includes("Devices")));
    await report("the dialog shows the fingerprint", top().innerText.includes(cfg.fingerprint));
    box.querySelector("input").click();
    await until("the question", () => top().innerText.includes("Is it the same?") && top().innerText.includes(cfg.fingerprint));
    (await button("It is the same")).click();
    await until("shared", () => document.body.innerText.includes("may read Devices now"));
    await report("a vault is shared", true);
    (await button("Close")).click();
    // taking a person out gives a new key, which FullZit gets too
    [...document.querySelectorAll("nav a")].find((a) => a.textContent.includes("Devices")).click();
    (await button("Members and settings")).click();
    const row = await until("bob", () => [...top().querySelectorAll("tr")].find((r) => r.textContent.includes("bob@example.com")));
    await report("the vault's settings show FullZit", [...top().querySelectorAll("tr")].some((r) => r.textContent.includes("FullZit " + cfg.fullzit)));
    row.querySelector("button[aria-label=Remove]").click();
    (await button("Remove")).click();
    await until("a new key", () => document.body.innerText.includes("the vault has a new key"));
    await report("a new key with FullZit in the vault", true);
    await report("no script errors in the vault", !errors.length, errors.join(" | "));
    location.href = "/drive/again";
  } else if (location.pathname === "/vault") {
    // after connecting again: the vault is still ticked; take it away
    const box = await until("the shared vault", () => [...top().querySelectorAll("label.check")].find((l) => l.textContent.includes("Devices")));
    await report("after connecting again the vault is still shared", box.querySelector("input").checked);
    await report("FullZit can read it", (await (await fetch("/drive/read")).text()) === "2 secret-1");
    box.querySelector("input").click();
    (await button("Remove")).click();
    await until("taken away", () => document.body.innerText.includes("Removed; the vault has a new key."));
    await report("taken away, with a new key", !box.querySelector("input").checked);
    await report("no script errors in the vault", !errors.length, errors.join(" | "));
    location.href = "/settings/fullzit";
  } else if (location.pathname === "/settings/fullzit" && !at("ended")) {
    mark("ended");
    await report("the settings list the connection", document.querySelector("main .connection").innerText.includes(cfg.fullzit));
    let asked = "";
    window.confirm = (q) => { asked = q; return true; }; // nobody can press OK in a headless browser
    (await button("End")).click();
    await report("the end asks first", asked.includes("End this connection?"), asked);
  } else if (location.pathname === "/settings/fullzit") {
    await report("ended", document.querySelector("main").innerText.includes("The connection has ended.") && document.querySelector("main").innerText.includes("No FullZit is connected."));
    await fetch("/drive/done", { method: "POST" });
  }
  if (errors.length) await report("no script errors on " + location.pathname, false, errors.join(" | "));
} catch (e) {
  await report("driver on " + location.pathname, false, e.stack || e.message);
  await fetch("/drive/done", { method: "POST" });
}
