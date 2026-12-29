// The second factors of the account (My account → Two-factor sign-in): add,
// name and remove authenticator apps, add and remove security keys. Adding and
// removing ask for the master password and a factor the account has already;
// so does the recovery key (account.js).
import { api, t, el, button, icon, showError, nextFrame, myAccount, authFor, loadTexts } from "./common.js";
import { qrSVG } from "./qr.js";
import { keysSupported, askKey, registerKey } from "./keys.js";

await loadTexts();
for (const x of document.querySelectorAll("[data-art]")) x.replaceWith(icon(x.dataset.art));
const add = document.getElementById("app-add");
const { totp, keys } = document.getElementById("2fa").dataset; // totp: "" without an app (single sign-on)
const hasKeys = keys !== "0", addKey = document.getElementById("key-add");
const apps = document.querySelectorAll("[data-app-remove]");

// box is a dialog with a form; work runs on its button.
function box(title, ...parts) {
  const err = el("div", { class: "flash err", role: "alert", hidden: true });
  const form = el("form", { class: "stack" }, ...parts);
  const d = el("dialog", { class: "dlg" }, el("h2", { text: title }), err, form);
  d.addEventListener("close", () => d.remove());
  form.addEventListener("submit", (ev) => ev.preventDefault());
  // what runs is not cancelled half-way: Escape waits like the buttons
  let busy = false;
  d.addEventListener("cancel", (ev) => { if (busy) ev.preventDefault(); });
  document.body.append(d);
  d.showModal();
  const run = async (work) => {
    showError(err, "");
    const all = [...form.querySelectorAll("button")];
    busy = true;
    for (const b of all) b.disabled = true;
    await nextFrame();
    if (!d.open) return;
    try { await work(); } catch (e) { showError(err, e.message); } finally { busy = false; for (const b of all) b.disabled = false; }
  };
  return { d, form, run };
}

const cancel = () => button(t("Cancel"), { class: "ghost", onclick: (ev) => ev.currentTarget.closest("dialog").close() });

// prove asks for the master password and an existing second factor and gives
// them to send, which makes the change. more: further fields before them.
export function prove(title, text, yes, danger, send, more) {
  const pw = el("input", { name: "password", type: "password", required: true, autocomplete: "current-password" });
  const code = el("input", { name: "code", autocomplete: "one-time-code", spellcheck: "false", class: "code", maxlength: 40 });
  const useKey = totp && hasKeys && keysSupported() ? button(t("Use a security key"), { class: "secondary", icon: "a-usb" }) : null;
  const { d, form, run } = box(title, el("p", { class: "muted", text }), more || null,
    el("label", null, t("Master password"), pw),
    totp ? el("label", null, t("Code from the authenticator app or a recovery code"), code) : null,
    el("div", { class: "row end" }, cancel(), useKey, button(yes, { type: "submit", class: danger ? "danger" : "primary" })));
  const go = (withKey) => run(async () => {
    if (!pw.value) { pw.focus(); throw new Error(t("Enter your master password.")); }
    if (totp && !withKey && !code.value.trim()) { code.focus(); throw new Error(t("Enter a code from one of your authenticator apps.")); }
    const proof = { current_auth: await authFor(await myAccount(), pw.value) };
    if (withKey) {
      try { proof.key = await askKey("/api/account/apps/key"); } catch (e) {
        if (e.name === "NotAllowedError" || e.name === "AbortError") throw new Error(t("The security key did not answer, or the request was cancelled."));
        throw e;
      }
    } else if (totp) proof.code = code.value.trim();
    try { await send(proof, d, pw.value); } catch (e) { code.value = ""; throw e; }
  });
  form.addEventListener("submit", () => go(false));
  if (useKey) useKey.addEventListener("click", () => go(true));
  (more ? more.querySelector("input") : pw).focus();
}

function done() { location.hash = "2fa"; location.reload(); }

// finish shows the key of the new app and takes its first code.
function finish(o) {
  const name = el("input", { name: "name", maxlength: 60, placeholder: t("e.g. Tablet at home"), autocomplete: "off" });
  const code = el("input", { name: "code", required: true, inputmode: "numeric", autocomplete: "one-time-code", maxlength: 7, class: "code" });
  const { form, run } = box(t("Add an authenticator app"),
    el("p", { class: "muted", text: t("Scan this code with the authenticator app of the other device, then enter the code it shows.") }),
    el("div", { class: "enroll" }, o.qr ? qrSVG(o.qr.Size, o.qr.Cells) : null,
      el("div", null, el("p", { class: "small muted", text: t("Or enter this key by hand:") }), el("p", null, el("code", { class: "secret", text: o.secret.replace(/(.{4})/g, "$1 ").trim() })))),
    el("label", null, t("Code from the app"), code),
    el("label", null, t("Name of the device"), name),
    el("div", { class: "row end" }, cancel(), button(t("Add"), { type: "submit", class: "primary" })));
  form.addEventListener("submit", () => run(async () => {
    await api("POST", "/api/account/apps", { name: name.value.trim(), code: code.value.trim() });
    done();
  }));
  code.focus();
}

if (add) {
  add.hidden = false;
  add.addEventListener("click", () => prove(t("Add an authenticator app"), t("First confirm that it is you."), t("Next"), false, async (proof, d) => {
    const o = await api("POST", "/api/account/apps/start", proof);
    d.close();
    finish(o);
  }));
}

for (const b of apps) {
  // (the only app stays: without one nobody could sign in)
  if (apps.length < 2) continue;
  b.hidden = false;
  b.addEventListener("click", () => prove(t("Remove an authenticator app"), t("The codes of %s will no longer work for your PassZit account.", b.dataset.name), t("Remove"), true, async (proof) => {
    await api("POST", "/api/account/apps/" + b.dataset.appRemove + "/remove", proof);
    done();
  }));
}

if (totp && keysSupported()) {
  addKey.hidden = Number(keys) >= 10;
  addKey.addEventListener("click", () => {
    const name = el("input", { name: "name", maxlength: 60, autocomplete: "off", placeholder: t("Name, e.g. YubiKey") });
    prove(t("Add a security key"), t("A security key (YubiKey, Titan …) or a passkey of this device (Windows Hello, Touch ID, Android) can replace the code of the authenticator app at sign-in. The authenticator app stays as a fallback."),
      t("Next"), false, async (proof) => {
        try { await registerKey(name.value.trim(), proof); } catch (e) {
          if (e.name === "NotAllowedError" || e.name === "AbortError") throw new Error(t("The security key did not answer, or the request was cancelled."));
          if (e.name === "InvalidStateError") throw new Error(t("This security key is registered already."));
          throw e;
        }
        done();
      }, el("label", null, t("Name"), name));
  });
} else if (totp) document.getElementById("key-unsupported").hidden = false;

for (const b of document.querySelectorAll("[data-key-remove]")) {
  b.hidden = false;
  b.addEventListener("click", () => prove(t("Remove the security key %s?", b.dataset.name), t("First confirm that it is you."), t("Remove"), true, async (proof) => {
    await api("POST", "/api/account/keys/remove", Object.assign({ id: b.dataset.keyRemove }, proof));
    done();
  }));
}

for (const b of document.querySelectorAll("[data-app-rename]")) {
  b.hidden = false;
  b.addEventListener("click", () => {
    const name = el("input", { name: "name", maxlength: 60, value: b.dataset.name, autocomplete: "off", placeholder: t("Authenticator app") });
    const { form } = box(t("Rename"), el("label", null, t("Name of the device"), name),
      el("div", { class: "row end" }, cancel(), button(t("Save"), { type: "button", class: "primary", onclick: () => form.submit() })));
    form.method = "post";
    form.action = "/account/apps/" + b.dataset.appRename + "/rename";
    form.addEventListener("submit", () => form.submit());
    name.select();
  });
}
