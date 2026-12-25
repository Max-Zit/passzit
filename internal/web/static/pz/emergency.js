// Emergency access on My account. A user seals the key of the own personal
// vault to a trusted person's public key; the server hands it out only
// after that person asked and the waiting time passed (or the user
// approved). The person then reads that vault here, in the browser — and
// nothing else: shared vaults and the account stay closed to them.
// Grants made before 0.9.11 held the whole account key (v1); the grantor
// changes them to the vault key on this page, after a look at the person.
import * as pz from "./crypto.js";
import { t, api, el, icon, button, toast, confirmBox, copy, loadKeys } from "./common.js";
import { loadKnown, keyCheck, remember } from "./sharing.js";

const aad = (grantor, grantee) => "passzit/emergency/v1|" + grantor.toLowerCase() + "|" + grantee.toLowerCase();
const aadVault = (grantor, grantee, vaultID) => "passzit/emergency/v2|" + grantor.toLowerCase() + "|" + grantee.toLowerCase() + "|" + vaultID;

// personalKey opens the own personal vault key (sent wrapped by the
// account key with the emergency list).
async function personalKey(keys, vault) {
  if (!vault || !vault.id || !vault.wrapped_key) throw new Error(t("Your own vault is not loaded yet. Try again in a moment."));
  return pz.open(keys.accountKey, vault.wrapped_key, pz.AAD.vaultKey(vault.id));
}

// reseal replaces the account key in one old grant with the personal vault
// key. The list of contacts comes from the server, so the user is asked
// each time, with the person and the fingerprint: a contact the user never
// made gets nothing.
async function reseal(e, data, dir, keys, myEmail) {
  if (!(await loadKnown(keys))) throw new Error(t("The list of confirmed keys could not be loaded, so no key is sealed now. Reload the page and try again."));
  const u = dir.find((x) => Number.isInteger(x.id) && x.id === e.grantee_id);
  const k = u ? await keyCheck(u.id, u.public_key, u.email) : null;
  if (!k || k.status !== "same") throw new Error(t("The key of this person is not the one you confirmed. Remove the person and add them again."));
  if (!(await confirmBox(t("%s then has the key of your personal vault only, for the emergency access you gave. Fingerprint of the person's key: %s. Change it?", u.email, k.fp), t("Change to the vault key")))) return;
  const vk = await personalKey(keys, data.vault);
  try {
    const sealed = await pz.sealTo(pz.unb64u(u.public_key), vk, aadVault(myEmail, u.email, data.vault.id));
    await api("PUT", "/api/emergency/" + e.id + "/key", { sealed_key: sealed });
  } finally {
    pz.wipe(vk);
  }
}

// oldGrants tells whether emergency contacts still hold the account key
// (the web vault then points to My account).
export async function oldGrants() {
  return (await api("GET", "/api/emergency")).contacts.some((e) => e.key_kind !== "vault");
}
const fmt = (s) => s ? new Date(s).toLocaleString() : "";

function dialog(title, ...body) {
  const d = el("dialog", { class: "dlg wide" });
  d.append(el("div", { class: "row spread" }, el("h2", { text: title }),
    el("button", { type: "button", class: "iconbtn", "aria-label": t("Close"), onclick: () => d.close() }, icon("x"))), ...body);
  d.addEventListener("close", () => d.remove());
  document.body.append(d);
  d.showModal();
  return d;
}

function status(e) {
  if (!e.requested_at) return t("No request");
  if (e.open) return e.approved_at ? t("Open (approved)") : t("Open (waiting time over)");
  return t("Requested; opens %s", fmt(e.ready_at));
}

export async function initEmergency(box, myEmail) {
  const keys = await loadKeys().catch(() => null);
  const guard = (fn) => async (ev) => {
    const b = ev && ev.currentTarget;
    if (b) b.disabled = true;
    try { await fn(); } catch (e) { toast(e.message, true); } finally { if (b) b.disabled = false; }
  };
  const refresh = async () => {
    let data, dir = [];
    try {
      data = await api("GET", "/api/emergency");
      dir = await api("GET", "/api/directory");
    } catch (e) { box.replaceChildren(el("p", { class: "muted", text: e.message })); return; }
    const out = [];
    // people I trust
    out.push(el("h3", { text: t("People you trust") }));
    if (data.contacts.length) {
      out.push(el("div", { class: "table-wrap" }, el("table", null, el("tbody", null, ...data.contacts.map((e) => el("tr", null,
        el("td", null, el("b", { text: e.grantee }), el("br"), el("small", { class: "muted", text: t("Waiting time: %d days", e.wait_days) }),
          e.key_kind !== "vault" ? el("div", { class: "small warn" }, keys
            ? t("This person still holds a copy of your whole account key (set up before version 0.9.11). Change it to the key of your personal vault only.")
            : t("This person still holds a copy of your whole account key (set up before version 0.9.11). Unlock the vault and open this page to change it to your personal vault only."), " ",
            keys ? button(t("Change to the vault key"), { class: "secondary sm", onclick: guard(async () => { await reseal(e, data, dir, keys, myEmail); await refresh(); }) }) : null) : null),
        el("td", { text: status(e) }),
        el("td", { class: "actions nowrap" },
          e.requested_at && !e.open ? button(t("Approve now"), { class: "secondary sm", onclick: guard(async () => {
            if (!(await confirmBox(t("Open your vault to %s now?", e.grantee), t("Approve now"), true))) return;
            await api("POST", "/api/emergency/" + e.id + "/approve"); await refresh();
          }) }) : null,
          e.requested_at ? button(t("Reject"), { class: "ghost sm", onclick: guard(async () => { await api("POST", "/api/emergency/" + e.id + "/reject"); await refresh(); }) }) : null,
          button("", { class: "ghost sm", icon: "trash", aria: t("Remove"), title: t("Remove"), onclick: guard(async () => {
            if (!(await confirmBox(t("Remove %s as emergency contact?", e.grantee), t("Remove"), true))) return;
            await api("DELETE", "/api/emergency/" + e.id); await refresh();
          }) }))))))));
    } else {
      out.push(el("p", { class: "small muted", text: t("Nobody yet.") }));
    }
    if (keys) {
      const have = new Set(data.contacts.map((e) => e.grantee_id));
      const pick = el("select", { "aria-label": t("Person") }, el("option", { value: "" }, t("Choose a person…")),
        ...dir.filter((u) => u.email !== myEmail && !have.has(u.id)).map((u) => el("option", { value: u.id }, u.email)));
      const wait = el("input", { type: "number", min: 0, max: 90, value: 7, class: "narrow", "aria-label": t("Waiting time (days)") });
      out.push(el("div", { class: "row wrap" }, pick, el("label", { class: "row" }, t("Waiting time (days)"), wait),
        button(t("Add"), { class: "primary sm", icon: "plus", onclick: guard(async () => {
          const u = dir.find((x) => String(x.id) === pick.value);
          if (!u) return;
          // the personal vault key goes to this key: checked like the keys of vault members
          if (!(await loadKnown(keys))) throw new Error(t("The list of confirmed keys could not be loaded, so no key is sealed now. Reload the page and try again."));
          if (!Number.isInteger(u.id)) return;
          const k = await keyCheck(u.id, u.public_key, u.email);
          const q = k.status === "changed"
            ? t("Warning: the key of %s is not the one you confirmed before. Fingerprint now: %s. Add the person anyway?", u.email, k.fp)
            : t("%s can ask for access to your personal vault; after %d days without your answer it opens. Fingerprint of the person's key: %s. Add?", u.email, +wait.value, k.fp);
          if (!(await confirmBox(q, t("Add"), k.status === "changed"))) return;
          const vk = await personalKey(keys, data.vault);
          let sealed;
          try { sealed = await pz.sealTo(pz.unb64u(u.public_key), vk, aadVault(myEmail, u.email, data.vault.id)); } finally { pz.wipe(vk); }
          await api("POST", "/api/emergency", { grantee_id: u.id, sealed_key: sealed, wait_days: +wait.value, key_kind: "vault" });
          await remember(u.id, u.email, k.fp, keys);
          toast(t("Added.")); await refresh();
        }) })));
    } else {
      out.push(el("p", { class: "small muted", text: t("Unlock the vault to add a person.") }));
    }
    // people who trust me
    out.push(el("h3", { text: t("People who trust you") }));
    if (data.grants.length) {
      out.push(el("div", { class: "table-wrap" }, el("table", null, el("tbody", null, ...data.grants.map((e) => el("tr", null,
        el("td", null, el("b", { text: e.grantor }), el("br"), el("small", { class: "muted", text: t("Waiting time: %d days", e.wait_days) })),
        el("td", { text: status(e) }),
        el("td", { class: "actions nowrap" },
          !e.requested_at ? button(t("Request access"), { class: "secondary sm", onclick: guard(async () => {
            if (!(await confirmBox(t("Ask for access to the vault of %s? The person sees the request and can reject it within %d days.", e.grantor, e.wait_days), t("Request access"), true))) return;
            await api("POST", "/api/emergency/" + e.id + "/request"); await refresh();
          }) }) : null,
          e.open ? button(t("Open the vault"), { class: "primary sm", icon: "lock", onclick: guard(() => openGranted(e, keys, myEmail)) }) : null,
          button("", { class: "ghost sm", icon: "trash", aria: t("Remove"), title: t("Remove"), onclick: guard(async () => {
            if (!(await confirmBox(t("Stop being the emergency contact of %s?", e.grantor), t("Remove"), true))) return;
            await api("DELETE", "/api/emergency/" + e.id); await refresh();
          }) }))))))));
    } else {
      out.push(el("p", { class: "small muted", text: t("Nobody yet.") }));
    }
    box.replaceChildren(...out);
  };
  await refresh();
}

async function openGranted(e, keys, myEmail) {
  if (!keys) throw new Error(t("Unlock the vault first."));
  const v = await api("GET", "/api/emergency/" + e.id + "/vault");
  let vaultKey;
  if (v.key_kind === "vault") {
    vaultKey = await pz.openSealed(keys.privateKey, keys.publicKey, v.sealed_key, aadVault(v.grantor, myEmail, v.vault_id));
  } else {
    // a grant from before 0.9.11, not sealed again yet: the account key
    // opens the vault key (and only that is used here)
    const accountKey = await pz.openSealed(keys.privateKey, keys.publicKey, v.sealed_key, aad(v.grantor, myEmail));
    try { vaultKey = await pz.open(accountKey, v.wrapped_key, pz.AAD.vaultKey(v.vault_id)); } finally { pz.wipe(accountKey); }
  }
  const rows = [];
  for (const it of v.items) {
    let d = null;
    try { d = await pz.openJSON(vaultKey, it.data, pz.AAD.item(v.vault_id, it.id)); } catch (x) { /* damaged */ }
    if (!d) continue;
    const fields = [];
    const add = (label, value, secret) => {
      if (!value) return;
      const shown = el("code", { class: "mono", text: secret ? "••••••••" : value });
      fields.push(el("div", { class: "row" }, el("small", { class: "muted", text: label + ":" }), shown,
        secret ? button("", { class: "ghost sm", icon: "eye", aria: t("Show"), onclick: () => { shown.textContent = shown.textContent === "••••••••" ? value : "••••••••"; } }) : null,
        button("", { class: "ghost sm", icon: "copy", aria: t("Copy"), onclick: () => copy(value, secret) })));
    };
    if (d.login) {
      add(t("User name"), d.login.username, false);
      add(t("Password"), d.login.password, true);
      for (const u of d.login.urls || []) add(t("Website"), u, false);
    }
    if (d.notes) add(t("Notes"), d.notes, true);
    rows.push(el("li", null, el("b", { text: d.name || "?" }), ...fields));
  }
  dialog(t("Vault of %s", v.grantor),
    el("p", { class: "small muted", text: t("Read only. Copy what you need; the access is in the audit log.") }),
    rows.length ? el("ul", { class: "elist" }, ...rows) : el("p", { class: "muted", text: t("The vault is empty.") }));
}
