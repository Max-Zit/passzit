// Emergency access on My account. A user seals the key of the own personal
// vault to a trusted person's public key; the server hands it out only
// after that person asked and the waiting time passed (or the user
// approved). The person then reads that vault here, in the browser — and
// nothing else: shared vaults and the account stay closed to them.
// Grants made before 0.9.11 held the whole account key (v1); the grantor
// changes them to the vault key on this page, after a look at the person.
import * as pz from "./crypto.js";
import { t, api, el, icon, button, toast, confirmBox, copy, loadKeys, isFileID, safeFileType } from "./common.js";
import { tidyItem, signIns, hasKey } from "./item.js";
import { sourceText } from "./credui.js";
import { docPage, getFile } from "./docs.js";
import { parse as totpParse, code as totpCode } from "./totp.js";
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
          const days = Math.trunc(+wait.value);
          const u = dir.find((x) => String(x.id) === pick.value);
          if (!u) return;
          // the personal vault key goes to this key: checked like the keys of vault members
          if (!(await loadKnown(keys))) throw new Error(t("The list of confirmed keys could not be loaded, so no key is sealed now. Reload the page and try again."));
          if (!Number.isInteger(u.id)) return;
          const k = await keyCheck(u.id, u.public_key, u.email);
          const q = k.status === "changed"
            ? t("Warning: the key of %s is not the one you confirmed before. Fingerprint now: %s. Add the person anyway?", u.email, k.fp)
            : t("%s can ask for access to your personal vault; after %d days without your answer it opens. Fingerprint of the person's key: %s. Add?", u.email, days, k.fp);
          // (only on My account: the vault page has no such dialog)
          const { prove } = await import("./factors.js");
          prove(t("Add an emergency contact"), q, t("Add"), k.status === "changed", async (proof, d) => {
            const vk = await personalKey(keys, data.vault);
            let sealed;
            try { sealed = await pz.sealTo(pz.unb64u(u.public_key), vk, aadVault(myEmail, u.email, data.vault.id)); } finally { pz.wipe(vk); }
            await api("POST", "/api/emergency", Object.assign({ grantee_id: u.id, sealed_key: sealed, wait_days: days, key_kind: "vault" }, proof));
            d.close();
            await remember(u.id, u.email, k.fp, keys);
            toast(t("Added.")); await refresh();
          });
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
  const items = [];
  let damaged = 0;
  for (const it of v.items) {
    let d = null;
    try { d = tidyItem(await pz.openJSON(vaultKey, it.data, pz.AAD.item(v.vault_id, it.id))); } catch (x) { /* damaged */ }
    if (d) items.push({ id: it.id, d }); else damaged++;
  }
  pz.wipe(vaultKey);
  const folders = new Map(items.filter((x) => x.d.type === "folder").map((x) => [x.id, x.d]));
  const path = (d) => {
    const names = [];
    for (let id = d.parent, n = 0; id && folders.has(id) && n < 20; n++) { names.unshift(folders.get(id).name || "?"); id = folders.get(id).parent; }
    return names.join(" / ");
  };
  const from = "/api/emergency/" + e.id + "/files/";
  const rows = items.filter((x) => x.d.type !== "folder").sort((a, b) => (a.d.name || "").localeCompare(b.d.name || "", undefined, { sensitivity: "base" })).map(({ d }) => {
    const where = path(d);
    return el("li", null, el("b", { text: d.name || "?" }), where ? el("small", { class: "muted", text: " · " + where }) : null, ...grantedRows(d, from));
  });
  dialog(t("Vault of %s", v.grantor),
    el("p", { class: "small muted", text: t("Read only. Copy what you need; the access is in the audit log.") }),
    damaged ? el("div", { class: "flash warn" }, icon("alert"), el("span", { text: t("Items that could not be opened (damaged): %d", damaged) })) : null,
    rows.length ? el("ul", { class: "elist" }, ...rows) : el("p", { class: "muted", text: t("The vault is empty.") }));
}

// grantedRows shows everything an item of the opened vault holds.
function grantedRows(d, from) {
  const HIDDEN = "••••••••";
  const out = [];
  const add = (label, value, secret) => {
    if (!value) return;
    const shown = el("code", { class: "mono", text: secret ? HIDDEN : value });
    let open = !secret;
    out.push(el("div", { class: "row" }, el("small", { class: "muted", text: label + ":" }), shown,
      secret ? button("", { class: "ghost sm", icon: "eye", aria: t("Show"), title: t("Show"), onclick: () => { open = !open; shown.textContent = open ? value : HIDDEN; } }) : null,
      button("", { class: "ghost sm", icon: "copy", aria: t("Copy"), title: t("Copy"), onclick: () => copy(value, !!secret) })));
  };
  const act = (fn) => async (ev) => {
    const b = ev.currentTarget;
    b.disabled = true;
    try { await fn(); } catch (x) { toast(x.message || t("This file is damaged."), true); } finally { b.disabled = false; }
  };
  const connection = (c) => {
    if (c && c.tool) add(t("Remote connection"), c.tool.toUpperCase() + " · " + (c.user ? c.user + "@" : "") + (c.host || "") + (c.port ? ":" + c.port : ""));
  };
  const sshRows = (k) => {
    add(t("Public key"), k.publicKey);
    add(t("Fingerprint"), k.fingerprint);
    add(t("Private key"), k.privateKey, true);
    add(t("Passphrase of the key"), k.passphrase, true);
  };
  if (d.type === "login") {
    const signs = signIns(d);
    for (const s of signs) {
      const l = s.data.login || {}, c = s.data.connect;
      if (signs.length > 1) out.push(el("h4", { text: s.data.label || l.username || (c && c.host) || t("(no user name)") }));
      add(t("Credentials"), sourceText(s.data));
      add(t("User name"), l.username);
      add(t("Password"), l.password, true);
      for (const u of l.urls || []) add(t("Website"), u);
      if (l.totp) out.push(codeRow(l.totp));
      if (hasKey(s.data)) sshRows(s.data.ssh);
      connection(c);
    }
  }
  if (d.type === "card" && d.card) {
    const c = d.card;
    add(t("Cardholder"), c.holder);
    add(t("Card number"), c.number, true);
    if (c.expMonth || c.expYear) add(t("Valid until"), (c.expMonth || "??") + "/" + (c.expYear || "????"));
    add(t("Security code"), c.code, true);
  }
  if (d.type === "identity" && d.identity) {
    const p = d.identity;
    add(t("Name"), [p.title, p.first, p.middle, p.last].filter(Boolean).join(" "));
    add(t("Company"), p.company);
    add(t("E-mail address"), p.email);
    add(t("Phone"), p.phone);
    add(t("User name"), p.username);
    add(t("Address"), [p.address1, p.address2, [p.postal, p.city].filter(Boolean).join(" "), p.state, p.country].filter(Boolean).join(", "));
  }
  if (d.type === "sshkey" && d.ssh) sshRows(d.ssh);
  for (const f of d.fields || []) add(f.name || t("Field"), f.value, f.hidden);
  if (d.passkey) add(t("Passkey"), [d.passkey.userName, d.passkey.rpId].filter(Boolean).join(" · "));
  if (d.type !== "login") connection(d.connect);
  add(t("Notes"), d.notes, true);
  if (d.doc) {
    out.push(el("div", { class: "row" }, el("small", { class: "muted", text: t("Documentation") + ":" }),
      button(t("Open the documentation"), { class: "ghost sm", icon: "note", onclick: act(async () => { dialog(t("Documentation: %s", d.name || ""), await docPage(d, from)); }) })));
  }
  for (const f of (d.attachments || []).filter((x) => !x.doc)) {
    out.push(el("div", { class: "row" }, icon("paperclip"), el("span", { class: "fname", text: f.name }), isFileID(f.id)
      ? button("", { class: "ghost sm", icon: "download", aria: t("Download"), title: t("Download"), onclick: act(async () => {
        const url = URL.createObjectURL(new Blob([await getFile(f, from)], { type: safeFileType(f.type) }));
        const a = el("a", { href: url, download: f.name });
        document.body.append(a);
        a.click();
        a.remove();
        setTimeout(() => URL.revokeObjectURL(url), 10000);
      }) }) : el("small", { class: "muted", text: t("This file is damaged.") })));
  }
  return out;
}

// codeRow shows the one-time code of now, as long as the dialog is open.
function codeRow(secret) {
  let cfg = null;
  try { cfg = totpParse(secret); } catch (x) { /* shown as invalid */ }
  const v = el("code", { class: "mono", text: cfg ? "······" : t("Invalid authenticator key") });
  const row = el("div", { class: "row" }, el("small", { class: "muted", text: t("One-time code") + ":" }), v,
    cfg ? button("", { class: "ghost sm", icon: "copy", aria: t("Copy"), title: t("Copy"), onclick: async () => copy((await totpCode(cfg)).value, false) }) : null);
  if (cfg) {
    const show = async () => { const c = await totpCode(cfg); v.textContent = c.value + " (" + c.remaining + " s)"; };
    show();
    let was = false;
    const timer = setInterval(() => {
      if (row.isConnected) { was = true; show(); } else if (was) clearInterval(timer);
    }, 1000);
  }
  return row;
}
