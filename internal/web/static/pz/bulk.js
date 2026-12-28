// Several items at once: the bar above the list, moving to the trash,
// restoring, deleting for good, changing a few things in all of them, and
// the clean-up of a vault after an import. Each item is one request of its
// own, so a run that stops in the middle says how far it came and goes on.
import { t, el, icon, button, toast, unsure } from "./common.js";
import { signIns, signInData, withSignIn, hasKey } from "./item.js";
import { sourceOf } from "./creds.js";
import { sourceControls, linkedBy } from "./credui.js";
import { mergeDialog, newPassword } from "./signins.js";
import { canEditVault, vaultLabel } from "./sharing.js";
import { canMove, marks, clearMarks, moveDialog, pick, isPicking, popMenu } from "./arrange.js";

let C = null; // S, render, sync, saveItem, itemOp, itemName, avatar, vaultFolders, folderPath, folderOf, isFolder, canEditItem, useOnly, exportItems, hostOf
export function initBulk(ctx) { C = ctx; }

const item = (id) => C.S.items.get(id);
const SHOW = 6;
const FEW = 5; // so many are likely one device: merging gets its own button

// names lists the first items of a question.
function names(ids) {
  return el("ul", { class: "vmove-list" }, ...ids.slice(0, SHOW).map((id) => el("li", null, C.avatar(item(id), ""), el("span", { text: C.itemName(item(id)) }))),
    ids.length > SHOW ? el("li", { class: "muted", text: t("and %d more", ids.length - SHOW) }) : null);
}

// bulkBar fills the bar: all is the box for everything shown, shown how many
// items the list shows, away how many of the marked ones it does not.
export function bulkBar(bar, all, ids, shown, away) {
  const trash = C.S.view === "trash";
  const edit = ids.filter((id) => (trash ? C.canEditItem(item(id)) : canMove(item(id))));
  // (an item that cannot be decrypted can still be thrown away)
  const drop = ids.filter((id) => C.canEditItem(item(id)));
  const merge = !trash && ids.length > 1 && ids.every((id) => canMove(item(id)) && ["login", "sshkey"].includes(item(id).data.type));
  const send = !trash && !C.S.acct.no_export && ids.some((id) => item(id).data && !C.useOnly(item(id)));
  const more = [
    ...(!trash && edit.length ? [{ icon: "star", text: t("Add to the favorites"), onclick: () => favorites(edit, true) }, { icon: "star", text: t("Take out of the favorites"), onclick: () => favorites(edit, false) }] : []),
    ...(merge && ids.length > FEW ? [{ icon: "layers", text: t("Merge into one item"), onclick: () => mergeDialog(marks()) }] : []),
    ...(send ? [{ icon: "download", text: t("Export the selected items"), onclick: () => C.exportItems(marks()) }] : [])];
  const dots = more.length && ids.length ? button("", { class: "secondary sm", icon: "more", aria: t("More"), title: t("More"), onclick: () => popMenu(dots, t("%d selected", ids.length), more) }) : null;
  if (dots) dots.setAttribute("aria-haspopup", "menu");
  const count = isPicking() ? t("%d of %d selected", ids.length - away, shown) : t("%d selected", ids.length), hidden = away ? " " + t("+ %d not shown here", away) : "";
  bar.replaceChildren(...[isPicking() ? all : null,
    el("b", null, count, hidden ? el("small", { text: hidden }) : null),
    trash && drop.length ? button(t("Restore"), { class: "secondary sm", icon: "restore", onclick: () => restore(drop) }) : null,
    trash && drop.length ? button(t("Delete forever"), { class: "danger sm", icon: "trash", onclick: () => purge(drop) }) : null,
    !trash && edit.length ? button(t("Move to…"), { class: "secondary sm", icon: "move", onclick: () => moveDialog({ items: marks() }) }) : null,
    !trash && edit.length ? button(t("Edit…"), { class: "secondary sm", icon: "edit", onclick: () => editDialog(edit) }) : null,
    merge && ids.length <= FEW ? button(t("Merge into one item"), { class: "secondary sm", icon: "layers", onclick: () => mergeDialog(marks()) }) : null,
    !trash && drop.length ? button(t("Delete"), { class: "danger sm", icon: "trash", onclick: () => trashThem(drop) }) : null,
    dots,
    isPicking() ? button(t("Done"), { class: "ghost sm", icon: "x", onclick: () => pick(false) }) : button(t("Clear the selection"), { class: "ghost sm", icon: "x", onclick: clearMarks })].filter(Boolean));
  return ids.length ? count + hidden : "";
}

// run asks in a dialog, then does step(item) for each id; ids that are gone
// meanwhile are left out. An item the server refuses does not stop the
// others: it is named at the end. Without an answer the run stops, and "Try
// again" first looks whether that item was done after all.
// o: { title, body, go, danger, prepare, step, is, done }; is(item) tells
// whether an item is as it should be.
function run(ids, o) {
  const err = el("div", { class: "flash err", role: "alert", hidden: true });
  const go = button(o.go, { type: "submit", class: o.danger ? "danger" : "primary", icon: o.icon });
  const cancel = button(t("Cancel"), { class: "ghost", onclick: () => d.close() });
  const body = el("fieldset", { class: "plain stack" }, ...o.body.filter(Boolean));
  const f = el("form", { class: "stack" }, el("h2", { text: o.title }), err, body, el("div", { class: "row end" }, cancel, go));
  const d = el("dialog", { class: "dlg" + (o.wide ? " wide" : "") }, f);
  let running = false, stop = false, over = false, todo = null, total = 0, asked = "";
  const did = [], failed = [];
  const notDone = () => el("div", null, el("p", { class: "flash warn" }, icon("alert"), el("span", { text: t("Not done:") })),
    el("ul", { class: "small" }, ...failed.slice(0, 50).map(([n, m]) => el("li", null, el("b", { text: n }), " — " + m)), failed.length > 50 ? el("li", { text: t("and %d more", failed.length - 50) }) : null));
  d.addEventListener("cancel", (ev) => { if (running) { ev.preventDefault(); stop = true; } });
  // (also after a run that was given up in the middle)
  d.addEventListener("close", () => { d.remove(); if ((over || did.length) && C.S.keys) { C.render(); o.done(did); } });
  f.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    if (running) return;
    err.hidden = true;
    const label = go.querySelector("span");
    try {
      if (!todo) {
        const step = o.prepare ? o.prepare() : o.step; // what the fields say, once
        o.step = step;
        todo = ids.slice();
        total = todo.length;
      }
      running = true;
      stop = false;
      body.disabled = go.disabled = true;
      cancel.hidden = true;
      await C.sync(C.S.revision); // with what others changed meanwhile
      while (todo.length) {
        if (stop) throw new Error(t("Stopped."));
        label.textContent = t("%d of %d", total - todo.length + 1, total);
        const it = item(todo[0]);
        if (it && asked === todo[0] && o.is(it)) did.push(todo[0]);
        else if (it) {
          asked = "";
          try { if ((await o.step(it)) !== false) did.push(todo[0]); } catch (e) {
            if (!C.S.keys) throw e;
            // no answer: it may have worked; the next try finds out
            if (unsure(e) || e.status === 401) { asked = todo[0]; throw e; }
            failed.push([C.itemName(it), e.message]);
          }
        }
        if (!C.S.keys) throw new Error(t("This vault cannot be opened.")); // locked meanwhile
        todo.shift();
      }
      running = false;
      over = true;
      clearMarks();
      if (!d.isConnected) return; // locked meanwhile: gone already
      if (!failed.length) { d.close(); return; }
      body.replaceChildren(el("p", { text: t("%d of %d done.", did.length, total) }), notDone());
      body.disabled = false;
      go.remove();
      cancel.hidden = false;
      cancel.querySelector("span").textContent = t("Close");
      cancel.focus();
    } catch (e) {
      running = false;
      const how = did.length ? t("%d of %d done.", did.length, total) + " " : "";
      if (!d.isConnected) { if (C.S.keys) toast(how + e.message, true); return; }
      body.disabled = !!todo;
      label.textContent = todo ? t("Try again") : o.go;
      go.disabled = cancel.hidden = false;
      err.replaceChildren(icon("alert"), el("div", null, how + e.message, failed.length ? notDone() : null));
      err.hidden = false;
    }
  });
  document.body.append(d);
  d.showModal();
  cancel.focus();
  return d;
}

const op = (what) => ({ step: (it) => (what === "trash") === !it.deleted_at && C.itemOp(it.id, what), is: (it) => (what === "trash") === !!it.deleted_at });

function trashThem(ids) {
  const used = linkedBy(new Set(ids));
  run(ids, { title: ids.length === 1 ? t("Move %s to the trash?", C.itemName(item(ids[0]))) : t("Move %d items to the trash?", ids.length), go: t("Move to the trash"), icon: "trash", danger: true,
    body: [names(ids), used.length ? el("p", { class: "flash warn" }, icon("alert"), el("span", { text: t("%d other items take their credentials from these: %s", used.length, used.slice(0, 5).map(C.itemName).join(", ") + (used.length > 5 ? " …" : "")) })) : null,
      el("p", { class: "small muted", text: t("They stay in the trash for %d days and can be restored.", C.S.acct.trash_days || 30) })],
    ...op("trash"),
    done: (did) => { undo(did); } });
}

// undo is offered for a while after items went to the trash.
function undo(ids) {
  if (!ids.length) return;
  toast(t("%d items are in the trash.", ids.length), false, { text: t("Undo"), icon: "restore", onclick: () => { if (C.S.keys) restore(ids); } });
}

function restore(ids) {
  const there = ids.filter((id) => item(id) && item(id).deleted_at);
  if (!there.length) return;
  run(there, { title: there.length === 1 ? t("Restore %s?", C.itemName(item(there[0]))) : t("Restore %d items?", there.length), go: t("Restore"), icon: "restore", body: [names(there)], ...op("restore"), done: (did) => toast(t("%d items restored.", did.length)) });
}

function purge(ids) {
  run(ids, { title: ids.length === 1 ? t("Delete %s for good? This cannot be undone.", C.itemName(item(ids[0]))) : t("Delete %d items for good? This cannot be undone.", ids.length), go: t("Delete forever"), icon: "trash", danger: true,
    body: [names(ids)], ...op("purge"), done: (did) => toast(t("%d items deleted.", did.length)) });
}

function favorites(ids, on) {
  run(ids, { title: on ? t("Add %d items to the favorites?", ids.length) : t("Take %d items out of the favorites?", ids.length), go: t("Save"), icon: "check", body: [names(ids)],
    step: (it) => (it.data && !it.deleted_at && !!it.data.favorite !== on ? C.saveItem(it, Object.assign({}, it.data, { favorite: on })) : false), is: (it) => !!(it.data && it.data.favorite) === on, done: (did) => toast(t("%d items changed.", did.length)) });
}

// ---- change a few things in all of them

// oneSign is the only sign-in of a login ({ id, data }), else null: of
// several nobody could say which one is meant.
function oneSign(it) {
  const s = it.data && it.data.type === "login" ? signIns(it.data) : [];
  return s.length === 1 && !hasKey(s[0].data) ? s[0] : null;
}

function editDialog(ids) {
  const vaults = new Set(ids.map((id) => item(id).vault_id)), vault = vaults.size === 1 ? [...vaults][0] : "";
  const signs = ids.filter((id) => oneSign(item(id))).length;
  // line is one thing that can change: only when its box is ticked
  const line = (label, ...fields) => {
    const on = el("input", { type: "checkbox", "aria-label": label });
    const part = el("fieldset", { class: "plain", disabled: true }, ...fields);
    on.addEventListener("change", () => { part.disabled = !on.checked; if (on.checked) (part.querySelector("input, select") || on).focus(); });
    return { on, node: el("div", { class: "vbulk" }, el("label", { class: "check" }, on, " " + label), part) };
  };
  const folder = el("select", { name: "b_folder", "aria-label": t("Folder") }, el("option", { value: "" }, t("No folder")),
    ...(vault ? C.vaultFolders(vault).map((f) => [f.id, C.folderPath(f)]).sort((a, b) => a[1].localeCompare(b[1], undefined, { sensitivity: "base" })).map(([id, p]) => el("option", { value: id }, p)) : []));
  const find = el("input", { name: "b_find", maxlength: 200, autocomplete: "off", spellcheck: "false", "aria-label": t("Find") });
  const put = el("input", { name: "b_put", maxlength: 200, autocomplete: "off", spellcheck: "false", "aria-label": t("Replace with") });
  const user = el("input", { name: "b_user", autocomplete: "off", autocapitalize: "none", spellcheck: "false", "aria-label": t("User name") });
  // the first of them stands for all when credentials are looked for
  // (only within one vault: what is offered depends on who can open it). A
  // one-time code would go with the password and is kept nowhere: those stay
  const takes = (it) => { const s = oneSign(it); return s && !(s.data.login || {}).totp ? s : null; };
  const like = vault ? ids.map(item).find(takes) : null, codes = ids.filter((id) => oneSign(item(id)) && !takes(item(id))).length;
  const source = like ? sourceControls({ source: { kind: "personal" } }, "b_", () => ({ it: { id: "" }, sign: "", vault, view: { connect: { tool: ids.every((id) => { const s = takes(item(id)); return !s || (s.data.connect && s.data.connect.tool === "ssh"); }) ? "ssh" : "" } } }), () => {}) : null;
  if (source) source.node.querySelector("option[value=own]").remove();
  const some = signs < ids.length ? el("small", { class: "muted", text: t("Only for the %d logins with one sign-in.", signs) }) : null;
  const L = {
    folder: vault ? line(t("Folder"), folder) : null,
    name: line(t("In the name"), el("div", { class: "grid2" }, el("label", null, t("Find"), find), el("label", null, t("Replace with"), put))),
    user: signs ? line(t("User name"), user, some && some.cloneNode(true)) : null,
    source: source ? line(t("Credentials"), source.node, el("small", { class: "muted", text: t("The passwords saved in the items go into their password history, the user names are removed.") }),
      codes ? el("small", { class: "muted", text: t("Logins with a one-time code stay as they are: %d.", codes) }) : null, some) : null,
  };
  const o = { wide: true, title: t("Edit %d items", ids.length), go: t("Change %d items", ids.length), icon: "check",
    body: [el("p", { class: "small muted", text: t("Only what you tick changes. Everything else stays.") }), names(ids), ...Object.values(L).map((x) => x && x.node)],
    prepare: () => {
      const want = (k) => !!(L[k] && L[k].on.checked);
      if (!Object.keys(L).some(want)) throw new Error(t("Tick what should change."));
      if (want("name") && !find.value) throw new Error(t("Enter the text to find in the names."));
      if (want("user") && want("source")) throw new Error(t("With credentials from elsewhere the items hold no user name: tick only one of the two."));
      if (want("folder") && folder.value) C.showFolder(folder.value);
      const src = want("source") ? source.value() : null;
      const made = new Map(); // what each item becomes: a second try changes nothing twice
      o.is = (it) => made.get(it.id) === canon(it.data);
      return (it) => {
        if (!canMove(it)) return false;
        let data = Object.assign({}, it.data);
        if (want("folder") && it.vault_id === vault) data.folder = folder.value;
        if (want("name")) data.name = String(data.name || "").split(find.value).join(put.value).trim() || data.name;
        const s = oneSign(it);
        if (s && want("user") && !sourceOf(s.data)) data = withSignIn(data, s.id, Object.assign({}, signInData(data, s.id), { login: Object.assign({}, s.data.login, { username: user.value.trim() }) }));
        // (credentials do not link to themselves)
        if (takes(it) && src && src.item !== it.id) data = takeSource(data, s, src);
        if (JSON.stringify(data) === JSON.stringify(it.data)) return false;
        made.set(it.id, canon(C.tieSources(data, it.vault_id)));
        return C.saveItem(it, data);
      };
    },
    done: (did) => toast(t("%d items changed.", did.length)) };
  run(ids, o);
}

// canon is the text of some data with its names in order, to compare what was
// sent with what came back.
function canon(v) { return JSON.stringify(v, (k, x) => (x && typeof x === "object" && !Array.isArray(x) ? Object.fromEntries(Object.entries(x).sort(([a], [b]) => (a < b ? -1 : 1))) : x)); }

// takeSource gives a sign-in credentials from elsewhere; its own password
// goes into the history.
function takeSource(data, s, src) {
  const was = signInData(data, s.id), v = Object.assign({}, was, { login: Object.assign({}, was.login, { username: "", password: "", totp: "" }), source: src });
  newPassword(was, v);
  delete v.rotation;
  return withSignIn(data, s.id, v);
}

// ---- cleaning up

// what an item holds besides its credentials: the more, the rather it stays
function weight(it) {
  const d = it.data;
  return (d.passkey ? 100 : 0) + (d.doc ? 50 : 0) + (d.attachments || []).length * 20 + (d.notes ? 10 : 0) + (d.fields || []).length * 5 + ((d.login || {}).totp ? 30 : 0) + (d.favorite ? 3 : 0) + (d.folder ? 1 : 0) + (d.history || []).length;
}
const holdsMore = (it) => { const d = it.data; return !!(d.passkey || d.doc || (d.attachments || []).length || d.notes || (d.fields || []).length || (d.login || {}).totp || (d.history || []).length); };

// pages are the addresses of a login without what makes no difference: the
// scheme and a "/" at the end.
const pages = (l) => [...new Set((l.urls || []).filter(Boolean).map((u) => String(u).trim().replace(/^https?:\/\//i, "").replace(/\/+$/, "").replace(/^[^/]*/, (h) => h.toLowerCase())))].sort().join(" ");

// findings looks through the logins of a vault: the extra ones of each set
// with the same address, user name and password (the fullest stays; one that
// holds something of its own is never among them), the same website with
// several logins (another page of a server can be another program), and
// logins without a password.
export function findings(items) {
  const same = new Map(), sites = new Map(), empty = [];
  for (const it of items) {
    if (!it.data || it.deleted_at || it.data.type !== "login") continue;
    const signs = signIns(it.data);
    if (signs.length === 1) {
      const v = signs[0].data, l = v.login || {};
      if (!l.password && !sourceOf(v) && !v.passkey && !hasKey(v)) empty.push(it);
    }
    // only plain website logins are compared: devices have addresses, ports
    // and programs of their own
    if (signs.length !== 1 || signs[0].id || signs[0].data.connect || sourceOf(signs[0].data)) continue;
    const l = signs[0].data.login || {}, hosts = [...new Set((l.urls || []).filter(Boolean).map((u) => C.hostOf(u).toLowerCase()))].sort().join(" ");
    if (!hosts) continue;
    const add = (m, k) => { if (!m.has(k)) m.set(k, []); m.get(k).push(it); };
    if (l.password) add(same, JSON.stringify([pages(l), l.username || "", l.password]));
    add(sites, hosts);
  }
  const extra = [], kept = [];
  for (const list of same.values()) {
    if (list.length < 2) continue;
    list.sort((a, b) => weight(b) - weight(a) || String(a.created_at).localeCompare(String(b.created_at)) || a.id.localeCompare(b.id));
    const more = list.slice(1).filter((x) => !holdsMore(x));
    if (!more.length) continue;
    kept.push(...list.filter((x) => !more.includes(x)));
    extra.push(...more);
  }
  const gone = new Set(extra.map((x) => x.id)), several = [];
  for (const list of sites.values()) {
    const left = list.filter((x) => !gone.has(x.id));
    if (left.length > 1) several.push(...left);
  }
  return { extra, kept, several, empty };
}

// cleanUp shows what there is to tidy up in the open vault; nothing is
// compared or sent anywhere but in this browser.
export function cleanUp() {
  const S = C.S, vault = S.view === "vault" ? S.vault : S.personal;
  const f = findings([...S.items.values()].filter((it) => it.vault_id === vault && !C.isFolder(it)));
  const may = canEditVault(vault);
  const show = (list, title, also) => { d.close(); C.showOnly(vault, list.concat(also || []).map((x) => x.id), title); if (also && may) C.markAll(list.map((x) => x.id)); };
  const row = (ic, title, hint, list, btn, also) => el("section", { class: "vclean" }, icon(ic), el("div", null, el("b", { text: title }), el("p", { class: "small muted", text: hint })),
    el("span", { class: "badge " + (list.length ? "warn" : "ok"), text: String(list.length) }), list.length ? button(btn, { class: "secondary sm", onclick: () => show(list, title, also) }) : null);
  const d = el("dialog", { class: "dlg wide" }, el("div", { class: "row spread" }, el("h2", { text: t("Clean up %s", vaultLabel(vault)) }),
    el("button", { type: "button", class: "iconbtn", "aria-label": t("Close"), title: t("Close"), onclick: () => d.close() }, icon("x"))),
  el("p", { class: "small muted", text: t("For example after an import. Everything is compared in this browser; nothing is deleted before you say so.") }),
  row("copy", t("Same website, user name and password"), t("The extra ones are selected for you and shown with the fullest one, which stays. One with notes, files or a one-time code of its own is never selected."), f.extra, may ? t("Select the extra ones") : t("Show"), f.kept),
  row("globe", t("Same website, several logins"), t("Several accounts, other pages of the website, or an old login nobody needs any more."), f.several, t("Show")),
  row("key", t("Without a password"), t("Logins that hold no password."), f.empty, t("Show")));
  d.addEventListener("close", () => d.remove());
  document.body.append(d);
  d.showModal();
}
