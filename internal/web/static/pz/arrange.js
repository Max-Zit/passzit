// Arranging the vault: the widths of its parts (kept in this browser), and
// moving items and folders to another folder or vault by dragging or with
// "Move to…". Nothing moves without the question of the move dialog.
import { t, el, icon, button, toast } from "./common.js";
import { canEditVault, vaultLabel } from "./sharing.js";
import { bulkBar } from "./bulk.js";

let C = null; // S, render, sync, saveItem, moveItem, and helpers of vault.js
export function initArrange(ctx) { C = ctx; }

// ---- widths

const LAYOUT = "pz.layout";
const SIDE = { min: 170, max: 480, std: 210, fold: 120 };
const LIST_MIN = 420;
let layout = null; // { side, fold, list } (list 0: all the space there is)

function num(v, min, max, std) { return Number.isFinite(v) && v >= min && v <= max ? Math.round(v) : std; }

function getLayout() {
  if (layout) return layout;
  let o = null;
  try { o = JSON.parse(localStorage.getItem(LAYOUT) || "null"); } catch (e) { /* not ours */ }
  o = o && typeof o === "object" ? o : {};
  layout = { side: num(o.side, SIDE.min, SIDE.max, SIDE.std), fold: o.fold === true, list: num(o.list, LIST_MIN, 10000, 0) };
  return layout;
}

function keepLayout() { try { localStorage.setItem(LAYOUT, JSON.stringify(layout)); } catch (e) { /* only for this page */ } }

function applyLayout(root) {
  const l = getLayout();
  root.style.setProperty("--vside", l.side + "px");
  root.style.setProperty("--vlist", l.list ? l.list + "px" : "none");
  root.classList.toggle("vfolded", l.fold);
  for (const h of root.querySelectorAll(".vsplit")) h.pzShow();
}

// splitter is a bar between two parts: drag it, use the arrow keys, or
// double-click it for the usual width.
function splitter(label, cls, o) {
  const show = () => {
    const [now, min, max] = o.value();
    h.setAttribute("aria-valuenow", String(now)); h.setAttribute("aria-valuemin", String(min)); h.setAttribute("aria-valuemax", String(max));
  };
  const h = el("div", { class: "vsplit " + cls, role: "separator", tabindex: "0", "aria-orientation": "vertical", "aria-label": label, title: label,
    onkeydown: (ev) => {
      const step = { ArrowLeft: -20, ArrowRight: 20 }[ev.key];
      if (step) { ev.preventDefault(); o.start(); o.move(step); o.end(); } else if (ev.key === "Home") { ev.preventDefault(); o.reset(); }
    },
    ondblclick: () => o.reset(),
    onpointerdown: (ev) => {
      if (ev.button !== 0) return;
      ev.preventDefault();
      h.focus();
      // on the document: the list may be built again while the bar moves
      const x = ev.clientX;
      const move = (e) => o.move(e.clientX - x);
      const up = () => {
        document.removeEventListener("pointermove", move);
        document.removeEventListener("pointerup", up);
        document.removeEventListener("pointercancel", up);
        document.body.classList.remove("vsizing");
        o.end();
      };
      document.body.classList.add("vsizing");
      o.start();
      document.addEventListener("pointermove", move);
      document.addEventListener("pointerup", up);
      document.addEventListener("pointercancel", up);
    } });
  h.pzShow = show;
  return h;
}

// vaultGrid lays the vaults and the list next to each other.
export function vaultGrid(root, nav, list) {
  const l = getLayout();
  let from = 0;
  const side = splitter(t("Width of the vault menu"), "vs-menu", {
    value: () => [l.fold ? 0 : l.side, 0, SIDE.max],
    start: () => { from = l.fold ? SIDE.fold - 20 : l.side; },
    move: (dx) => {
      const w = from + dx;
      l.fold = w < SIDE.fold;
      if (!l.fold) l.side = Math.min(SIDE.max, Math.max(SIDE.min, Math.round(w)));
      applyLayout(root); foldLabel();
    },
    end: keepLayout,
    reset: () => { l.side = SIDE.std; l.fold = false; keepLayout(); applyLayout(root); foldLabel(); },
  });
  const fold = el("button", { type: "button", class: "vfold", onclick: () => { l.fold = !l.fold; keepLayout(); applyLayout(root); foldLabel(); } });
  const foldLabel = () => {
    const s = l.fold ? t("Show the vault menu") : t("Fold the vault menu");
    fold.title = s; fold.setAttribute("aria-label", s); fold.setAttribute("aria-expanded", String(!l.fold));
    fold.replaceChildren(icon(l.fold ? "chevr" : "chevl"));
  };
  foldLabel();
  const part = el("div", { class: "vmain" }, list);
  // (the list may have been built again while its edge is dragged)
  const room = () => root.getBoundingClientRect().right - (root.querySelector(".vmain") || part).getBoundingClientRect().left;
  part.append(splitter(t("Width of the item list"), "vs-list", {
    value: () => [Math.round(l.list || (part.isConnected ? room() : LIST_MIN)), LIST_MIN, Math.max(LIST_MIN, part.isConnected ? Math.round(room()) : 0)],
    start: () => { from = part.getBoundingClientRect().width; },
    move: (dx) => {
      const w = Math.max(LIST_MIN, Math.round(from + dx));
      l.list = w >= room() - 12 ? 0 : w; // to the edge: all the space again
      applyLayout(root);
    },
    end: keepLayout,
    reset: () => { l.list = 0; keepLayout(); applyLayout(root); },
  }));
  root.replaceChildren(el("div", { class: "vgrid" }, nav, el("div", { class: "vgap" }, side, fold), part));
  applyLayout(root);
}

// ---- several items at once: with "Select" and the boxes, or Ctrl or Shift
// and a click

const marked = new Set();
let anchor = "";
let picking = false; // the boxes are shown

export function isPicking() { return picking; }

// pick shows the boxes or puts them away (with what is marked).
export function pick(on) {
  picking = on;
  if (!on) marked.clear();
  C.render();
}

// marks are the ids of the marked items that are still there: in the trash
// those in the trash, elsewhere the others.
export function marks() {
  for (const id of [...marked]) {
    const it = C.S.items.get(id);
    if (!it || !!it.deleted_at !== (C.S.view === "trash") || C.isFolder(it)) marked.delete(id);
  }
  return [...marked];
}

export function clearMarks() { marked.clear(); showMarks(); }

// mark marks exactly these items.
export function mark(ids) { marked.clear(); for (const id of ids) marked.add(id); showMarks(); }

const shownRows = () => [...document.querySelectorAll("#vlist-items li[data-item]")];

function box(state, label, onclick) {
  return el("span", { class: "vbox" + (state === "true" || state === "mixed" ? " on" : ""), role: "checkbox", tabindex: "0", "aria-checked": state, "aria-label": label,
    onclick: (ev) => { ev.preventDefault(); ev.stopPropagation(); onclick(ev); }, ondblclick: (ev) => { ev.preventDefault(); ev.stopPropagation(); },
    onkeydown: (ev) => { if (ev.key === " " || ev.key === "Enter") { ev.preventDefault(); ev.stopPropagation(); onclick(ev); } } });
}
const stateOf = (ids) => { const n = ids.filter((id) => marked.has(id)).length; return !n ? "false" : n === ids.length ? "true" : "mixed"; };
const setBox = (b, ids) => { const s = stateOf(ids); b.setAttribute("aria-checked", s); b.classList.toggle("on", s !== "false"); };

// itemBox is the box of an item's row, folderBox the one of a folder: it
// marks everything in it.
export function itemBox(it) {
  return picking ? box(marked.has(it.id) ? "true" : "false", t("Select %s", C.itemName(it)), (ev) => clickItem({ ctrlKey: !ev.shiftKey, shiftKey: !!ev.shiftKey, box: true }, it.id)) : null;
}
// inFolder lists the items below a folder. What each folder holds is looked
// up once for all folders of the list.
let kids = null;
function inFolder(id) {
  if (!kids) {
    kids = new Map();
    for (const it of C.S.items.values()) {
      if (it.deleted_at || !it.data) continue;
      const p = (C.isFolder(it) ? it.data.parent : it.data.folder) || "", k = it.vault_id + "/" + p;
      if (p) { if (kids.has(k)) kids.get(k).push(it); else kids.set(k, [it]); }
    }
    queueMicrotask(() => { kids = null; });
  }
  const out = [], seen = new Set([id]), todo = [C.S.items.get(id)].filter(Boolean);
  for (const f of todo) {
    for (const it of kids.get(f.vault_id + "/" + f.id) || []) {
      if (seen.has(it.id)) continue;
      seen.add(it.id);
      if (C.isFolder(it)) todo.push(it); else out.push(it.id);
    }
  }
  return out;
}
export function folderBox(f) {
  if (!picking) return null;
  const ids = inFolder(f.id);
  return box(stateOf(ids), t("Select everything in %s", f.data.name || "?"), () => {
    const now = inFolder(f.id), all = now.length > 0 && now.every((id) => marked.has(id));
    for (const id of now) { if (all) marked.delete(id); else marked.add(id); }
    showMarks();
  });
}

function showMarks() {
  const ids = marks(), rows = shownRows();
  for (const li of rows) {
    li.classList.toggle("marked", marked.has(li.dataset.item));
    const b = li.querySelector(".vbox");
    if (b) setBox(b, [li.dataset.item]);
  }
  for (const li of document.querySelectorAll("#vlist-items li[data-folder]")) { const b = li.querySelector(".vbox"); if (b) setBox(b, inFolder(li.dataset.folder)); }
  const bar = document.getElementById("vmarks");
  if (!bar) return;
  bar.hidden = !ids.length && !picking;
  if (bar.hidden) { bar.replaceChildren(); return; }
  const here = rows.map((li) => li.dataset.item), seen = new Set(here), away = ids.filter((id) => !seen.has(id)).length;
  const all = box(here.length ? stateOf(here) : "false", t("Select all shown items"), () => {
    const every = here.length > 0 && here.every((id) => marked.has(id));
    for (const id of here) { if (every) marked.delete(id); else marked.add(id); }
    showMarks();
  });
  // the bar is built again: the box keeps the focus, and a line of its own
  // tells screen readers the number
  const focus = document.activeElement && bar.contains(document.activeElement) && document.activeElement.classList.contains("vbox");
  const count = bulkBar(bar, all, ids, here.length, away);
  if (focus) { const b = bar.querySelector(".vbox"); if (b) b.focus(); }
  const live = document.getElementById("vmarks-live");
  if (live && live.textContent !== count) live.textContent = count;
}

// markBar is the line above the list with what is marked (and what screen
// readers hear of it).
export function markBar() {
  const bar = el("div", { class: "vmarks", id: "vmarks", role: "toolbar", "aria-label": t("Selected items"), hidden: true });
  queueMicrotask(showMarks);
  return [bar, el("span", { class: "unseen", id: "vmarks-live", role: "status" })];
}

export function refreshMarks() { showMarks(); }

// clickItem marks with Ctrl (Cmd) or Shift and reports whether the click
// was that; a plain click ends the marking.
export function clickItem(ev, id) {
  // while the boxes are shown a plain click marks, and Shift adds
  if (!(ev.ctrlKey || ev.metaKey || ev.shiftKey || picking)) {
    anchor = id;
    if (marked.size) clearMarks();
    return false;
  }
  const rows = shownRows().map((li) => li.dataset.item);
  const a = rows.indexOf(anchor), b = rows.indexOf(id);
  if (ev.shiftKey && a >= 0 && b >= 0) {
    if (!ev.ctrlKey && !ev.metaKey && !picking) marked.clear();
    for (const x of rows.slice(Math.min(a, b), Math.max(a, b) + 1)) marked.add(x);
  } else {
    // the item clicked before counts too: that is what "one more" means
    if (ev.type === "click" && !picking && !marked.size && a >= 0 && anchor !== id) marked.add(anchor);
    if (marked.has(id)) marked.delete(id); else marked.add(id);
    anchor = id;
  }
  showMarks();
  return true;
}

document.addEventListener("keydown", (ev) => { if (ev.key === "Escape" && (marked.size || picking) && !menu && C.S.keys && !document.querySelector("dialog[open]")) { if (marked.size) clearMarks(); else pick(false); } });

// ---- dragging

let dragged = null; // { items: [ids], folder: id }
let late = false;   // a render waits for the end of the drag

// holdRender keeps the list as it is while something is dragged over it.
export function holdRender() { if (dragged) late = true; return !!dragged; }

export function canMove(it) { return !!(it && it.data && !it.deleted_at && C.canEditItem(it)); }

function dropMarks() { for (const x of document.querySelectorAll(".vdrop")) x.classList.remove("vdrop"); }

function dragEnd() {
  dragged = null;
  dropMarks();
  document.body.classList.remove("vdragging");
  if (late) { late = false; C.render(); }
}
// the row may be gone when the drag ends, so the document listens
document.addEventListener("dragend", () => { if (dragged) dragEnd(); });

function beginDrag(ev, what, name, ic) {
  dragged = what;
  const dt = ev.dataTransfer;
  // nothing of the vault goes along: the drag may end over another program
  dt.clearData();
  dt.setData("application/x-passzit-move", "1");
  dt.effectAllowed = "move";
  const n = what.items ? what.items.length : 1;
  const ghost = el("div", { class: "vghost" }, icon(ic), el("span", { text: n > 1 ? t("%d items", n) : name }));
  document.body.append(ghost);
  dt.setDragImage(ghost, -12, -8);
  setTimeout(() => ghost.remove(), 0);
  document.body.classList.add("vdragging");
}

// dragItem makes the row of an item draggable.
export function dragItem(row, it, ic) {
  if (!canMove(it)) { row.draggable = false; return; }
  row.draggable = true;
  row.addEventListener("dragstart", (ev) => {
    ev.stopPropagation();
    let ids = [it.id];
    if (marked.has(it.id)) ids = marks().filter((id) => canMove(C.S.items.get(id)));
    else if (marked.size) clearMarks();
    beginDrag(ev, { items: ids }, C.itemName(it), ic);
  });
}

export function dragFolder(row, f, ic) {
  if (!canMove(f)) return;
  row.draggable = true;
  row.addEventListener("dragstart", (ev) => { ev.stopPropagation(); beginDrag(ev, { items: [], folder: f.id }, f.data.name || "?", ic); });
}

// dropPlace makes node take what is dragged. where(event) gives
// { vault, folder, mark } or null where nothing can be dropped.
export function dropPlace(node, where) {
  const at = (ev) => {
    if (!dragged) return null;
    const w = where(ev);
    if (!w || !canEditVault(w.vault)) return null;
    // asked many times a second: the answer is kept for this drag
    const key = w.vault + "/" + w.folder;
    if (!dragged.fits) dragged.fits = new Map();
    if (!dragged.fits.has(key)) dragged.fits.set(key, steps(dragged, w.vault, w.folder).length > 0);
    return dragged.fits.get(key) ? w : null;
  };
  const over = (ev) => {
    const w = at(ev);
    dropMarks();
    if (!w) return;
    ev.preventDefault();
    ev.stopPropagation();
    ev.dataTransfer.dropEffect = "move";
    w.mark.classList.add("vdrop");
  };
  node.addEventListener("dragenter", over);
  node.addEventListener("dragover", over);
  node.addEventListener("dragleave", (ev) => { if (!node.contains(ev.relatedTarget)) dropMarks(); });
  node.addEventListener("drop", (ev) => {
    const w = at(ev);
    if (!w) return;
    ev.preventDefault();
    ev.stopPropagation();
    const what = dragged;
    dragEnd();
    moveDialog(what, w.vault, w.folder);
  });
}

// ---- moving

// tree is a folder with everything in it, folders before what they hold.
function tree(folderID) {
  const root = C.S.items.get(folderID);
  if (!root) return [];
  const out = [root], seen = new Set([folderID]);
  for (let i = 0; i < out.length; i++) {
    if (!C.isFolder(out[i])) continue;
    for (const it of C.S.items.values()) {
      if (it.deleted_at || !it.data || it.vault_id !== root.vault_id || seen.has(it.id)) continue;
      if ((C.isFolder(it) ? it.data.parent : it.data.folder) !== out[i].id) continue;
      seen.add(it.id);
      out.push(it);
    }
  }
  return out;
}

function placeOf(it) {
  const f = C.folderOf(C.isFolder(it) ? { vault_id: it.vault_id, data: { folder: it.data.parent } } : it);
  return f ? f.id : "";
}

// steps lists the changes that bring what to a folder ("": the top) of a
// vault; empty when it is there already or cannot go there.
function steps(what, vault, folder) {
  const out = [];
  if (what.folder) {
    const all = tree(what.folder);
    const f = all[0];
    if (!f || (f.vault_id === vault && (all.some((x) => x.id === folder) || placeOf(f) === folder))) return [];
    // the folder goes last: when the move stops in the middle and is given
    // up, moving the folder again brings the rest after
    if (f.vault_id !== vault) for (const it of all.slice(1).reverse()) out.push({ id: it.id, set: {} });
    out.push({ id: f.id, set: { parent: folder } });
  }
  for (const id of what.items || []) {
    const it = C.S.items.get(id);
    if (canMove(it) && !C.isFolder(it) && (it.vault_id !== vault || placeOf(it) !== folder)) out.push({ id, set: { folder } });
  }
  return out;
}

async function doStep(s, vault) {
  const it = C.S.items.get(s.id); // as it is now: a poll may have brought a change
  if (!C.S.keys) throw new Error(t("This vault cannot be opened.")); // locked meanwhile
  if (!it || it.deleted_at || !it.data) return; // deleted on another device: nothing to move
  const data = Object.assign({}, it.data, s.set);
  if (it.vault_id !== vault) await C.moveItem(it, vault, data);
  else if (Object.keys(s.set).some((k) => (it.data[k] || "") !== s.set[k])) await C.saveItem(it, data);
}

function placeText(vault, folder) {
  const f = folder ? C.S.items.get(folder) : null;
  return vaultLabel(vault) + (f ? " / " + C.folderPath(f) : "");
}

// moveDialog asks where to (or confirms where it was dropped) and moves.
export function moveDialog(what, toVault, toFolder) {
  const S = C.S;
  const list = [...(what.folder ? [S.items.get(what.folder)] : []), ...(what.items || []).map((id) => S.items.get(id))].filter(canMove);
  if (!list.length) return;
  const first = list[0];
  const own = what.folder ? new Set(tree(what.folder).map((x) => x.id)) : new Set();
  const inside = Math.max(0, own.size - 1);
  const vaults = [...S.vaults.keys()].filter((id) => canEditVault(id));
  const vaultSel = el("select", { name: "to_vault", onchange: () => { folders(""); notes(); } },
    ...vaults.map((id) => el("option", { value: id, selected: id === (toVault || first.vault_id) }, vaultLabel(id))));
  const folderSel = el("select", { name: "to_folder", onchange: () => notes() });
  const folders = (sel) => {
    const fs = C.vaultFolders(vaultSel.value).filter((f) => !own.has(f.id)).map((f) => [f.id, C.folderPath(f)]).sort((a, b) => a[1].localeCompare(b[1], undefined, { sensitivity: "base" }));
    folderSel.replaceChildren(el("option", { value: "" }, t("No folder")), ...fs.map(([id, p]) => el("option", { value: id, selected: id === sel }, p)));
  };
  const info = el("div", { class: "vmove-notes" });
  const notes = () => {
    const to = vaultSel.value, shared = (id) => (S.vaults.get(id) || {}).kind === "shared";
    const from = [...new Set(list.map((it) => it.vault_id))].filter((id) => id !== to);
    const lines = [];
    if (from.length && shared(to)) lines.push(t("Everyone with access to the vault %s will see it.", vaultLabel(to)));
    for (const id of from) if (shared(id)) lines.push(t("The members of the vault %s will no longer have it.", vaultLabel(id)));
    info.replaceChildren(...lines.map((x) => el("p", { class: "flash warn" }, icon("alert"), el("span", { text: x }))));
    if (!running) go.disabled = !steps(what, to, folderSel.value).length;
  };
  const err = el("div", { class: "flash err", role: "alert", hidden: true });
  const go = button(t("Move"), { type: "submit", class: "primary", icon: "move" });
  const cancel = button(t("Cancel"), { class: "ghost", onclick: () => d.close() });
  const SHOW = 6;
  const from = [...new Set(list.map((it) => placeText(it.vault_id, placeOf(it))))];
  const f = el("form", { class: "stack" },
    el("h2", { text: list.length === 1 ? t("Move %s?", C.itemName(first)) : t("Move %d items?", list.length) }), err,
    inside ? el("p", { text: t("Everything in the folder goes along: %d items and folders.", inside) }) : null,
    list.length > 1 ? el("ul", { class: "vmove-list" }, ...list.slice(0, SHOW).map((it) => el("li", null, C.avatar(it, ""), el("span", { text: C.itemName(it) }))),
      list.length > SHOW ? el("li", { class: "muted", text: t("and %d more", list.length - SHOW) }) : null) : null,
    el("p", { class: "vmove-from" }, el("span", { class: "muted", text: t("From") }), " ", el("b", { text: from.slice(0, 3).join(", ") + (from.length > 3 ? " …" : "") })),
    el("label", null, t("To the vault"), vaultSel), el("label", null, t("Folder"), folderSel),
    info, el("div", { class: "row end" }, cancel, go));
  const d = el("dialog", { class: "dlg" }, f);
  let running = false, todo = null, total = 0, done = 0;
  folders(toFolder || "");
  notes();
  d.addEventListener("cancel", (ev) => { if (running) ev.preventDefault(); });
  d.addEventListener("close", () => { d.remove(); if (done) C.render(); });
  f.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    if (running) return;
    const vault = vaultSel.value, old = first.vault_id;
    running = true;
    err.hidden = true;
    vaultSel.disabled = folderSel.disabled = go.disabled = cancel.disabled = true;
    const label = go.querySelector("span");
    try {
      // with what the others changed meanwhile
      await C.sync(S.revision);
      // after a failure the same moves go on where they stopped
      if (!todo) { todo = steps(what, vault, folderSel.value); total = todo.length; }
      if (!total) { running = false; d.close(); return; } // moved by somebody else meanwhile
      while (todo.length) {
        if (total > 1) label.textContent = t("%d of %d", done + 1, total);
        await doStep(todo[0], vault);
        todo.shift();
        done++;
        // what came into the folder while it moved goes after it
        if (!todo.length && what.folder && old !== vault) {
          await C.sync(S.revision);
          for (const it of S.items.values()) {
            if (it.vault_id === old && !it.deleted_at && it.data && own.has(C.isFolder(it) ? it.data.parent : it.data.folder)) { todo.push({ id: it.id, set: {} }); own.add(it.id); }
          }
          total += todo.length;
        }
      }
      if (folderSel.value) C.showFolder(folderSel.value);
      clearMarks();
      toast(C.movedText(t("Moved to %s.", placeText(vault, folderSel.value))));
      running = false;
      d.close();
      C.sync(S.revision).then((news) => { if (news) C.render(); }).catch(() => {});
    } catch (e) {
      running = false;
      // closed with Escape meanwhile
      if (!d.isConnected) { if (S.keys) toast((total > 1 ? t("%d of %d moved.", done, total) + " " : "") + e.message, true); return; }
      label.textContent = t("Try again");
      go.disabled = cancel.disabled = false;
      err.replaceChildren(icon("alert"), el("span", { text: (total > 1 ? t("%d of %d moved.", done, total) + " " : "") + e.message }));
      err.hidden = false;
    }
  });
  document.body.append(d);
  d.showModal();
  (toVault ? go : vaults.length > 1 ? vaultSel : folderSel).focus();
}

// leaveArrange forgets what is marked, dragged and open (the vault locks).
export function leaveArrange() {
  marked.clear();
  picking = false;
  anchor = "";
  dragged = null;
  late = false;
  dropMarks();
  document.body.classList.remove("vdragging");
  closeMenu();
}

// ---- a small menu under a button (the websites or sign-ins of an item)

let menu = null;
function closeMenu() { if (menu) { const m = menu; menu = null; m.box.remove(); m.btn.setAttribute("aria-expanded", "false"); } }
document.addEventListener("pointerdown", (ev) => { if (menu && !menu.box.contains(ev.target) && !menu.btn.contains(ev.target)) closeMenu(); });
document.addEventListener("scroll", (ev) => { if (menu && !menu.box.contains(ev.target)) closeMenu(); }, true);
window.addEventListener("resize", closeMenu);
window.addEventListener("blur", closeMenu);

// popMenu lists entries under btn: links ({ text, href }) and choices
// ({ text, onclick, tags }), with a line above them that says what they are.
// It hangs on the page, so no part of the list cuts it off.
export function popMenu(btn, head, entries) {
  if (menu && menu.btn === btn) { closeMenu(); return; }
  closeMenu();
  const box = el("div", { class: "vmenu", role: "menu", "aria-label": head }, el("p", { class: "vmenu-head", role: "presentation", text: head }), ...entries.map((l) => el("a", l.href
    ? { role: "menuitem", href: l.href, target: "_blank", rel: "noopener noreferrer", title: l.href, onclick: () => setTimeout(closeMenu, 0) }
    : { role: "menuitem", href: "#", onclick: (ev) => { ev.preventDefault(); closeMenu(); btn.focus(); l.onclick(); } },
    l.href ? icon("globe") : l.icon ? icon(l.icon) : null, ...(l.tags || []), el("span", { text: l.text }), l.sub ? el("small", { text: l.sub }) : null)));
  box.addEventListener("keydown", (ev) => {
    const as = [...box.querySelectorAll("a")], i = as.indexOf(document.activeElement);
    if (ev.key === "ArrowDown" || ev.key === "ArrowUp") { ev.preventDefault(); as[(i + (ev.key === "ArrowDown" ? 1 : as.length - 1)) % as.length].focus(); }
    if (ev.key === "Escape") { ev.preventDefault(); ev.stopPropagation(); closeMenu(); btn.focus(); }
    if (ev.key === "Tab") closeMenu();
  });
  // over an open dialog only what is in it can be seen and clicked
  (btn.closest("dialog") || document.body).append(box);
  const r = btn.getBoundingClientRect(), w = box.offsetWidth, h = box.offsetHeight;
  box.style.left = Math.max(8, Math.min(r.right - w, document.documentElement.clientWidth - w - 8)) + "px";
  box.style.top = (r.bottom + h + 12 > window.innerHeight ? Math.max(8, r.top - h - 4) : r.bottom + 4) + "px";
  btn.setAttribute("aria-expanded", "true");
  menu = { box, btn };
  box.querySelector("a").focus();
}

