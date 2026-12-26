// The two-tone pictures of the vault: folders, vaults, tools, kinds of items
// and the buttons of the list. Each shape is [path, fill, stroke, width];
// all of them are drawn for PassZit.
const DARK = "#111827";
const line = (d, color, width) => [d, "", color, width || 2.4];
const circle = (x, y, r) => `M${x - r} ${y}a${r} ${r} 0 1 0 ${2 * r} 0a${r} ${r} 0 1 0 ${-2 * r} 0Z`;

const TRAY = "M2 14h5l1.5 3h7l1.5-3h5v5a3 3 0 0 1-3 3H5a3 3 0 0 1-3-3Z";

export const ART = {
  "a-vault": [line("M7.5 11V7.5a4.5 4.5 0 0 1 9 0V11", "#7c3aed", 2.8), ["M6.5 10h11a3 3 0 0 1 3 3v6a3 3 0 0 1-3 3h-11a3 3 0 0 1-3-3v-6a3 3 0 0 1 3-3Z", "#a78bfa"],
    [circle(12, 15, 1.8), DARK], line("M12 15.5V18", DARK, 1.8)],
  "a-team": [[circle(16.5, 7.5, 3.5), "#1d4ed8"], ["M11 20a6 6 0 0 1 12 0Z", "#1d4ed8"], [circle(8.5, 8.5, 4), "#60a5fa"], ["M1 21.5a7.5 7.5 0 0 1 15 0Z", "#60a5fa"]],
  "a-trash": [["M5 8h14l-1.2 12.2a2 2 0 0 1-2 1.8H8.2a2 2 0 0 1-2-1.8Z", "#94a3b8"], ["M9 2h6v2.5h6v4H3v-4h6Z", "#64748b"], line("M10 12v6M14 12v6", DARK, 1.8)],
  "a-health": [["M12 1.8l8.5 3v6.7c0 5-3.5 8.8-8.5 10.7Z", "#34d399"], ["M12 1.8l-8.5 3v6.7c0 5 3.5 8.8 8.5 10.7Z", "#047857"], line("m8 12 3 3 5-6", "#fff", 2.2)],
  "a-requests": [[circle(7.5, 8, 4), "#fb923c"], ["M.5 21a7 7 0 0 1 14 0Z", "#fb923c"], [circle(17.5, 15.5, 5.5), "#c2410c"], line("M17.5 12.8v3l2 1.2", "#fff", 1.7)],
  "a-link": [line("M10 8H7a4 4 0 0 0 0 8h3", "#be185d", 3.2), line("M14 8h3a4 4 0 0 1 0 8h-3", "#f472b6", 3.2), line("M9 12h6", "#f472b6", 2.6)],
  "a-clean": [line("M20.5 3.5 13 11", "#a16207", 2.8), ["M12.2 8.2l3.6 3.6-2.4 2.4-3.6-3.6Z", "#ca8a04"], ["M9.4 10.2l4.4 4.4c-.6 4-3.4 6.4-8.3 7.2L2.2 18.5c.9-4.7 3.2-7.6 7.2-8.3Z", "#facc15"], line("M5.2 17.5 8.4 14.6M7.6 19.8l2.6-3", "#a16207", 1.6)],
  "a-import": [[TRAY, "#0e7490"], line("M12 14V3M7.5 7.2 12 2.8l4.5 4.4", "#22d3ee", 2.8)],
  "a-export": [[TRAY, "#0e7490"], line("M12 2v10.5M7.5 8.5l4.5 4.4 4.5-4.4", "#22d3ee", 2.8)],
  // the buttons of a row
  "a-user": [[circle(12, 7.5, 4.7), "#94a3b8"], ["M3.5 21.5a8.5 8.5 0 0 1 17 0Z", "#64748b"]],
  "a-key": [line("M11 13 20 4M16.5 7.5l3 3", "#d97706", 3), [circle(8, 16, 5.6), "#fbbf24"], [circle(7.2, 16.8, 1.8), DARK]],
  "a-edit": [["m15.2 3.6 5.2 5.2L9 20.2 3.8 15Z", "#60a5fa"], ["m15.2 3.6 1-1a2 2 0 0 1 2.8 0l2.4 2.4a2 2 0 0 1 0 2.8l-1 1Z", "#1d4ed8"], ["M3.8 15 9 20.2 2.4 21.6Z", "#fbbf24"]],
  "a-more": [[circle(5, 12, 2.3), "#a78bfa"], [circle(12, 12, 2.3), "#8b5cf6"], [circle(19, 12, 2.3), "#a78bfa"]],
  "a-code": [[circle(12, 12, 10.5), "#0f766e"], [circle(12, 12, 7.8), "#5eead4"], line("M12 7.5V12l3.2 2", DARK, 2.2)],
  // second factors and the ways to add a key
  "a-phone": [["M8 1h8a3 3 0 0 1 3 3v16a3 3 0 0 1-3 3H8a3 3 0 0 1-3-3V4a3 3 0 0 1 3-3Z", "#1d4ed8"], ["M7 4.5h10v13H7Z", "#93c5fd"], line("m9.4 11 2 2 3.4-3.8", DARK, 1.9), line("M11 20.3h2", "#93c5fd", 1.6)],
  "a-usb": [["M8.5 1h7v6h-7Z", "#94a3b8"], ["M6 6h12v13a4 4 0 0 1-4 4h-4a4 4 0 0 1-4-4Z", "#15803d"], [circle(12, 14, 3.5), "#fbbf24"], line("M10.7 3.3v1.2M13.3 3.3v1.2", DARK, 1.4)],
  "a-qr": [["M2 2h9v9H2Z", "#c2410c"], ["M13 2h9v9h-9ZM2 13h9v9H2Z", "#fb923c"], ["M4.8 4.8h3.4v3.4H4.8ZM15.8 4.8h3.4v3.4h-3.4ZM4.8 15.8h3.4v3.4H4.8Z", DARK], ["M13 13h4v4h-4ZM18 18h4v4h-4Z", "#c2410c"]],
  "a-keyboard": [["M3.5 5h17A2.5 2.5 0 0 1 23 7.5v9a2.5 2.5 0 0 1-2.5 2.5h-17A2.5 2.5 0 0 1 1 16.5v-9A2.5 2.5 0 0 1 3.5 5Z", "#a78bfa"], line("M5.5 9.5h.01M9.8 9.5h.01M14.1 9.5h.01M18.4 9.5h.01M8 14.5h8", "#3b0764", 2.3)],
  "a-shot": [["M3.5 3h17A2.5 2.5 0 0 1 23 5.5v13a2.5 2.5 0 0 1-2.5 2.5h-17A2.5 2.5 0 0 1 1 18.5v-13A2.5 2.5 0 0 1 3.5 3Z", "#f472b6"], ["M3 18.5 9 10l4.5 6 2.5-3 5 5.5Z", "#9d174d"], [circle(16.5, 8, 2), "#fde68a"]],
};

// SYMBOLS are the thin drawings on the tiles, also used as icons of their own.
export const SYMBOLS = {
  globe: ["M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18Z", "M3 12h18M12 3a14 14 0 0 1 0 18M12 3a14 14 0 0 0 0 18"],
  idcard: ["M4 5h16a2 2 0 0 1 2 2v10a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V7a2 2 0 0 1 2-2Z", "M9 13a2.5 2.5 0 1 0 0-5 2.5 2.5 0 0 0 0 5Z", "M5.5 17a3.5 3.5 0 0 1 7 0M15 9h4M15 13h3"],
  monitor: ["M4 4h16a1 1 0 0 1 1 1v10a1 1 0 0 1-1 1H4a1 1 0 0 1-1-1V5a1 1 0 0 1 1-1Z", "M8 20h8M12 16v4"],
  terminal: ["M5 4h14a2 2 0 0 1 2 2v12a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V6a2 2 0 0 1 2-2Z", "m7 9 3 3-3 3M13 15h4"],
  folderopen: ["M3 7a2 2 0 0 1 2-2h4l2 2h6a2 2 0 0 1 2 2v1", "M3 7v10a2 2 0 0 0 2 2h12.5a2 2 0 0 0 1.9-1.4l1.9-6A1.5 1.5 0 0 0 19.9 10H8.1a2 2 0 0 0-1.9 1.4L3 19"],
  router: ["M4 14h16a1 1 0 0 1 1 1v4a1 1 0 0 1-1 1H4a1 1 0 0 1-1-1v-4a1 1 0 0 1 1-1Z", "M7 17h.01M11 17h.01M12 14V9", "M8.5 7.5a5 5 0 0 1 7 0M6 5a8.5 8.5 0 0 1 12 0"],
  screens: ["M9 3h11a1 1 0 0 1 1 1v8a1 1 0 0 1-1 1h-1", "M4 7h11a1 1 0 0 1 1 1v8a1 1 0 0 1-1 1H4a1 1 0 0 1-1-1V8a1 1 0 0 1 1-1Z", "M6 21h7"],
  plug: ["M9 3v5M15 3v5", "M6 8h12v3a6 6 0 0 1-12 0V8Z", "M12 17v4"],
  key: ["M8 19a4 4 0 1 0 0-8 4 4 0 0 0 0 8Z", "m10.8 12.2 9.2-9.2M17 6l3 3M14 9l2 2"],
  note: ["M5 3h14v18H5z", "M9 8h6M9 12h6M9 16h4"],
  card: ["M4 5h16a2 2 0 0 1 2 2v10a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V7a2 2 0 0 1 2-2Z", "M2 10h20M6 15h4"],
  user: ["M20 21v-2a4 4 0 0 0-4-4H8a4 4 0 0 0-4 4v2", "M12 11a4 4 0 1 0 0-8 4 4 0 0 0 0 8Z"],
};

// folderArt is a folder with a small symbol (paths of 24×24) on it.
export function folderArt(symbol) {
  return [["M1.5 5.5a2.3 2.3 0 0 1 2.3-2.3H9l2.3 2.3h8.9a2.3 2.3 0 0 1 2.3 2.3V13h-21Z", "#d97706"],
    ["M3.7 7.8h16.6a2.2 2.2 0 0 1 2.2 2.2v8.8a2.2 2.2 0 0 1-2.2 2.2H3.7a2.2 2.2 0 0 1-2.2-2.2V10a2.2 2.2 0 0 1 2.2-2.2Z", "#fbbf24"],
    ...(symbol || []).map((d) => [d, "", DARK, 2.5, "translate(6.6 8.9) scale(.45)"])];
}

// tileArt is the picture of a kind of item: a tile in its colors.
export const TILES = { web: ["#60a5fa", "#1d4ed8"], ssh: ["#4ade80", "#15803d"], rdp: ["#fb923c", "#c2410c"], vnc: ["#fb7185", "#be123c"], winscp: ["#facc15", "#a16207"],
  winbox: ["#22d3ee", "#0e7490"], telnet: ["#a3e635", "#4d7c0f"], cred: ["#c4b5fd", "#7c3aed"], sshkey: ["#34d399", "#047857"], note: ["#fde68a", "#a16207"],
  card: ["#f472b6", "#be185d"], identity: ["#cbd5e1", "#64748b"] };
export function tileArt(kind, symbol) {
  const [light, dark] = Object.hasOwn(TILES, kind) ? TILES[kind] : ["#cbd5e1", "#64748b"];
  return [["M6.5 1h11A5.5 5.5 0 0 1 23 6.5V12H1V6.5A5.5 5.5 0 0 1 6.5 1Z", dark],
    ["M1 6.5h22v11a5.5 5.5 0 0 1-5.5 5.5h-11A5.5 5.5 0 0 1 1 17.5Z", light],
    ...(symbol || []).map((d) => [d, "", DARK, 2.3, "translate(4.9 7.3) scale(.59)"])];
}

// KIND_ICONS are the symbols of the kinds of items.
export const KIND_ICONS = { web: "globe", cred: "idcard", rdp: "monitor", ssh: "terminal", winscp: "folderopen", winbox: "router", vnc: "screens", telnet: "plug", sshkey: "key", note: "note", card: "card", identity: "user" };

const own = (o, k) => Object.prototype.hasOwnProperty.call(o, k);
// kindIcon is the name of the tile of a kind ("tile:ssh:terminal").
export function kindIcon(k) { return own(KIND_ICONS, k) ? "tile:" + k + ":" + KIND_ICONS[k] : "tile::key"; }

// picture draws shapes as an SVG element.
export function picture(shapes) {
  const NS = "http://www.w3.org/2000/svg";
  const s = document.createElementNS(NS, "svg");
  s.setAttribute("class", "ic art");
  s.setAttribute("viewBox", "0 0 24 24");
  s.setAttribute("aria-hidden", "true");
  for (const [d, fill, stroke, width, move] of shapes) {
    const p = document.createElementNS(NS, "path");
    p.setAttribute("d", d);
    p.setAttribute("fill", fill || "none");
    if (stroke) {
      p.setAttribute("stroke", stroke);
      p.setAttribute("stroke-width", String(width));
      p.setAttribute("stroke-linecap", "round");
      p.setAttribute("stroke-linejoin", "round");
    }
    if (move) p.setAttribute("transform", move);
    s.append(p);
  }
  return s;
}
