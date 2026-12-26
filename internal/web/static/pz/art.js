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
