// Beacons and long connections (ATK-12): listed in the side panel, and marked on the
// connections drawn. Loaded with each map and each change of filters or time range.
import { cfg } from "./state.js";
import { duration, thousands } from "./text.js";
import { $, button, count, el, hintItem, keepFocus, listEntry, setStatus } from "./base.js";
import { cy, links } from "./canvas.js";
import { askMap, params } from "./requests.js";
import { relayout } from "./layout.js";
import { draw, logged } from "./queries.js";

export let flagged = { beacons: new Map(), long: new Map() };   // "src->dst" -> its best beacon, its long flows (ATK-12)

export const beaconText = (b) => `every ${duration(b.interval)} (±${Math.round(b.jitter * 100)}%) to ` +
  `${b.dport == null ? b.proto : `${b.dport}/${b.proto}`}, ${b.flows} flows, score ${b.score.toFixed(2)}`;

const FLAGGED_SHOWN = 20;      // of each list, until the analyst asks for all

// One of the two lists, as sent: those to outside addresses, then those to inside hosts (D44).
// `note(row)` says why it is listed.
function flaggedList(id, rows, total, note, all) {
  const shown = all ? rows : rows.slice(0, FLAGGED_SHOWN);
  const part = (name, outside) => {
    const mine = shown.filter((r) => r.outside === outside);
    return mine.length ? [el("li", { className: "pair", textContent: name }), ...mine.map((r) => listEntry(
      `${r.src} → ${r.dst}`, note(r), "Add", () => addFlaggedConnection(r.src, r.dst, r.first_seen, r.last_seen)))] : [];
  };
  const items = [...part("To outside addresses", true), ...part("To inside hosts", false)];
  if (!total) items.push(hintItem("None"));
  if (shown.length < total) {
    const li = hintItem(`${thousands(shown.length)} of ${thousands(total)}`);
    if (shown.length < rows.length) li.append(button("Show all", () => flaggedList(id, rows, total, note, true)));
    items.push(li);
  }
  keepFocus($(id), () => $(id).replaceChildren(...items));
}

export async function loadFlagged() {
  if (!cfg.flagged) return;
  const r = await askMap("/api/flagged", params({ limit: cfg.limits.flagged }), "flagged");
  flagged = { beacons: new Map(), long: new Map() };
  for (const b of r.beacons) if (!flagged.beacons.has(`${b.src}->${b.dst}`)) flagged.beacons.set(`${b.src}->${b.dst}`, b);
  for (const p of r.long) flagged.long.set(`${p.src}->${p.dst}`, p);
  count("flagged", [[r.beacons_total, "beacon(s)"], [r.long_total, "long"]].map(([k, what]) => `${thousands(k)} ${what}`).join(", "));
  flaggedList("beacon-list", r.beacons, r.beacons_total, beaconText);
  flaggedList("long-list", r.long, r.long_total, (p) => `${p.flows} long flow(s), the longest ${duration(p.longest)}`);
  markFlags();
}

export function markFlags() {
  cy.batch(() => links().forEach((e) => {
    e.data("beacon", flagged.beacons.has(e.id()));
    e.data("long", flagged.long.has(e.id()));
  }));
}

async function addFlaggedConnection(source, target, from, to) {
  const q = { op: "edge", source, target, direction: "out", from, to };
  draw(q, await logged(q));
  relayout();
  setStatus(`Added ${source} → ${target}`);
}
