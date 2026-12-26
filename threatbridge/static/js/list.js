// The connections in time order (D47): a list under the map, one row per connection drawn, by first
// contact, with when it was active, its flows and its bytes. A host selected on the map limits it
// to that host's connections.
import { cfg, state } from "./state.js";
import { protocolName, thousands, volume } from "./text.js";
import { $, el, fail } from "./base.js";
import { cy, hosts, isGroup, links, linksOf, threatbridge } from "./canvas.js";
import { askMap, forMap, latest, mapNumber } from "./requests.js";
import { holdView } from "./view.js";
import { faceOf, groupText } from "./groups.js";
import { withinOf } from "./elements.js";
import { shortName } from "./names.js";
import { tellIncomplete } from "./queries.js";
import { connectionMenu } from "./menu.js";
import { compromised } from "./marks.js";

const LIST_SHOWN = 500;        // rows, until the analyst asks for all; more connections than that
                               // are asked about only as their rows are shown
const LIST_SMALLEST = 74, LIST_SIZE = 150;     // its height: one row, and at first five (pixels)
const LIST_KEPT = "threatbridge-list";         // its height and whether it is closed, in this browser
export const list = { host: null, by: "first", back: false, all: false, drawn: "", rows: [], asked: null,
               axis: null, active: new Map(), left: new Set(), size: LIST_SIZE, closed: false };

const SORTS = {
  first: (a, b) => (a.first < b.first ? -1 : a.first > b.first ? 1 : 0),
  pair: (a, b) => a.pair.localeCompare(b.pair, "en", { numeric: true }),
  port: (a, b) => a.port.localeCompare(b.port, "en", { numeric: true }),
  flows: (a, b) => b.flows - a.flows,                                       // most first
  bytes: (a, b) => (b.bytes ?? -1) - (a.bytes ?? -1),
};
// What a row's connection is on the map, drawn in the same colour; the first that applies.
const LOOKS = { "line-selected": "", down: "threat line: later", up: "threat line: earlier", route: "path between two hosts",
                attack: "attack path", marked: "marked", joining: "suspect, on a path between compromised hosts" };

function listRows() {
  const rows = links().not(".mark-hidden").map((e) => {
    const d = e.data(), ends = [e.source(), e.target()].map((n) => ({ ip: n.id(), name: shortName(n), outside: Boolean(n.data("outside")) }));
    return { id: e.id(), first: d.first_seen || d.open_from || "", ends, pair: ends.map((x) => x.name || x.ip).join(" "),
             port: [d.protocols.map(protocolName).join("/"), d.ports.join(",")].filter((t) => t).join(" "),
             flows: d.count, bytes: d.bytes, look: Object.keys(LOOKS).find((c) => e.hasClass(c)) || "",
             faded: e.hasClass("faded") || e.hasClass("proto-dim") };
  });
  const order = SORTS[list.by], turn = list.back ? -1 : 1;
  return rows.sort((a, b) => turn * order(a, b) || SORTS.first(a, b) || (a.id < b.id ? -1 : 1));
}

// The map changed: draw the list again, once for all of it.
let listTimer = null;
const listDue = () => { if (!listTimer) listTimer = setTimeout(drawList, 40); };
cy.on("add remove data class", "edge", listDue);
cy.on("add remove data", "node", listDue);

function drawList() {
  clearTimeout(listTimer);
  listTimer = null;
  const every = listRows(), host = list.host && cy.getElementById(list.host), group = host && host.data("clients");
  const wanted = new Set(group || [list.host]), mine = host ? every.filter((r) => r.ends.some((x) => wanted.has(x.ip))) : every;
  const rows = list.all ? mine : mine.slice(0, LIST_SHOWN);
  tellSize(every.length);
  tellIncomplete();
  $("strip-note").textContent = host ? `${group ? groupText(host) : shortName(host) || list.host}: ${thousands(mine.length)} of ${thousands(every.length)}` : thousands(every.length);
  $("strip-every").hidden = !host;
  $("strip-more").hidden = rows.length === mine.length;
  $("strip-more").textContent = `Show all ${thousands(mine.length)}`;
  for (const th of $("strip-head").querySelectorAll("th[data-sort]")) {
    const chosen = th.dataset.sort === list.by, falling = ["flows", "bytes"].includes(list.by) !== list.back;
    if (chosen) th.setAttribute("aria-sort", falling ? "descending" : "ascending"); else th.removeAttribute("aria-sort");
  }
  const drawn = JSON.stringify(rows);
  if (drawn !== list.drawn) {
    list.drawn = drawn;
    list.rows = rows;
    const focused = document.activeElement && document.activeElement.closest("#strip-rows tr");
    $("strip-rows").replaceChildren(...rows.map(listRow));
    drawLanes();
    if (focused) (rowOf(focused.dataset.edge) || $("strip-body")).focus();
  }
  showChosen(false);
  if (!list.closed) askActivity(every.length <= LIST_SHOWN ? every : rows).catch(fail);
}

export const rowOf = (id) => [...$("strip-rows").children].find((tr) => tr.dataset.edge === id);

function listRow(r) {
  const end = (x) => [el("span", { className: "sw outside", hidden: !x.outside }),
                      el("span", { className: x.outside ? "name end" : "name" }, el("span", { textContent: x.name })),
                      el("span", { className: x.name ? "address" : "address only", textContent: x.ip }),
                      ...(x.outside ? [el("span", { className: "unseen", textContent: " (outside)" })] : [])];
  const pair = el("div", { className: "pair" }, ...end(r.ends[0]), el("span", { textContent: "→" }), ...end(r.ends[1]));
  if (LOOKS[r.look]) pair.append(el("span", { className: "unseen", textContent: `, ${LOOKS[r.look]}` }));
  const tr = el("tr", { className: [r.look, r.faded ? "faded" : ""].join(" ").trim(), tabIndex: -1 },
    el("td", { textContent: r.first.slice(0, 19).replace("T", " ") }), el("td", {}, pair), el("td", { textContent: r.port }),
    el("td", { className: "lane" }), el("td", { className: "number", textContent: thousands(r.flows) }),
    el("td", { className: "number", textContent: volume(r.bytes) || "—" }));
  tr.dataset.edge = r.id;
  return tr;
}

// Ask when these connections were active, unless that is known. Bars are drawn when it is.
async function askActivity(rows) {
  let room = cfg.limits ? cfg.limits.within : 0;
  const left = new Set();                  // no bars: of an old file without times, or too many to send
  const edges = rows.map((r) => cy.getElementById(r.id)).map((e) => {
    const span = { source: e.data("source"), target: e.data("target"), from: e.data("open_from"), to: e.data("open_to") };
    const within = withinOf(e);
    if (!span.from) { left.add(e.id()); return null; }
    if (within) { room -= within.length; if (room < 0) { left.add(e.id()); return null; } span.within = within; }
    return span;
  }).filter((x) => x);
  const what = JSON.stringify([mapNumber, state.filters, edges]);
  if (what === list.asked) return;
  list.asked = what;
  try {
    const r = edges.length ? await askMap("/api/activity", new URLSearchParams(), "activity", { edges })
      : { start: null, connections: [], incomplete: [] };
    list.axis = r.start && { from: Date.parse(r.start) / 1000, step: r.seconds,
                             count: Math.round((Date.parse(r.end) - Date.parse(r.start)) / 1000 / r.seconds) };
    list.left = left;
    list.lacks = r.incomplete;
    tellIncomplete();
    list.active = new Map(r.connections.map((c) => [`${c.source}->${c.target}`, new Map(c.active)]));
    drawLanes();
  } catch (err) {
    if (list.asked === what) list.asked = null;
    throw err;
  }
}

const svg = (tag, attributes, ...children) => {
  const node = document.createElementNS("http://www.w3.org/2000/svg", tag);
  for (const [k, v] of Object.entries(attributes)) node.setAttribute(k, v);
  node.append(...children);
  return node;
};

// The marks on the time axis: [seconds from its start, text], as many as there is room for.
const TICKS = [1, 2, 5, 10, 15, 30, 60, 120, 300, 600, 900, 1800, 3600, 7200, 10800, 21600, 43200,
               ...[1, 2, 7, 14, 30, 90, 365, 730, 3650].map((d) => d * 86400)];
function ticks(axis, width) {
  const span = axis.count * axis.step, out = [];
  const step = TICKS.find((s) => (width * s) / span >= (s < 60 ? 72 : 56)) || TICKS[TICKS.length - 1];
  for (let t = Math.ceil(axis.from / step) * step; t < axis.from + span; t += step) {
    const at = new Date(t * 1000).toISOString();
    const cut = width * (1 - (t - axis.from) / span) < (step < 60 ? 56 : 40);       // no room left for its text
    out.push([t - axis.from, cut ? "" : t % 86400 ? at.slice(11, step < 60 ? 19 : 16) : at.slice(span > 300 * 86400 ? 0 : 5, 10)]);
  }
  return out;
}

// Each row's bars: one per stretch of time, as high as its flows, of the row's own most.
function drawLanes() {
  const axis = list.axis, head = $("strip-axis");
  const marks = axis ? ticks(axis, head.clientWidth || 300) : [];
  head.replaceChildren(...marks.map(([t, text]) => {
    const s = el("span", { textContent: text });
    s.style.left = `${(100 * t) / (axis.count * axis.step)}%`;
    return s;
  }));
  const grid = marks.map(([t]) => `M${+(t / axis.step).toFixed(3)} 0V12`).join("");
  for (const tr of $("strip-rows").children) {
    const active = axis && list.active.get(tr.dataset.edge), lane = tr.querySelector(".lane");
    if (!active) { lane.textContent = list.left.has(tr.dataset.edge) ? "—" : ""; continue; }
    const most = Math.max(...active.values());
    const bars = [...active].map(([i, flows]) => `M${i + 0.08} 12v${-(3 + (9 * flows) / most).toFixed(1)}h.84V12z`).join("");
    lane.replaceChildren(svg("svg", { viewBox: `0 0 ${axis.count} 12`, preserveAspectRatio: "none", "aria-hidden": "true" },
                             svg("path", { class: "grid", d: grid }), svg("path", { class: "bars", d: bars })));
  }
}

// The time under the pointer in a row's bars, and the flows then.
function showStretch(e) {
  const picture = e.target.closest && e.target.closest(".lane svg"), axis = list.axis, tip = $("strip-tip");
  tip.hidden = !picture || !axis;
  if (tip.hidden) return;
  const box = picture.getBoundingClientRect(), active = list.active.get(picture.closest("tr").dataset.edge);
  const i = Math.min(axis.count - 1, Math.max(0, Math.floor(((e.clientX - box.left) / box.width) * axis.count)));
  // One pixel off a bar still means the bar.
  const near = [i, i - 1, i + 1].find((j) => active.has(j) && Math.abs(j - i) * box.width <= 3 * axis.count) ?? i;
  const at = (j) => new Date((axis.from + j * axis.step) * 1000).toISOString().slice(0, 19).replace("T", " ");
  const flows = active.get(near) || 0;
  tip.textContent = `${at(near)} → ${at(near + 1).slice(at(near).slice(0, 10) === at(near + 1).slice(0, 10) ? 11 : 0)}: ` +
                    `${flows ? thousands(flows) : "no"} flow${flows === 1 ? "" : "s"}`;
  tip.style.left = `${Math.min(e.clientX + 12, window.innerWidth - tip.offsetWidth - 8)}px`;
  tip.style.top = `${e.clientY - tip.offsetHeight - 10}px`;
}

// The host selected on the map limits the list; so it stays while one of its connections is selected.
let followTimer = false;
cy.on("select unselect remove", () => {
  if (followTimer) return;
  followTimer = true;
  queueMicrotask(() => {
    followTimer = false;
    const edge = cy.$("edge:selected"), was = list.host;
    const node = cy.$("node:selected").union(edge.filter(isGroup).sources()), group = cy.getElementById(list.host || "").data("clients") || [];
    if (node.nonempty()) list.host = node.length === 1 ? node.id() : null;
    else if (edge.empty() || !edge.connectedNodes().some((n) => n.id() === list.host || group.includes(n.id()))) list.host = null;
    if (list.host !== was) { list.all = false; drawList(); }
    showChosen(true);
    tellChosen();
  });
});

// What a screen reader is told (D33): the size of the map, and the host or connection selected.
function tellSize(connections) {
  const count = hosts().not(".mark-hidden").length, grouped = hosts(".grouped").length;
  $("map-size").textContent = count ? `${count} host(s), ${connections} connection(s)` +
    (grouped ? `, ${grouped} of the hosts in ${cy.nodes("[?clients]").length} group(s)` : "") : "empty";
}
function tellChosen() {
  const chosen = cy.$(":selected").not(".mark-hidden"), d = chosen.length === 1 && chosen.data();
  let said = [];
  if (d && d.clients) {
    const all = (chosen.isNode() ? chosen.connectedEdges() : chosen).data();
    said = [`${groupText(chosen.isNode() ? chosen : chosen.source())} of ${all.target}`, all.ports.length && `port ${all.ports.join(", ")}`,
            `${all.count} flow(s)`, volume(all.bytes)];
  } else if (d && chosen.isNode()) {
    said = [d.id, ...(d.names || []).slice(0, 1).map((x) => x.name), d.root && "IOC host", d.outside && "outside address",
            compromised.has(d.id) && "compromised", `${linksOf(chosen).not(".mark-hidden").length} connection(s)`];
  } else if (d) {
    const look = Object.keys(LOOKS).find((c) => chosen.hasClass(c));
    said = [`${d.source} to ${d.target}`, d.protocols.map(protocolName).join(" and "), d.ports.length && `port ${d.ports.join(", ")}`,
            `${d.count} flow(s)`, volume(d.bytes), LOOKS[look]];
  }
  $("map-chosen").textContent = said.filter((t) => t).join(", ");
}

// The selected connection's row.
function showChosen(scroll) {
  const chosen = new Set(cy.$("edge:selected").map((e) => e.id()));
  let entry = null;
  for (const tr of $("strip-rows").children) {
    const on = chosen.has(tr.dataset.edge);
    tr.setAttribute("aria-selected", String(on));
    if (on) entry = tr;
    if (on && scroll) tr.scrollIntoView({ block: "nearest" });
  }
  // Tab reaches one row; the arrow keys the others.
  const stop = [...$("strip-rows").children].find((tr) => tr.tabIndex === 0);
  if (entry || !stop) setStop(entry || $("strip-rows").firstElementChild);
}
function setStop(tr) {
  for (const other of $("strip-rows").children) if (other.tabIndex === 0) other.tabIndex = -1;
  if (tr) tr.tabIndex = 0;
}

// A row pointed at, or with the focus, shows where its connection is.
function pointAt(tr) {
  const e = tr ? faceOf(cy.getElementById(tr.dataset.edge)) : cy.collection();
  cy.batch(() => {
    cy.elements(".pointed").not(e.union(e.connectedNodes())).removeClass("pointed");
    e.union(e.connectedNodes()).addClass("pointed");
  });
}

// A row is its connection: a click on it is one on the map (D3).
function chooseRow(tr) {
  const e = cy.getElementById(tr.dataset.edge);
  if (e.empty()) return;
  cy.$(":selected").unselect();
  e.select();
  const face = faceOf(e), box = face.boundingBox({ includeLabels: false }), view = cy.extent();
  if (box.x2 < view.x1 || box.x1 > view.x2 || box.y2 < view.y1 || box.y1 > view.y2) cy.center(face);
  e.emit("tap");
}

const rowAt = (e) => e.target.closest("#strip-rows tr");
$("strip-rows").addEventListener("click", (e) => { if (rowAt(e)) chooseRow(rowAt(e)); });
$("strip-rows").addEventListener("contextmenu", (e) => {
  if (!rowAt(e)) return;
  e.preventDefault();
  connectionMenu(cy.getElementById(rowAt(e).dataset.edge), e.clientX, e.clientY);
});
$("strip-rows").addEventListener("pointerover", (e) => pointAt(rowAt(e)));
$("strip-rows").addEventListener("pointermove", showStretch);
$("strip-rows").addEventListener("pointerleave", () => { pointAt(null); $("strip-tip").hidden = true; });
$("strip-rows").addEventListener("focusin", (e) => { if (rowAt(e)) { setStop(rowAt(e)); pointAt(rowAt(e)); } });
$("strip-rows").addEventListener("focusout", () => pointAt(null));
$("strip-rows").addEventListener("keydown", (e) => {
  const tr = rowAt(e), rows = $("strip-rows").children;
  if (!tr) return;
  const to = { ArrowDown: tr.nextElementSibling, ArrowUp: tr.previousElementSibling,
               Home: rows[0], End: rows[rows.length - 1] }[e.key];
  if (e.key === "Enter" || e.key === " ") chooseRow(tr); else if (to) to.focus(); else return;
  e.preventDefault();
});
$("strip-head").addEventListener("click", (e) => {
  const by = e.target.closest("button") && e.target.closest("th").dataset.sort;
  if (!by) return;
  list.back = by === list.by && !list.back;
  list.by = by;
  drawList();
});
const toRow = () => ($("strip-rows").querySelector("tr[tabindex='0']") || $("strip-body")).focus();    // the button goes
$("strip-every").addEventListener("click", () => { list.host = null; drawList(); toRow(); });
$("strip-more").addEventListener("click", () => { list.all = true; drawList(); toRow(); });

// ---- its size
try {
  const was = JSON.parse(localStorage.getItem(LIST_KEPT) || "{}");
  if (Number.isFinite(was.size)) list.size = was.size;
  list.closed = was.closed === true;
} catch (_) { /* storage blocked: as at first */ }

const listRoom = () => Math.max(LIST_SMALLEST, $("stage").clientHeight - 150);     // the map keeps the rest

// Show the list as `size` and `closed` say; `keep`: remember that.
function sizeList(keep) {
  const size = Math.round(Math.min(listRoom(), Math.max(LIST_SMALLEST, list.size)));
  $("strip").style.height = list.closed ? "auto" : `${size}px`;
  $("strip-body").hidden = $("strip-size").hidden = list.closed;
  $("strip-toggle").setAttribute("aria-expanded", String(!list.closed));
  for (const [k, v] of [["valuemin", LIST_SMALLEST], ["valuemax", listRoom()], ["valuenow", size]]) $("strip-size").setAttribute(`aria-${k}`, v);
  if (!keep) return;
  try { localStorage.setItem(LIST_KEPT, JSON.stringify({ size: list.size, closed: list.closed })); } catch (_) { /* storage blocked */ }
}

// The list is there with a map: before the map is laid out, which goes by the room left.
export function showStrip() {
  if (!$("strip").hidden) return;
  $("strip").hidden = false;
  sizeList(false);
  listDue();
}

$("strip-toggle").addEventListener("click", () => {
  const after = holdView();
  list.closed = !list.closed;
  sizeList(true);
  after();
  if (!list.closed) { drawList(); drawLanes(); }
});
const setSize = (size) => { list.size = Math.min(listRoom(), Math.max(LIST_SMALLEST, size)); };
$("strip-size").addEventListener("pointerdown", (e) => {
  const from = e.clientY, size = $("strip").offsetHeight, handle = $("strip-size"), after = holdView();
  e.preventDefault();
  handle.focus();
  handle.setPointerCapture(e.pointerId);
  const move = (m) => { setSize(size + from - m.clientY); sizeList(false); };
  const done = () => {
    handle.removeEventListener("pointermove", move);
    sizeList(true);
    after();
  };
  handle.addEventListener("pointermove", move);
  handle.addEventListener("lostpointercapture", done, { once: true });
});
$("strip-size").addEventListener("keydown", (e) => {
  const size = { ArrowUp: list.size + 20, ArrowDown: list.size - 20, Home: LIST_SMALLEST, End: listRoom() }[e.key];
  if (size === undefined) return;
  e.preventDefault();
  const after = holdView();
  setSize(size);
  sizeList(true);
  after();
});
window.addEventListener("resize", () => { if (!$("strip").hidden) { sizeList(false); drawLanes(); } });
threatbridge.listing = () => listTimer !== null || Boolean(latest.activity && forMap.has(latest.activity));
