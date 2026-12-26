// The keyboard (D33): the selected host or connection's menu with the context-menu key or
// Shift+F10. On the map the arrow keys select the next host that way, Enter expands the selected
// host, as a double click does, and traces the selected connection, and Escape is a click beside
// them. Find host selects a host. Connections are in the list under the map.
import { cfg, state } from "./state.js";
import { $, agrees, fail, menu, setStatus } from "./base.js";
import { cy, hosts, isGroup, linksOf, OFF } from "./canvas.js";
import { fitView } from "./view.js";
import { settle, tidy } from "./layout.js";
import { openGroup, takeOut } from "./groups.js";
import { contactsShown } from "./elements.js";
import { clearHighlight, protocolSelect, refreshProtocols } from "./highlight.js";
import { expand, start } from "./queries.js";
import { edgeDetails, nodeDetails } from "./details.js";
import { connectionMenu, enterMenu, hideMenu, hostMenu, showMenu } from "./menu.js";
import { showThreatLine } from "./line.js";
import { compromised, confirmUnmark, markCompromised } from "./marks.js";
import { hidingDue } from "./hiding.js";
import { refreshPaths } from "./paths.js";
import { loadFlagged } from "./flagged.js";

const typing = (t) => t && (t.closest("input, textarea, select") || t.isContentEditable);
document.addEventListener("keydown", (e) => {
  if (!(e.key === "ContextMenu" || (e.shiftKey && e.key === "F10")) || typing(e.target) || !menu.hidden) return;
  const row = e.target.closest && e.target.closest("#strip-rows tr");
  if (row) {
    const at = row.getBoundingClientRect();
    e.preventDefault();
    connectionMenu(cy.getElementById(row.dataset.edge), at.left + 20, at.bottom, true);
    return;
  }
  const chosen = cy.$(":selected").not(OFF).first();
  const box = $("cy").getBoundingClientRect();
  if (chosen.empty()) {                      // nothing selected: the map's own menu, if it has the focus
    if (document.activeElement !== $("cy")) return;
    e.preventDefault();
    mapMenu(box.left + box.width / 2, box.top + box.height / 2, true);
    return;
  }
  e.preventDefault();
  const p = chosen.isNode() ? chosen.renderedPosition() : chosen.renderedMidpoint();
  (chosen.isNode() ? hostMenu : connectionMenu)(chosen, box.left + p.x, box.top + p.y, true);
});
const WAYS = { ArrowRight: [1, 0], ArrowLeft: [-1, 0], ArrowDown: [0, 1], ArrowUp: [0, -1] };
// The host nearest to what is selected, that way: at most as far to the side as along. With nothing
// selected, the IOC host.
function hostTowards([x, y]) {
  const drawn = cy.nodes().not(OFF), from = cy.$(":selected").not(OFF).first();
  if (from.empty()) return drawn.filter("[?root]").nonempty() ? drawn.filter("[?root]").first() : drawn.first();
  const at = from.isNode() ? from.position() : from.midpoint(), off = (n) => [n.position("x") - at.x, n.position("y") - at.y];
  const there = drawn.not(from).filter((n) => {
    const [dx, dy] = off(n), along = dx * x + dy * y;
    return along > 0 && Math.abs(dx * y - dy * x) <= along;
  });
  return there.empty() ? there : there.min((n) => Math.hypot(...off(n))).ele;
}

export function chooseHost(n) {
  cy.$(":selected").unselect();
  n.select();
  const p = n.renderedPosition();
  if (p.x < 0 || p.y < 0 || p.x > cy.width() || p.y > cy.height()) cy.center(n);
  n.emit("tap");
}

// Cytoscape takes the focus from the page when the map is clicked: the keyboard goes on from there.
cy.on("tap cxttap", (evt) => { if (evt.originalEvent) $("cy").focus({ preventScroll: true }); });
$("cy").addEventListener("keydown", (e) => {
  if (!menu.hidden) { enterMenu(e); return; }
  if (WAYS[e.key] && !e.shiftKey && !e.ctrlKey && !e.altKey && !e.metaKey) {
    e.preventDefault();
    const n = hostTowards(WAYS[e.key]);
    if (n.nonempty()) chooseHost(n);
    return;
  }
  if (e.key === "Escape") { cy.$(":selected").unselect(); clearHighlight(); return; }
  if (e.key !== "Enter") return;
  const chosen = cy.$(":selected").not(OFF).first();
  if (chosen.empty()) return;
  e.preventDefault();
  if (chosen.isNode()) openUp(chosen); else chosen.emit("tap");
});

function findHost() {
  const text = $("find-host").value.trim();
  if (!text) return;
  const shown = hosts().not(".mark-hidden");
  const want = text.toLowerCase(), named = (m) => (m.data("names") || []).map((x) => x.name.toLowerCase());
  const n = [(m) => m.id() === want, (m) => named(m).includes(want), (m) => m.id().startsWith(want),
             (m) => named(m).some((name) => name.startsWith(want))]
    .map((fits) => shown.filter(fits).first()).find((found) => found.nonempty()) || cy.collection();
  if (n.empty()) { setStatus(`${text} is not on the map`); return; }
  takeOut(n.id());
  cy.center(n);
  $("cy").focus();
  setStatus(`Selected ${n.id()}`);
}
$("find-host").addEventListener("keydown", (e) => { if (e.key === "Enter") findHost(); });

// Remove from map asks first (owner, 2026-11-25). It changes only this map: other analysts'
// maps, the shared lists and saved maps keep the host.
export function removeHost(n) {
  if (n.data("root")) return;
  const count = linksOf(n).length;
  if (!agrees(`Remove ${n.id()}${count ? ` and its ${count} connection${count === 1 ? "" : "s"}` : ""} ` +
                      "from the map?")) return;
  state.queries.push({ op: "remove", ip: n.id() });
  n.remove();
  settle();
  fitView();
}

export function compromiseItems(n) {
  if (compromised.has(n.id())) {
    return [{ label: "Unmark compromised", action: () => confirmUnmark(n.id()) }];
  }
  const items = contactsShown(n).map((time) => ({ label: `Mark compromised at ${time}`,
                                             action: () => markCompromised(n.id(), time) }));
  items.push({ label: "Mark compromised (time unknown)", action: () => markCompromised(n.id(), "") });
  return items;
}

// A click selects, a double click expands (owner, 2026-12-25). Neither a click on a connection
// nor what it lights up adds hosts (D46).
cy.on("tap", "node, edge", () => { $("panel").scrollTop = 0; });       // where the details are
cy.on("tap", "node", (evt) => nodeDetails(evt.target));
// A double click is two clicks on one host within DOUBLE_CLICK ms. Cytoscape's own pairs any two quick
// clicks, right ones too, wherever they were.
const DOUBLE_CLICK = 400;
let clicked = { on: null, at: 0 };
cy.on("tap cxttap", (evt) => {
  if (!evt.originalEvent) return;
  const at = evt.originalEvent.timeStamp, twice = evt.type === "tap" && evt.target === clicked.on && at - clicked.at <= DOUBLE_CLICK;
  clicked = { on: twice || evt.type !== "tap" ? null : evt.target, at };
  if (twice && evt.target !== cy && evt.target.isNode()) openUp(evt.target);
});
function openUp(n) {
  if (isGroup(n)) openGroup(n); else expand(n.id(), $("direction").value).catch(fail);
}
cy.on("tap", "edge", (evt) => {
  edgeDetails(evt.target);
  if (cfg.analysis && !isGroup(evt.target)) showThreatLine(evt.target).catch(fail);
});
cy.on("tap", (evt) => { if (evt.target === cy) { hideMenu(); clearHighlight(); } });
// The map's own menu (right-click its background): lay it out again, or bring it back into
// view after zooming or panning by hand.
function mapMenu(x, y, fromKeyboard) {
  showMenu(x, y, [{ label: "Tidy", action: tidy }, { label: "Fit", action: fitView }], fromKeyboard);
}
cy.on("cxttap", (evt) => { if (evt.target === cy) mapMenu(evt.originalEvent.clientX, evt.originalEvent.clientY); });
document.addEventListener("click", (e) => { if (!menu.contains(e.target)) hideMenu(); });
document.addEventListener("keydown", (e) => { if (e.key === "Escape") hideMenu(); });

$("go").addEventListener("click", () => start());
$("tidy").addEventListener("click", tidy);
// Clear resets the protocol preview, nothing else (D18).
$("clear").addEventListener("click", () => { protocolSelect.value = ""; refreshProtocols(); });
// Enter in the host or its time maps it. In the Window, N or the time range it changes only
// what is asked next, and what follows every change: the attack paths, what the marks keep, and
// the beacons and long connections (D32).
for (const id of ["ip", "ts"]) {
  $(id).addEventListener("keydown", (e) => { if (e.key === "Enter") start(); });
}
for (const id of ["window", "range-from", "range-to"]) {
  $(id).addEventListener("keydown", (e) => {
    if (e.key !== "Enter") return;
    refreshPaths(true).catch(fail);
    hidingDue();
    if (id !== "window") loadFlagged().catch(fail);
  });
}
