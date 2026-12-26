// Saved maps, shared on the server or as a file, and the working map kept for a reload.
import { cfg, state } from "./state.js";
import { isText, pick, PROTOCOL_ALIASES } from "./text.js";
import { $, agrees, button, by, clickable, count, fail, keepFocus, listEntry, setStatus, some, statusEl } from "./base.js";
import { cy, hosts, links, OFF } from "./canvas.js";
import { getJSON, saveFile, write } from "./requests.js";
import { isPinned, isPlaced, placeNew, setPlaced } from "./layout.js";
import { groupNamed, groupSeats, regroup, savedSeat } from "./groups.js";
import { addNode, mergeEdge } from "./elements.js";
import { refreshMachines } from "./names.js";
import { clearLists, clearMap, mayDiscard, rememberInUrl, showBlankTime } from "./queries.js";
import { showStrip } from "./list.js";
import { renderFilters } from "./filters.js";
import { FLOW_MARK, marks, setMarks, showLocal } from "./marks.js";
import { refreshHiding } from "./hiding.js";
import { refreshPaths } from "./paths.js";
import { loadFlagged } from "./flagged.js";

// A map document (version 2) keeps the hosts and their positions, the connections, the
// highlights, the view and the toolbar, and the filters, the marks and the queries the map
// was built from (D19). Opening one takes only the fields below from it; version 1 too.
const MAP_VERSION = 2;
const NODE_FIELDS = ["anchor", "last", "root", "depth", "expandedIn", "expandedOut", "outside"];
const EDGE_FIELDS = ["first_seen", "last_seen", "open_from", "open_to", "bytes"];
const HIGHLIGHTS = ["up", "down", "line-selected", "faded", "attack", "attack-back", "route", "route-back"];
const SETTINGS = ["ip", "ts", "direction", "window", "range-from", "range-to", "order", "limit",
                  "route-src", "route-src-time", "route-dst", "route-dst-time"];
const QUERY_FIELDS = ["op", "ip", "ts", "direction", "time", "anchor", "last", "window", "limit", "order", "a", "b", "from", "to",
                      "src", "dst", "src_time", "dst_time", "id", "source", "target"];

const kept = (x) => x.classes().filter((c) => !["pointed", "grouped", "told"].includes(c));

function mapDocument() {
  return {
    version: MAP_VERSION, iocTime: state.iocTime,
    settings: Object.fromEntries(SETTINGS.map((id) => [id, $(id).value])),
    // A host in a group has no place of its own.
    nodes: hosts().map((n) => Object.assign({ id: n.id(), classes: kept(n) }, isPlaced(n) ? { position: n.position() } : {},
                                            pick(n.data(), NODE_FIELDS), isPinned(n) ? { pinned: true } : {})),
    groups: [...groupSeats()].map(([id, seat]) => Object.assign(groupNamed(id), seat)),
    edges: links().map((e) => Object.assign({ source: e.data("source"), target: e.data("target"),
                                                 direction: e.data("direction"), count: e.data("full").count,
                                                 ports: e.data("full").ports, protocols: e.data("full").protocols,
                                                 classes: kept(e) },
                                               e.data("full").sensors.length ? { sensors: e.data("full").sensors } : {},
                                               pick(e.data("full"), EDGE_FIELDS), pick(e.data(), ["client"]),
                                               e.data("full").whole ? {} : { partial: true },
                                               e.data("full").within ? { within: e.data("full").within } : {})),
    view: { zoom: cy.zoom(), pan: cy.pan() },
    filters: state.filters.slice(),
    marks: { hosts: marks.hosts, flows: marks.flows },
    queries: state.queries, evidence: state.madeFrom,
  };
}

function highlight(element, classes) {
  if (Array.isArray(classes)) element.addClass(classes.filter((c) => HIGHLIGHTS.includes(c)).join(" "));
}
const isMap = (doc) => doc && (doc.version === 1 || doc.version === MAP_VERSION) &&
  Array.isArray(doc.nodes) && Array.isArray(doc.edges);
export const maxFilters = () => cfg.max_filters || 20;     // 20: the server's, if /api/config failed

// Open a map document: draw it as saved, with its toolbar, filters and queries, and its own
// marks, shown until shared (D19).
async function openMap(doc, what, restoring) {
  if (!isMap(doc)) throw new Error(`${what} is not a ThreatBridge map`);
  clearMap();
  clearLists();
  const settings = doc.settings || {};
  for (const id of SETTINGS) if (isText(settings[id])) $(id).value = settings[id];
  showBlankTime();
  state.iocTime = isText(doc.iocTime) ? doc.iocTime : null;
  state.madeFrom = isText(doc.evidence) ? doc.evidence : undefined;
  drawSaved(doc);
  state.filters = doc.version !== 1 && Array.isArray(doc.filters) ? doc.filters.filter(isText).slice(0, maxFilters()) : [];
  renderFilters();
  state.queries = savedQueries(doc);
  if (!restoring || restoring.local) {       // a restored map shows the shared marks, unless it had its own
    state.localMap = restoring ? restoring.local : what;
    showLocal();
    setMarks(...savedMarks(doc));
  }
  for (const g of Array.isArray(doc.groups) ? doc.groups : []) savedSeat(g);
  regroup();
  placeNew(cy.nodes().not(OFF).filter((n) => !isPlaced(n)));   // hosts saved without a place
  showStrip();
  restoreView(doc.view || {});
  const root = cy.nodes("[?root]");
  if (root.nonempty() && !restoring) rememberInUrl(root.id());
  const gone = await refreshMachines().catch(() => []);
  refreshPaths(true).catch(fail);
  await refreshHiding();
  await loadFlagged();
  setStatus(`${restoring ? "Restored the map" : `Opened ${what}`}: ${hosts().length} host(s), ` +
            `${links().length} connection(s)${ofOther() ? ", from other evidence" : ""}` +
            (gone.length ? `. On the exclude list, and left out: ${some(gone)}` : ""));
}

// Whether the map was made from other evidence than the server has now (D50); not known of a map
// saved before maps kept this.
export const ofOther = () => !!(state.madeFrom && cfg.evidence && state.madeFrom !== cfg.evidence);

// ---- the working map, kept for a reload (D32): in this tab's session storage, with the
// page's address, and the evidence it was last worked on over. Reloading the same address restores
// it; another address starts afresh. Over other evidence it is only offered.
const WORKING = "threatbridge-working-map";
let offered = false;
let keepTimer = null;
export function keepWorking() {
  clearTimeout(keepTimer);
  keepTimer = setTimeout(() => {
    try {
      if (cy.nodes().nonempty()) {
        offered = false;
        sessionStorage.setItem(WORKING, JSON.stringify({ url: location.search, local: state.localMap, over: cfg.evidence, map: mapDocument() }));
      } else if (!offered) sessionStorage.removeItem(WORKING);
    } catch (_) { /* storage full or blocked: a reload starts afresh */ }
  }, 300);
}
cy.on("add remove position viewport", keepWorking);
cy.on("data", "node", keepWorking);             // expanded, and nobody new: the map stays as it was, its queries don't

export async function restoreWorking() {
  let saved = null;
  try { saved = JSON.parse(sessionStorage.getItem(WORKING) || "null"); } catch (_) { return false; }
  if (!saved || !isMap(saved.map) || !(location.search ? saved.url === location.search : saved.offered)) return false;
  const open = () => {
    history.replaceState(null, "", saved.url);
    return openMap(saved.map, "the working map", { local: isText(saved.local) ? saved.local : null });
  };
  if (saved.over === cfg.evidence || !cfg.evidence) { await open(); return true; }
  offered = true;
  try { sessionStorage.setItem(WORKING, JSON.stringify(Object.assign(saved, { offered }))); } catch (_) { /* as in keepWorking */ }
  history.replaceState(null, "", location.pathname);        // its address would ask for its host
  setStatus(`${statusEl.textContent ? `${statusEl.textContent}. ` : ""}The map open here before is from other evidence. `);
  statusEl.append(button("Open it", open));
  return true;
}

// A saved map's hosts, where they were, and its connections, with their highlights; what
// isn't well formed is left out.
function drawSaved(doc) {
  const onMap = (id) => isText(id) && cy.getElementById(id).nonempty();
  cy.batch(() => {
    for (const n of doc.nodes) if (isText(n.id) && n.id && !onMap(n.id)) savedHost(n);
    for (const e of doc.edges) if (onMap(e.source) && onMap(e.target)) highlight(savedEdge(e), e.classes);
  });
}

function savedHost(n) {
  const data = pick(n, NODE_FIELDS);
  const place = savedPlace(n.position);
  const node = addNode(n.id, data.anchor || null, data);
  if (place) {
    node.position(place);
    setPlaced(node);
    node.scratch("_pinned", n.pinned === true);     // dragged by the analyst: Fit leaves it there
  }
  highlight(node, n.classes);
}

function savedEdge(e) {
  const ports = Array.isArray(e.ports) ? e.ports.filter(Number.isInteger) : [];
  const protocols = Array.isArray(e.protocols)
    ? [...new Set(e.protocols.filter((p) => isText(p) && p.length > 0 && p.length <= 40)
      .map((p) => PROTOCOL_ALIASES[p] || p))] : [];
  const sensors = Array.isArray(e.sensors) ? [...new Set(e.sensors.filter(isText))] : [];
  const within = Array.isArray(e.within) && e.within.every((w) => Array.isArray(w) && w.length === 2 && w.every(isText)) ? e.within : null;
  const edge = mergeEdge(e.source, e.target, e.direction === "in" ? "in" : "out",
                         Object.assign(pick(e, EDGE_FIELDS), { count: Number.isFinite(e.count) ? e.count : 0, ports, protocols, sensors, within }),
                         e.partial === true ? null : ["", "\uffff"]);
  if (typeof e.client === "boolean") edge.data("client", e.client);
  return edge;
}

// A place in a saved map, null if there is none, or it is further out than any map reaches: so far that numbers
// are too coarse to put another host beside it.
const FARTHEST = 1e6;
export function savedPlace(p) {
  const { x, y } = p || {};
  return [x, y].every((v) => Number.isFinite(v) && Math.abs(v) <= FARTHEST) ? { x, y } : null;
}

// A saved view, if well formed; else the whole map.
function restoreView(view) {
  const pan = savedPlace(view.pan);
  if (Number.isFinite(view.zoom) && pan) {
    cy.viewport({ zoom: view.zoom, pan });
  } else {
    cy.fit(undefined, 40);
  }
}

// The queries a map was built from; for a map saved before them (version 1), its hosts and
// connections as drawn.
function savedQueries(doc) {
  if (doc.version !== 1 && Array.isArray(doc.queries)) {
    const lacks = (q) => (Array.isArray(q.incomplete) ? q.incomplete.filter(isText) : []);
    return doc.queries.filter((q) => q && typeof q === "object" && isText(q.op) && (q.op !== "node" || isText(q.id)))
      .map((q) => Object.assign(pick(q, QUERY_FIELDS), q.op === "node" ? { data: pick(q.data || {}, NODE_FIELDS) } : {},
                                lacks(q).length ? { incomplete: lacks(q) } : {}));
  }
  return [...hosts().map((n) => ({ op: "node", id: n.id(), data: pick(n.data(), NODE_FIELDS) })),
          ...links().map((e) => ({ op: "edge", source: e.data("source"), target: e.data("target"),
                                      direction: e.data("direction"), from: e.data("open_from"), to: e.data("open_to") }))
            .filter((q) => q.from)];
}

// A map's own marks, [hosts, flows], those well formed.
function savedMarks(doc) {
  const saved = (doc.version !== 1 && doc.marks) || {};
  const list = (v) => (Array.isArray(v) ? v : []);
  const isFlow = (f) => f && isText(f.src) && isText(f.dst) && isText(f.start) && Number.isInteger(f.sport) &&
    Number.isInteger(f.dport) && isText(f.proto);
  return [list(saved.hosts).filter((h) => h && isText(h.ip))
            .map((h) => ({ ip: h.ip, time: isText(h.time) ? h.time : null,
                           since: isText(h.since) ? h.since : null, note: isText(h.note) ? h.note : "" })),
          list(saved.flows).filter(isFlow).map((f) => pick(f, FLOW_MARK))];
}

export function renderSessions(list) {
  count("sessions", list.length);
  const ul = $("session-list");
  const items = list.map((saved) => {
    const li = listEntry(saved.name, savedText(saved), "Delete", () => deleteSession(saved));
    li.firstChild.className = "session";     // click the name to open it
    clickable(li.firstChild, () => openSession(saved.name).catch(fail));
    return li;
  });
  keepFocus(ul, () => ul.replaceChildren(...items));
}
const savedText = (map) => `saved ${map.saved}${by(map)}`;

// Saved for everyone; a name already taken is replaced only once the analyst agrees. If someone saves under it
// meanwhile, the question comes again (D56).
async function saveSession(name, there) {
  try {
    const r = await write("/api/sessions", "POST", Object.assign({ name, map: mapDocument() }, there ? { replaces: there.saved } : {}));
    renderSessions(r.sessions);
    setStatus(`${there ? "Replaced" : "Saved"} the map "${r.name}" for everyone`);
  } catch (err) {
    if (err.status !== 409 || !err.there) throw err;
    if (!agrees(`Replace the saved map "${name}", ${savedText(err.there)}?`)) throw err;
    await saveSession(name, err.there);
  }
}

async function openSession(name) {
  if (!mayDiscard(`open "${name}"`)) return;
  const r = await getJSON(`/api/sessions?${new URLSearchParams({ name })}`);
  $("session-name").value = r.name;
  await openMap(r.map, `"${r.name}" (saved ${r.saved})`);
}

async function deleteSession(map, again = "") {
  const { name, saved } = map;
  if (!agrees(`${again}Delete the saved map "${name}", ${savedText(map)}, for everyone?`)) return;
  try {
    const r = await write("/api/sessions", "DELETE", { name, saved });
    renderSessions(r.sessions);
    setStatus(`Deleted the saved map "${name}"`);
  } catch (err) {
    if (err.status !== 409) throw err;
    await deleteSession(err.there, "It has been saved again meanwhile. ");
  }
}

$("session-form").addEventListener("submit", (e) => {
  e.preventDefault();
  const name = $("session-name").value.trim();
  if (!name) { setStatus("Enter a name for the map", true); return; }
  saveSession(name).catch(fail);
});

$("session-download").addEventListener("click", () => {
  const name = $("session-name").value.trim() || cy.nodes("[?root]").map((n) => n.id())[0] || "map";
  saveFile(new Blob([JSON.stringify(mapDocument(), null, 1)], { type: "application/json" }),
           `threatbridge-${name}.json`.replace(/[^\w.-]+/g, "_"));
  setStatus("Saved the map to a file");
});

$("session-open").addEventListener("click", () => $("session-file").click());
$("session-file").addEventListener("change", async (e) => {
  const file = e.target.files[0];
  e.target.value = "";
  if (!file || !mayDiscard(`open ${file.name}`)) return;
  let doc = null;
  try { doc = JSON.parse(await file.text()); } catch (_) { /* reported below */ }
  openMap(doc, file.name).catch(fail);
});
