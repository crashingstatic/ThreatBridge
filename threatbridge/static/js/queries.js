// The queries the map is built from: each is logged, to re-run with the filters.
import { cfg, state } from "./state.js";
import { isText } from "./text.js";
import { $, agrees, fail, setStatus } from "./base.js";
import { cy, hosts, links } from "./canvas.js";
import { ask, askMap, dropRequests, getJSON, params, withRange } from "./requests.js";
import { fitView } from "./view.js";
import { isPinned, isPlaced, relayout, setPlaced, settle } from "./layout.js";
import { groupedText, groupSeats, seats } from "./groups.js";
import { addNode, contact, contacts, mergeEdge } from "./elements.js";
import { clearHighlight } from "./highlight.js";
import { list } from "./list.js";
import { renderFilters } from "./filters.js";
import { excludedOf } from "./excludes.js";
import { drawLine } from "./line.js";
import { compromised, leaveLocal, markEdges, marks } from "./marks.js";
import { refreshHiding } from "./hiding.js";
import { refreshPaths, showRoutes } from "./paths.js";
import { loadFlagged } from "./flagged.js";
import { drawContacts } from "./contacts.js";
import { keepWorking } from "./maps.js";

// The toolbar's Window, N and peer order, as a query uses them.
export function settingsNow() {
  return { window: $("window").value.trim(), limit: $("limit").value.trim(), order: $("order").value };
}

// direction "in": peer -> host; "out": host -> peer. time: "before" its last contact or "after"
// its first; by default inbound looks back and outbound forward.
export const defaultTime = (direction) => (direction === "in" ? "before" : "after");

// Where a map with no time typed starts looking, in the box for it.
export function showBlankTime() {
  if (cfg.case) $("ts").placeholder = `blank = ${$("direction").value === "out" ? "start" : "end"} of data`;
}
$("direction").addEventListener("change", showBlankTime);

// The directions of a query: "both" is two of them (D48).
const directions = (direction) => (direction === "both" ? ["in", "out"] : [direction]);

export async function expand(ip, direction, time) {
  const node = cy.getElementById(ip);
  const [anchor, last] = node.nonempty() ? contacts(node) : [$("ts").value.trim()];
  const asked = directions(direction).map((way) => Object.assign(
    { op: "expand", ip, direction: way, time: time || defaultTime(way), anchor, last }, settingsNow()));
  sayAsking(asked);
  const found = [];
  for (const q of asked) {
    const r = await logged(q);
    draw(q, r);
    found.push(r);
  }
  relayout();
  setStatus(expansionText(found) + groupedText(ip), false, found.some((r) => r.truncated));
}

function sayAsking(asked) {
  const ways = asked.map((q) => `${q.direction === "in" ? "inbound" : "outbound"} ` +
                                `(${(q.time || defaultTime(q.direction)) === "before" ? "past" : "future"})`);
  setStatus(`Querying ${ways.join(" and ")} for ${asked[0].ip}…`);
}

// Log a query of the map shown, and get its answer. One that fails leaves the log, unless the
// map made since with other filters has it (requery).
export async function logged(q, what) {
  const log = state.queries;
  log.push(q);
  try {
    return await answerTo(q, (path, fields) => askMap(path, params(fields), what));
  } catch (err) {
    if (!err.replaced && log.includes(q)) log.splice(log.indexOf(q), 1);
    throw err;
  }
}

// What the server answers to a logged query, asked with get(path, fields); null if it is nothing
// to ask.
export async function answerTo(q, get) {
  switch (q.op) {
    case "root": {
      // The server says what the host's address and time are; its time bounds the SOC pivots.
      const looksBack = (q.time || defaultTime(q.direction)) === "before";
      const { ip, anchor } = await get("/api/resolve", { ip: q.ip, direction: looksBack ? "in" : "out", ts: q.ts });
      return answerTo(Object.assign({}, q, { op: "expand", ip, anchor }), get);
    }
    case "expand":
      return get("/api/neighbors", { ip: q.ip, direction: q.direction, time: q.time || defaultTime(q.direction),
                                     window: q.window, limit: q.limit, order: q.order, ts: q.anchor, ts_last: q.last });
    case "threatline": return get("/api/threatline", { a: q.a, b: q.b, from: q.from, to: q.to, window: q.window });
    case "routes": return get("/api/paths", { src: q.src, dst: q.dst, window: q.window, src_time: q.src_time,
                                              dst_time: q.dst_time });
    case "contacts": return get("/api/contacts", { target: q.target, limit: q.limit });
    // One connection: added from a list, or of a map saved before filters (version 1), as drawn.
    case "edge": return get("/api/edge", { src: q.source, dst: q.target, from: q.from, to: q.to });
    default: return null;
  }
}

// What the answers lack that the map was made from (D58): said for as long as it is on screen.
export const lacking = () => [...new Set(state.queries.flatMap((q) => q.incomplete || []))];
export const incompleteText = (what, lacks) => (lacks && lacks.length ? `${what} may be incomplete: ${lacks.join("; ")}.` : "");
export function tellIncomplete() {
  const lacks = lacking();
  $("incomplete").textContent = incompleteText("The map", lacks);
  $("strip-lacks").textContent = incompleteText("The bars", (list.lacks || []).filter((text) => !lacks.includes(text)));
}

// Put a query's answer on the map.
export const answered = new WeakMap();        // what the queries drawn were answered, for the report (D31)
export function draw(q, r) {
  answered.set(q, r);
  if (r && r.incomplete && r.incomplete.length) q.incomplete = r.incomplete; else delete q.incomplete;
  tellIncomplete();
  if (q.op === "routes") { showRoutes(r); return; }
  cy.batch(() => {
    switch (q.op) {
      case "root":
        state.iocTime = r.anchor;
        addNode(r.ip, r.anchor, { root: true, depth: 0 });
        drawExpansion(r);
        break;
      case "expand": drawExpansion(r); break;
      case "threatline": drawLine(r); break;
      case "contacts": drawContacts(r); break;
      case "edge":
        if (!r.count) break;
        for (const ip of [q.source, q.target]) addNode(ip, r.open_from || r.first_seen, {}, r.open_to || r.last_seen);
        mergeEdge(q.source, q.target, q.direction, r, [q.from, q.to || q.from]).data("client", false);   // asked for by itself
        break;
      case "node": addNode(q.id, q.data.anchor || null, q.data); break;    // a version 1 map's host
      case "remove": cy.getElementById(q.ip).not("[?root]").remove(); break;
      default:
    }
  });
}

// A host's peers, as hosts and connections.
function drawExpansion(res) {
  const inbound = res.direction === "in";
  const host = addNode(res.ip, null, { depth: 0 });
  const depth = (host.data("depth") || 0) + 1;
  if (!host.data("anchor")) contact(host, res.anchor, res.anchor);
  host.data(inbound ? "expandedIn" : "expandedOut", true);
  for (const p of res.peers) {
    // The next hop follows on from when this one could be made.
    addNode(p.peer, p.open_from || p.first_seen, { depth, outside: p.outside }, p.open_to || p.last_seen);
    const [src, dst] = inbound ? [p.peer, res.ip] : [res.ip, p.peer];
    const e = mergeEdge(src, dst, res.direction, p, [res.start, res.end]);
    // An ordinary client (D53), unless something else was found of it before.
    if (inbound && e.data("client") !== false) e.data("client", p.ordinary === true);
  }
}

// What the searches for a host's peers, one for each direction asked for, found.
function expansionText(found) {
  const { ip } = found[0], isAbsent = (r) => r.nothing && !r.nothing.seen;
  if (found.every(isAbsent)) return `${ip} is not in the evidence`;
  if (found.length === 1) return `${ip}: ${found[0].peers.length ? "showing " : ""}${peersText(found[0])}`;
  return `${ip}: ${found.map((r) => `${r.direction === "in" ? "inbound" : "outbound"}: ${peersText(r, true)}`).join(" · ")}`;
}

// `both`: the other direction is told of beside this one.
function peersText(r, both) {
  if (r.start > r.end) return "the window is outside the time range";
  if (!r.peers.length) return nobodyText(r, `, ${r.start} → ${r.end}`, both);
  return `${r.order === "bottom" ? "rarest" : "top"} ${r.peers.length}${r.order === "bytes" ? " by volume" : ""}` +
    (r.distinct_peers != null ? ` of ${r.distinct_peers} distinct peer(s)` : "") + `, ${r.start} → ${r.end}` +
    (r.unknown_bytes ? `, volume not known of ${r.unknown_bytes}` : "") +
    (!r.truncated ? "" : r.order === "top" ? " — WARNING: other hosts may have more connections than the last of these"
      : " — WARNING: scan hit the peer cap; the list may be incomplete");
}

// Why a search for a host's peers found nobody (D48). `when`: the time searched, as text.
export function nobodyText(r, when, both) {
  const why = r.nothing || {}, inbound = r.direction === "in", span = (s) => `${s.first} → ${s.last}`;
  const parts = [
    why.hidden ? `the filters or the exclude list hide the ${why.hidden} host(s) ${inbound ? "that connected to it" : "it connected to"}`
      : why.stopped ? (inbound ? "nobody got through to it" : "it got through to nobody")
        : inbound ? "nobody connected to it" : "it connected to nobody"];
  parts[0] += when;
  if (why.stopped) parts.push(inbound ? `${why.stopped} host(s) tried` : `it tried ${why.stopped} host(s)`);
  if (why.other_way && !both) parts.push(inbound ? `it connected to ${why.other_way} host(s)` : `${why.other_way} host(s) connected to it`);
  if (why.this_way) parts.push(`${inbound ? "connections to it" : "its connections"}: ${span(why.this_way)}`);
  else if (why.seen && !why.hidden && !why.stopped && !why.other_way) parts.push(`seen ${span(why.seen)}`);
  return parts.join("; ");
}

// Whether the map on screen may go: yes unless it was worked on beyond its first expansion
// (or opened from a file or the saved maps) and the analyst says no (D32).
export function mayDiscard(then) {
  const count = hosts().length;
  return !(count && (state.queries.some((q) => q.op !== "root") || state.localMap)) ||
    agrees(`Discard this map (${count} host${count === 1 ? "" : "s"}) and ${then}?`);
}

// The map being made, until it takes the place of the one shown (D46): {queries, filters, again}.
// again(filters): start making it over with other filters.
export let coming = null;
// The filters the analyst has asked for, shown yet or not.
export const filtersAsked = () => (coming || { filters: state.filters }).filters;

// The answers to a new map's queries, Map(query -> answer), asked for one after the other, with
// those logged meanwhile. A query the server refuses has the error for its answer; anything else
// that goes wrong ends it all, as does a newer map.
async function prepare(next, marked) {
  if (coming) coming.controller.abort();
  coming = next;
  next.controller = new AbortController();
  const as = { filters: next.filters, marks: marked };
  // A host's time is asked for once: "now" is the same moment for both directions.
  const resolved = new Map();
  const resolve = (url) => {
    if (!resolved.has(url)) resolved.set(url, getJSON(url, undefined, next.controller));
    return resolved.get(url);
  };
  const get = (path, fields) => (path === "/api/resolve" ? resolve(`${path}?${params(fields)}`)
    : ask(path, params(fields), null, next.controller, as));
  const answers = new Map();
  // Of the hosts asked about by name, those on the exclude list by now: they don't come back.
  const off = excludedOf(next.queries.filter((q) => q.op !== "root").flatMap(hostsAsked)).catch(() => new Set());
  try {
    for (let q; (q = next.queries.find((x) => !answers.has(x)));) {
      answers.set(q, await answerTo(q, get).catch((err) => {
        if (err.status === 400) return err;
        throw err;
      }));
      if (coming !== next) throw new Error("No longer wanted");
    }
    next.off = await off;
    if (coming !== next) throw new Error("No longer wanted");
    return answers;
  } catch (err) {
    throw Object.assign(err, { late: coming !== next });
  } finally {
    if (coming === next) coming = null;
  }
}

const hostsAsked = (q) => [q.ip, q.id, q.source, q.target].filter(isText);

// Take the map shown away, for another one. What it was still waiting for is given up.
export function clearMap() {
  dropRequests();
  if (coming) coming.controller.abort();
  coming = null;
  clearHighlight();
  cy.elements().remove();
  seats.clear();
  state.detailsFor = state.flowsFor = state.lastFlows = null;
  $("detail-body").replaceChildren();            // of the old map
  state.madeFrom = cfg.evidence;
}

// What the side panel tells of a map's own queries, for a map that has none of them.
export function clearLists() {
  state.shownRoutes = null;
  for (const id of ["route-summary", "route-list", "contact-summary", "contact-list"]) $(id).replaceChildren();
}

// Map: a fresh map, with the shared marks again (D19) and the filters still applied.
// `at`: the time to look from, and "before" if both directions look back from it.
export async function start(at = { ts: $("ts").value.trim() }) {
  const ip = $("ip").value.trim();
  if (!ip) { setStatus("Enter an IP address", true); return; }
  if (!mayDiscard(`start a new one from ${ip}`)) return;
  // Both directions with no time to look from: the last Window of what can be shown.
  const direction = $("direction").value, back = direction === "both" && (at.time || !at.ts);
  const asked = directions(direction).map((way) => Object.assign(
    { op: "root", ip, ts: at.ts, direction: way, ...(back ? { time: "before" } : {}) }, settingsNow()));
  await startWith(asked, filtersAsked()).catch(fail);
}

async function startWith(asked, wanted) {
  const next = { queries: asked.slice(), filters: wanted, again: (other) => startWith(asked, other) };
  sayAsking(asked);
  const answers = await prepare(next, null), found = asked.map((q) => answers.get(q));
  const refused = found.find((r) => r instanceof Error);
  if (refused) throw refused;
  clearMap();
  clearLists();
  if (state.localMap) leaveLocal();
  state.queries = next.queries;
  state.filters = wanted;
  renderFilters();
  asked.forEach((q, i) => draw(q, found[i]));
  relayout();
  setStatus(expansionText(found) + groupedText(found[0].ip), false, found.some((r) => r.truncated));
  rememberInUrl(found[0].ip);
  refreshPaths(true).catch(fail);
  await loadFlagged();
}

// The map's root and settings in the page's URL, so a reload or a shared link reopens it.
export function rememberInUrl(ip) {
  const q = withRange(new URLSearchParams({ ip, ts: state.iocTime || "", dir: $("direction").value,
                                            window: $("window").value.trim(), order: $("order").value }));
  if (state.queries.some((r) => r.op === "root" && r.time)) q.set("time", "before");
  history.replaceState(null, "", `?${q}`);
  keepWorking();                             // the working map is kept with the address it has now
}

// Make the map again with the filters `wanted` (D17): ask its queries, and once every answer is
// there, draw them and lay it out. Until then the map and the filters stay as they are. Marked
// hosts on the map stay, even with no flow left; with filters, other hosts left with no
// connection go.
export async function requery(wanted) {
  if (coming && coming.again) return coming.again(wanted);
  const plural = (n) => `${n} quer${n === 1 ? "y" : "ies"}`, asked = state.queries.filter((q) => q.op !== "remove").length;
  setStatus(`Re-running ${plural(asked)} with ${wanted.length} filter(s)…`);
  const next = { queries: state.queries, filters: wanted }, answers = await prepare(next, state.localMap && marks);
  const keep = hosts().filter((n) => compromised.has(n.id())).map((n) => [n.id(), contacts(n)]);
  const places = new Map(hosts().filter(isPlaced).map((n) => [n.id(), Object.assign({}, n.position())]));
  const pinned = new Set(hosts().filter(isPinned).map((n) => n.id())), groups = groupSeats();
  clearMap();
  for (const [id, seat] of groups) seats.set(id, seat);
  state.filters = wanted;
  renderFilters();
  const refused = [];
  for (const q of state.queries) {
    const r = answers.get(q), excluded = q.op !== "root" && hostsAsked(q).find((ip) => next.off.has(ip));
    if (excluded) { if (q.op !== "remove") refused.push(`${excluded} is on the exclude list`); }
    else if (r instanceof Error) refused.push(r.message);
    else draw(q, r);
  }
  for (const [ip, [first, last]] of keep) if (cy.getElementById(ip).empty()) addNode(ip, first || null, {}, last);
  if (state.filters.length) {
    hosts().filter((n) => n.degree() === 0 && !compromised.has(n.id()) && !n.data("root")).remove();
  }
  for (const [ip, pos] of places) {                 // the hosts still on the map keep their places
    const n = cy.getElementById(ip);
    if (n.nonempty()) { n.position(pos); setPlaced(n); n.scratch("_pinned", pinned.has(ip)); }
  }
  markEdges();
  relayout();
  settle();
  fitView();
  refreshPaths(true).catch(fail);
  await loadFlagged();
  await refreshHiding();
  setStatus(`Re-ran ${asked - refused.length} of ${plural(asked)} with ` +
            `${state.filters.length} filter(s): ${hosts().length} host(s), ${links().length} connection(s)` +
            (refused.length ? `. Left out: ${refused[0]}${refused.length > 1 ? `, and ${refused.length - 1} more` : ""}` : ""));
  return null;
}
