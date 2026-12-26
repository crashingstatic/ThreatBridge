// A host's ordinary clients drawn as one (D53): GROUP_LEAST or more that the server says do what the
// others do, on the map only for their connection to it, and nothing else about them known: not marked,
// on a path, a beacon, a long connection or expanded. Only hosts not on the map yet are grouped: one
// that is drawn stays, until the analyst asks for the group. The hosts and their connections are still
// there, not drawn (class "grouped"); a group is one more host and connection, with "clients" for data.
import { state } from "./state.js";
import { bytesText, isText, protocolName, volume } from "./text.js";
import { $, agrees, el, listEntry, setStatus } from "./base.js";
import { cy, hosts, links, linksOf } from "./canvas.js";
import { allInView, fitView } from "./view.js";
import { isPinned, isPlaced, relayout, setPlaced, settle } from "./layout.js";
import { shown } from "./elements.js";
import { shortName } from "./names.js";
import { showDetails } from "./details.js";
import { showMenu } from "./menu.js";
import { chooseHost } from "./keyboard.js";
import { savedPlace } from "./maps.js";

const GROUP_LEAST = 20;
export const seats = new Map();       // group -> its place, {position, pinned}: for one that comes back
const groupId = (g) => ["group", g.host, g.outside ? "outside" : "", g.look].join("|");
const seatOf = (n) => (isPlaced(n) ? { position: Object.assign({}, n.position()), pinned: isPinned(n) } : null);
export const groupText = (n) => n.data("label");

// The groups drawn and their places; one of them by its id; a saved map's, if well formed.
export const groupSeats = () => new Map(cy.nodes("[?clients]").map((n) => [n.id(), seatOf(n)]));
export const groupNamed = (id) => { const [, host, outside, look] = id.split("|"); return { host, outside: Boolean(outside), look }; };
export function savedSeat(g) {
  if (!g || !isText(g.host) || !["", "suspect", "suspect called-back"].includes(g.look)) return;
  const position = savedPlace(g.position);
  seats.set(groupId(g), position && { position, pinned: g.pinned === true });
}

// The group a connection's source belongs to, null if to none.
function groupOf(e) {
  const n = e.source(), d = n.data();
  if (!e.data("client") || e.data("beacon") || e.data("long") || e.is(".mark-hidden, .marked, .joining, .attack, .route") ||
      isPlaced(n) || n.scratch("_apart") || d.root || d.compromised || d.expandedIn || d.expandedOut ||
      linksOf(n).not(".mark-hidden").length !== 1) return null;
  const look = ["suspect", "called-back"].filter((c) => e.hasClass(c)).join(" ");
  return { host: e.target().id(), outside: Boolean(d.outside), look };
}

// Draw the groups there are now. Whether that adds something to what is drawn, or takes something away.
export function regroup() {
  const found = new Map(), inside = new Set();
  for (const e of links("[?client]")) {
    const g = groupOf(e), id = g && groupId(g);
    if (!g) continue;
    if (!found.has(id)) found.set(id, Object.assign(g, { edges: [] }));
    found.get(id).edges.push(e);
  }
  for (const [id, g] of found) {
    if (g.edges.length < (seats.has(id) || cy.getElementById(id).nonempty() ? 2 : GROUP_LEAST)) found.delete(id);
    else for (const e of g.edges) inside.add(e.source().id());
  }
  let changed = false;
  cy.batch(() => {
    for (const n of hosts()) {
      if (inside.has(n.id()) === n.hasClass("grouped")) continue;
      n.union(linksOf(n)).toggleClass("grouped", inside.has(n.id()));
      changed = true;
    }
    const gone = cy.nodes("[?clients]").filter((n) => !found.has(n.id()));
    for (const n of gone) seats.set(n.id(), seatOf(n));
    for (const [id, g] of found) {
      const [node, edge] = groupData(id, g), old = cy.getElementById(id);
      if (old.nonempty()) {
        for (const [x, d] of [[old, node], [cy.getElementById(edge.id), edge]]) {
          if (Object.keys(d).some((k) => JSON.stringify(d[k]) !== JSON.stringify(x.data(k)))) x.data(d);
        }
        continue;
      }
      // It comes where it was, or where these clients were when their connections looked otherwise.
      const same = groupId(Object.assign({}, g, { look: "" }));
      const before = seats.has(id) ? id : [...seats.keys()].reverse().find((x) => x.startsWith(same) && seats.get(x));
      const n = cy.add({ group: "nodes", data: node }), seat = seats.get(before);
      cy.add({ group: "edges", data: edge, classes: g.look });
      if (seat) { n.position(seat.position); setPlaced(n); n.scratch("_pinned", seat.pinned); }
      seats.delete(before);
      changed = true;
    }
    gone.remove();
  });
  lightGroups();
  return changed;
}

// What a group and its connection show: of all its hosts together.
function groupData(id, g) {
  const each = g.edges.map((e) => e.data()), times = (k) => each.map((d) => d[k]).filter((t) => t).sort();
  const volumes = each.map((d) => d.bytes).filter((v) => v != null), used = new Map();
  for (const d of each) for (const port of d.ports) used.set(port, (used.get(port) || 0) + 1);
  const all = { count: each.reduce((sum, d) => sum + d.count, 0), bytes: volumes.length ? volumes.reduce((a, b) => a + b) : null,
                ports: [...used].sort((a, b) => b[1] - a[1] || a[0] - b[0]).slice(0, 5).map(([port]) => port),
                protocols: [...new Set(each.flatMap((d) => d.protocols))].sort(),
                first_seen: times("first_seen")[0], last_seen: times("last_seen").pop(),
                open_from: times("open_from")[0], open_to: times("open_to").pop() };
  const clients = g.edges.map((e) => e.source().id()).sort((a, b) => a.localeCompare(b, "en", { numeric: true }));
  const node = { id, clients, host: g.host, outside: g.outside, look: g.look, anchor: all.open_from || all.first_seen || null,
                 label: `${clients.length} ${g.outside ? "outside " : ""}clients`,
                 depth: Math.min(...g.edges.map((e) => e.source().data("depth") ?? 1e9)) };
  return [node, Object.assign({ id: `${id}->${g.host}`, source: id, target: g.host, direction: "in", clients }, shown(all))];
}

// A group is lit up when one of its hosts is, and faded when they all are.
export function lightGroups() {
  for (const n of cy.nodes("[?clients]")) {
    const members = cy.collection(n.data("clients").map((ip) => cy.getElementById(ip)[0]).filter((m) => m));
    for (const [x, of] of [[n, members], [n.connectedEdges(), members.connectedEdges("[!clients]")]]) {
      for (const c of ["up", "down", "line-selected"]) x.toggleClass(c, of.is(`.${c}`));
      x.toggleClass("faded", of.not(".faded").empty());
    }
  }
}

// Whatever changed a host or a connection may take it out of its group: at once, moving nothing else.
let groupsWaiting = false;
cy.on("add remove data class", "node[!clients], edge[!clients]", () => {
  if (groupsWaiting) return;
  groupsWaiting = true;
  queueMicrotask(() => { groupsWaiting = false; if (regroup()) relayout(true); });
});

// What stands for a host or a connection on the map: its group's, if it is in one.
export const groupWith = (ip) => cy.nodes("[?clients]").filter((n) => n.data("clients").includes(ip));
export const faceOf = (x) => (!x.hasClass("grouped") ? x : x.isNode() ? groupWith(x.id()) : groupWith(x.source().id()).connectedEdges());

// A host out of its group, chosen. The others stay where they are, and the whole map in view if it was.
export function takeOut(ip) {
  const n = cy.getElementById(ip);
  if (n.empty()) return;
  if (n.hasClass("grouped")) {
    const whole = allInView();
    n.scratch("_apart", true);
    relayout(true);
    if (whole && !allInView()) fitView();
  }
  chooseHost(n);
}

// Every host of a group on its own; and back again, those that would be in one.
export function openGroup(n) {
  const what = `${groupText(n)} of ${n.data("host")}`;
  for (const ip of n.data("clients")) cy.getElementById(ip).scratch("_apart", true);
  relayout();
  seats.delete(n.id());
  setStatus(`Showing each of the ${what}`);
}

// A host's clients that are drawn each on its own and could be in a group, by group; those the analyst dragged stay.
export function groupable(host) {
  const found = new Map();
  for (const e of links("[?client]").filter((x) => x.target().id() === host && !isPinned(x.source()))) {
    const n = e.source(), was = [n.scratch("_placed"), n.scratch("_apart")];
    n.scratch("_placed", false); n.scratch("_apart", false);
    const g = groupOf(e), id = g && groupId(g);
    n.scratch("_placed", was[0]); n.scratch("_apart", was[1]);
    if (g) found.set(id, [...(found.get(id) || []), n]);
  }
  for (const [id, all] of found) {
    const apart = all.filter((n) => !n.hasClass("grouped"));
    if (all.length < GROUP_LEAST || !apart.length) found.delete(id); else found.set(id, apart);
  }
  return [...found.values()].flat();
}

export function gather(host) {
  const apart = groupable(host);
  for (const n of apart) { n.scratch("_placed", false); n.scratch("_apart", false); }
  relayout();
  settle();
  fitView();
  setStatus(`Grouped ${apart.length} clients of ${host}`);
}

// How many of a host's clients are drawn as one, for the status line; "" if none are.
export function groupedText(ip) {
  const many = cy.nodes("[?clients]").filter((n) => n.data("host") === ip).map((n) => n.data("clients").length);
  return many.length ? `; ${many.reduce((a, b) => a + b)} ordinary clients drawn as ${many.length === 1 ? "one" : many.length}` : "";
}

export function groupDetails(n) {
  state.detailsFor = n.id();
  const d = n.connectedEdges().data(), host = n.data("host");
  showDetails([
    ["Clients of", host], ["Hosts", n.data("clients").length], ...(n.data("outside") ? [["Outside addresses", "yes"]] : []),
    ["First contact", d.open_from || d.first_seen], ["Last contact", d.open_to || d.last_seen], ["Connections", d.count],
    ["Bytes", bytesText(d.bytes)], ["Top dst ports", d.ports.join(", ")], ["Protocols", d.protocols.map(protocolName).join(", ")]]);
  $("detail-body").append(el("ul", { className: "entries clients" }, ...n.data("clients").map((ip) => {
    const m = cy.getElementById(ip), e = cy.getElementById(`${ip}->${host}`), name = shortName(m);
    return listEntry(ip, [name, `${e.data("count")} flow(s)`, volume(e.data("bytes"))].filter((t) => t).join(" · "), "Show", () => takeOut(ip));
  })));
}

export function groupMenu(n, x, y, fromKeyboard) {
  groupDetails(n);
  showMenu(x, y, [
    { title: `${groupText(n)} of ${n.data("host")}` },
    { label: "Show each host", action: () => openGroup(n) },
    { label: "Remove from map", action: () => removeGroup(n) },
  ], fromKeyboard);
}

function removeGroup(n) {
  const clients = n.data("clients");
  if (!agrees(`Remove these ${groupText(n)} of ${n.data("host")} from the map?`)) return;
  for (const ip of clients) {
    state.queries.push({ op: "remove", ip });
    cy.getElementById(ip).remove();
  }
  regroup();
  seats.delete(n.id());
  settle();
  fitView();
}
