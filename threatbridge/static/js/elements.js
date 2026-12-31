// The hosts and connections on the map: added, and brought up to date as queries tell more of them.
import { state } from "./state.js";
import { cy } from "./canvas.js";
import { askMap, drawn } from "./requests.js";
import { tellIncomplete } from "./queries.js";
import { compromised } from "./marks.js";
import { hidingDue } from "./hiding.js";

// A host of the map. `first` to `last` (or only `first`): when what is being drawn reaches it.
export function addNode(ip, first, extra, last) {
  let n = cy.getElementById(ip);
  if (n.empty()) {
    n = cy.add({ group: "nodes", data: Object.assign(
      { id: ip, label: ip, anchor: first, compromised: compromised.has(ip) }, extra || {}) });
  }
  if (first) contact(n, first, last && last > first ? last : first);
  return n;
}

// A host keeps its first contact on the map ("anchor") and its last ("last", when later):
// expanding it looks from a Window before the one to a Window after the other.
export function contact(n, first, last) {
  const known = n.data("anchor");
  const latest = [known, n.data("last"), last].filter((x) => x).sort().pop();
  if (!known || first < known) n.data("anchor", first);
  if (latest > n.data("anchor")) n.data("last", latest);
}

export const contacts = (n) => [n.data("anchor"), n.data("last")].filter((x) => x);
// As told to the analyst: the last only when it is a minute or more after the first.
export const contactsShown = (n) => contacts(n).filter((t, i, all) => !i || Date.parse(t) - Date.parse(all[0]) >= 60000);

// An edge's data: what the queries said of it ("full"), and what is shown, the same until the
// marks narrow it to its marked and suspect flows (shown()). full.whole: it counts every flow
// open from open_from to open_to, not only those of a path or a threat line.
function edgeData(src, dst, direction, found) {
  const { count, bytes, ports, protocols, first_seen, last_seen, sensors } = found;
  // When its flows were open; Security Onion goes by when they started.
  const full = { count, bytes, ports, protocols, first_seen, last_seen,
                 open_from: found.open_from || first_seen, open_to: found.open_to || last_seen,
                 sensors: sensors || [], whole: found.whole !== false };
  if (!full.whole && found.within && found.within.length > 1) full.within = found.within;      // the times between are not of the line
  return Object.assign({ id: `${src}->${dst}`, source: src, target: dst, direction, full }, shown(full));
}

export function shown(d) {
  return { count: d.count, bytes: d.bytes, ports: d.ports, protocols: d.protocols, sensors: d.sensors || [], first_seen: d.first_seen,
           last_seen: d.last_seen, open_from: d.open_from, open_to: d.open_to, logBytes: Math.log10((d.bytes || 0) + 1),
           label: `${d.count}${d.ports.length ? " · " + d.ports.join(",") : ""}` };
}

// Draw a connection, or add what a query found of it to what is drawn. `range`: the time the
// query looked at, if it counted every flow there. The answer that takes in the other stands; if
// neither does, the connection is asked for again over both (widen), and shows the most known of
// it meanwhile.
export function mergeEdge(src, dst, direction, found, range) {
  const data = edgeData(src, dst, direction, Object.assign({}, found, { whole: Boolean(range) }));
  const e = cy.getElementById(data.id);
  if (e.empty()) return cy.add({ group: "edges", data });
  const was = e.data("full"), now = data.full;
  const inside = (d, from, to) => from <= d.open_from && d.open_to <= to;
  if (!was.open_from || (range && inside(was, ...range))) {
    e.removeData("kept");
    e.data(data);
    hidingDue();
  } else if (!was.whole || !inside(now, was.open_from, was.open_to)) {
    const least = (k) => [was[k], now[k]].sort()[0], most = (k) => [was[k], now[k]].sort()[1];
    const both = (k) => [...new Set([...was[k], ...now[k]])];
    const full = { count: Math.max(was.count, now.count), bytes: Math.max(was.bytes || 0, now.bytes || 0) || null, ports: both("ports"), protocols: both("protocols"), sensors: both("sensors"),
                   first_seen: least("first_seen"), last_seen: most("last_seen"),
                   open_from: least("open_from"), open_to: most("open_to"), whole: false };
    e.removeData("kept");
    e.data(Object.assign({ full }, shown(full)));
    toWiden.add(data.id);
    hidingDue();
  }
  return e;
}

// The times the flows it counts were open in, if that isn't all from open_from to open_to: those of the marked and
// suspect ones, or of a threat line.
export const withinOf = (e) => (e.data("kept") || e.data("full")).within || null;

const toWiden = new Set();      // connections to ask for again, over all the time they are drawn for
export async function widen() {
  const edges = cy.edges().filter((e) => toWiden.has(e.id()));
  toWiden.clear();
  if (edges.empty()) return;
  const r = await askMap("/api/edges", new URLSearchParams(), null, { edges: drawn(edges) });
  if (r.incomplete.length && state.queries.length) state.queries[state.queries.length - 1].incomplete = r.incomplete;
  tellIncomplete();
  cy.batch(() => {
    for (const found of r.edges) {
      const e = cy.getElementById(`${found.source}->${found.target}`);
      if (found.count && e.nonempty()) mergeEdge(found.source, found.target, e.data("direction"), found, [found.from, found.to]);
    }
  });
}
