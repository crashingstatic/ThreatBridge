// Placing hosts (D29). A new host goes in free space next to the host it came from;
// then Fit, automatic, evens out the distances between hosts (hosts the analyst dragged stay
// where they were put) and brings the whole map into view. Tidy, asked for, lays the whole
// map out again.
import { agrees, fail } from "./base.js";
import { cy, OFF } from "./canvas.js";
import { fitView, tellUnseen } from "./view.js";
import { regroup } from "./groups.js";
import { widen } from "./elements.js";
import { refreshMachines } from "./names.js";
import { showStrip } from "./list.js";
import { markFlags } from "./flagged.js";

const PLACE_RING = 110;    // between the rings of places around a host (model units)
const RING_STEP = 100;     // between the rings of a map laid out: their hosts aren't side by side
const RING_GAP = 90;       // the least distance between two hosts of such a ring
const PLACE_GAP = 80;      // the least distance from a new host to any other
const PLACE_RINGS = 8;
const PLACE_CLEAR = 20;    // the least distance between a host and a connection from its parent
const HOST_CLEAR = 11;     // a connection nearer to a host than this passes over it: it is 18 wide
const SPACING = PLACE_RING;  // the distance Fit keeps between hosts (model units)
export const isPlaced = (n) => n.scratch("_placed") === true;
export const setPlaced = (nodes) => nodes.forEach((n) => { n.scratch("_placed", true); });
export const isPinned = (n) => n.scratch("_pinned") === true;          // dragged by the analyst
cy.on("dragfree", "node", (e) => { e.target.scratch("_pinned", true); });
// Tidy (toolbar, the map's menu): the whole map laid out again. Hosts placed by hand move
// too, so it asks first when there are any (D37).
export function tidy() {
  const pinned = cy.nodes().filter(isPinned).length;
  if (pinned && !agrees(`Lay out the whole map again? The ${pinned} host${pinned === 1 ? "" : "s"} ` +
                                "you placed by hand will move too.")) return;
  layoutRings();
}

// Rings are stretched to the map's shape, so that a wide map fills a wide view: [across, down].
function stretch() {
  const shape = Math.min(2, Math.max(0.5, (cy.width() || 1) / (cy.height() || 1)));
  return [Math.max(1, shape), Math.max(1, 1 / shape)];
}

// `count` places as far apart as they can be on the ring of radius r around p, from `turn` (0 to 1
// of the way between two of them) on, clockwise from the right.
function ringPlaces(p, r, count, turn = 0) {
  const [sx, sy] = stretch(), STEPS = 720, at = [0];
  const point = (i) => ({ x: p.x + r * sx * Math.cos((2 * Math.PI * i) / STEPS), y: p.y + r * sy * Math.sin((2 * Math.PI * i) / STEPS) });
  for (let i = 1; i <= STEPS; i++) {
    const u = point(i - 1), v = point(i);
    at.push(at[i - 1] + Math.hypot(v.x - u.x, v.y - u.y));
  }
  const places = [];
  for (let k = 0, i = 0; k < count; k++) {
    const want = (at[STEPS] * (k + turn)) / count;
    while (at[i + 1] < want) i++;
    places.push(point(i + (want - at[i]) / (at[i + 1] - at[i])));
  }
  return places;
}
const ringLength = (r) => { const [sx, sy] = stretch(); return 2 * Math.PI * r * Math.sqrt((sx * sx + sy * sy) / 2); };

// Places for `count` hosts in a ring around the middle, turned, and each moved a little where there is
// room, so that their connections to it pass as far as can be from the hosts at `taken`, inside the
// ring; if some must pass over one, as few as can be.
function ringClear(r, count, taken) {
  const middle = { x: 0, y: 0 }, STEPS = Math.max(360, 24 * count), wide = STEPS / count;
  if (!taken.length || taken.length * STEPS > 4e5) return ringPlaces(middle, r, count);
  const fine = ringPlaces(middle, r, STEPS), room = fine.map((q) => Math.min(...taken.map((o) => segmentDistance(o, middle, q))));
  const most = Math.max(0, Math.floor((wide - (PLACE_GAP * 1.05 * STEPS) / ringLength(r)) / 2));      // still PLACE_GAP apart
  let best = null;
  for (const clear of [4 * HOST_CLEAR, 3 * HOST_CLEAR, 2 * HOST_CLEAR, HOST_CLEAR]) {
    for (let turn = 0; turn < wide; turn += Math.max(1, Math.floor(wide / 24))) {
      let over = 0;
      const places = [...Array(count).keys()].map((k) => {
        const want = Math.round(turn + k * wide), at = (d) => (want + d + STEPS) % STEPS;
        for (let d = 0; d <= most; d++) for (const i of [at(d), at(-d)]) if (room[i] >= clear) return fine[i];
        over += 1;
        return fine[at(0)];
      });
      if (!over) return places;
      if (clear === HOST_CLEAR && (!best || over < best.over)) best = { over, places };
    }
  }
  return best.places;
}

// The whole map laid out: the IOC host in the middle (without one, the host with the most
// connections), the hosts connected to it in rings around it, each further host next to the one
// it came from, outwards; then the view fitted to it. In a ring the hosts are in the order of
// first contact, and those with most connections of their own are in the outermost, where they
// have room. What the marks hide is left out (and keeps its place).
function layoutRings() {
  const shown = cy.elements().not(OFF), nodes = shown.nodes();
  if (nodes.empty()) return;
  nodes.forEach((n) => { n.scratch("_placed", false); n.scratch("_pinned", false); });
  const near = new Map(nodes.map((n) => [n.id(), n.neighborhood("node").and(nodes).length]));
  const root = nodes.filter("[?root]").nonempty() ? nodes.filter("[?root]")[0] : nodes.max((n) => near.get(n.id())).ele;
  const place = (n, pos) => { n.position(pos); n.scratch("_placed", true); };
  place(root, { x: 0, y: 0 });
  const first = (n) => n.data("anchor") || "\uffff";
  const peers = root.neighborhood("node").and(nodes).filter((n) => n.id() !== root.id())
    .sort((a, b) => near.get(a.id()) - near.get(b.id()) || first(a).localeCompare(first(b)) || a.id().localeCompare(b.id())).toArray();
  // SPACING apart in a ring, or a little less where that saves a ring.
  const holds = (r, gap) => Math.max(1, Math.floor(ringLength(r) / gap));
  const rings = (gap) => { let n = 0; for (let left = peers.length; left > 0; n++) left -= holds(SPACING + n * RING_STEP, gap); return n; };
  const gap = rings(RING_GAP) < rings(SPACING) ? RING_GAP : SPACING;
  const taken = [];
  for (let r = SPACING; peers.length; r += RING_STEP) {
    const here = peers.splice(0, holds(r, gap))
      .sort((a, b) => first(a).localeCompare(first(b)) || a.id().localeCompare(b.id()));
    const places = ringClear(r, here.length, taken);
    here.forEach((n, i) => place(n, places[i]));
    taken.push(...places);
  }
  const further = nodes.filter((n) => !isPlaced(n));
  placeNew(further, nodes);
  if (further.nonempty()) settle();
  fitView();
}

// ---- Fit's spacing ------------------------------------------------------------------------------
// Hosts closer than SPACING push apart, and connected hosts too far apart pull together, a little each
// round, until little moves. Too far is 1.5 SPACING, or for a host with many connections the size of the
// rings they need. Hosts the analyst dragged stay put; the others make room around them.
export function settle(rounds = 80) {
  const nodes = cy.nodes().not(OFF);
  if (nodes.length < 2) return;
  const at = new Map(nodes.map((n, i) => [n.id(), i]));
  const x = nodes.map((n) => n.position("x")), y = nodes.map((n) => n.position("y"));
  const fixed = nodes.map(isPinned);
  const share = (i, j) => (fixed[i] ? 0 : fixed[j] ? 1 : 0.5);   // how much of a push i takes
  const joined = cy.edges().not(OFF).map((e) => [at.get(e.source().id()), at.get(e.target().id())])
    .filter(([a, b]) => a !== undefined && b !== undefined && a !== b);
  const far = tooFar(joined, x.length);
  for (let r = 0; r < rounds; r++) {
    const dx = new Float64Array(x.length), dy = new Float64Array(x.length);
    pushApart(x, y, dx, dy, share);
    pullTogether(x, y, dx, dy, share, joined, far);
    let moved = 0;
    x.forEach((_, i) => {
      if (fixed[i]) return;
      const step = Math.hypot(dx[i], dy[i]), cap = Math.min(1, (SPACING / 2) / (step || 1)) * 0.5;
      x[i] += dx[i] * cap; y[i] += dy[i] * cap;
      moved = Math.max(moved, step * cap);
    });
    if (moved < 0.5) break;
  }
  cy.batch(() => nodes.forEach((n, i) => { if (!fixed[i]) n.position({ x: x[i], y: y[i] }); }));
}

// How far apart the ends of each connection may be.
function tooFar(joined, count) {
  const [sx, sy] = stretch(), linked = new Float64Array(count);
  for (const [i, j] of joined) { linked[i] += 1; linked[j] += 1; }
  return joined.map(([i, j]) => SPACING * 1.5 * Math.max(1, Math.sqrt(Math.max(linked[i], linked[j]) / (Math.PI * sx * sy))));
}

// Each two hosts closer than SPACING, found by the cells of that size they are in.
function pushApart(x, y, dx, dy, share) {
  const cell = (v) => Math.floor(v / SPACING), cells = new Map();
  x.forEach((_, i) => {
    const k = `${cell(x[i])},${cell(y[i])}`;
    if (!cells.has(k)) cells.set(k, []);
    cells.get(k).push(i);
  });
  const push = (i, j) => {
    let ux = x[j] - x[i], uy = y[j] - y[i];
    const d = Math.hypot(ux, uy), by = SPACING - d;
    if (d >= SPACING) return;
    if (d < 1e-6) { ux = Math.cos(i + j); uy = Math.sin(i + j); } else { ux /= d; uy /= d; }
    dx[i] -= ux * by * share(i, j); dy[i] -= uy * by * share(i, j);
    dx[j] += ux * by * share(j, i); dy[j] += uy * by * share(j, i);
  };
  x.forEach((_, i) => {
    for (let a = cell(x[i]) - 1; a <= cell(x[i]) + 1; a++) {
      for (let b = cell(y[i]) - 1; b <= cell(y[i]) + 1; b++) {
        for (const j of cells.get(`${a},${b}`) || []) if (j > i) push(i, j);
      }
    }
  });
}

function pullTogether(x, y, dx, dy, share, joined, far) {
  const [sx, sy] = stretch();
  for (const [k, [i, j]] of joined.entries()) {
    const ux = x[j] - x[i], uy = y[j] - y[i], d = Math.hypot(ux / sx, uy / sy);
    if (d <= far[k]) continue;
    const pull = (d - far[k]) * 0.2 / d;
    dx[i] += ux * pull * share(i, j) * 2; dy[i] += uy * pull * share(i, j) * 2;
    dx[j] -= ux * pull * share(j, i) * 2; dy[j] -= uy * pull * share(j, i) * 2;
  }
}

// After the map changed: a new map laid out in rings, or its new hosts placed; then Fit. When another
// analyst's change did it (`theirs`, D51), nothing on the map moves, nor does the view.
export function relayout(theirs) {
  showStrip();
  markFlags();
  regroup();
  const drawn = cy.nodes().not(OFF), fresh = drawn.filter((n) => !isPlaced(n));
  if (fresh.nonempty()) {
    if (fresh.length === drawn.length) {
      layoutRings();
    } else {
      placeNew(fresh);
      if (theirs) tellUnseen(fresh);
      else { settle(); fitView(); }
    }
  }
  refreshMachines(theirs).catch(() => {});
  widen().catch(fail);
}

// Distance from point p to the segment a-b.
function segmentDistance(p, a, b) {
  const dx = b.x - a.x, dy = b.y - a.y, len2 = dx * dx + dy * dy;
  const t = len2 ? Math.max(0, Math.min(1, ((p.x - a.x) * dx + (p.y - a.y) * dy) / len2)) : 0;
  return Math.hypot(p.x - a.x - t * dx, p.y - a.y - t * dy);
}

// ---- places for new hosts --------------------------------------------------------------------
// The places taken, by cells of PLACE_GAP: a place is free if none is nearer than that.
function takenPlaces() {
  const cell = (v) => Math.floor(v / PLACE_GAP), cells = new Map();
  return {
    all: () => [...cells.values()].flat(),
    put(pos) {
      const k = `${cell(pos.x)},${cell(pos.y)}`;
      if (!cells.has(k)) cells.set(k, []);
      cells.get(k).push(pos);
    },
    free(pos) {
      for (let i = cell(pos.x) - 1; i <= cell(pos.x) + 1; i++) {
        for (let j = cell(pos.y) - 1; j <= cell(pos.y) + 1; j++) {
          for (const q of cells.get(`${i},${j}`) || []) if (Math.hypot(q.x - pos.x, q.y - pos.y) < PLACE_GAP) return false;
        }
      }
      return true;
    },
  };
}

// The places around a host at p, best first: those on the side `want` points to, then the nearest rings,
// then the nearest to that direction.
function placesAround(p, want) {
  const spots = [], round = (v) => Math.round(v * 100) / 100;
  for (let k = 1; k <= PLACE_RINGS; k++) {
    const r = PLACE_RING * k, count = Math.max(8, Math.round((2 * Math.PI * r) / PLACE_GAP));
    for (let i = 0; i < count; i++) {
      const a = want + (2 * Math.PI * i) / count;
      const off = Math.abs(Math.atan2(Math.sin(a - want), Math.cos(a - want)));
      spots.push({ x: round(p.x + r * Math.cos(a)), y: round(p.y + r * Math.sin(a)), rank: [off > Math.PI * 0.55 ? 1 : 0, k, off] });
    }
  }
  return spots.sort((u, v) => u.rank[0] - v.rank[0] || u.rank[1] - v.rank[1] || u.rank[2] - v.rank[2]);
}

// The direction from a host at p away from those at `ends`; straight down if there are none.
function awayFrom(p, ends) {
  let dx = 0, dy = 0;
  for (const q of ends) { dx += p.x - q.x; dy += p.y - q.y; }
  return Math.hypot(dx, dy) > 1e-6 ? Math.atan2(dy, dx) : Math.PI / 2;
}

// The first free place around all that is `taken` now, on the smallest ring that has it all inside.
function placesOutside(taken) {
  const pts = taken.all(), [sx, sy] = stretch(), mid = (v) => (Math.min(...v) + Math.max(...v)) / 2;
  if (!pts.length) return null;
  const middle = { x: mid(pts.map((q) => q.x)), y: mid(pts.map((q) => q.y)) };
  const reach = Math.max(...pts.map((q) => Math.hypot((q.x - middle.x) / sx, (q.y - middle.y) / sy)));
  return () => {
    for (let r = reach + PLACE_RING; ; r += PLACE_RING) {
      const pos = ringPlaces(middle, r, Math.max(4, Math.floor(ringLength(r) / SPACING))).find(taken.free);
      if (pos) return pos;
    }
  };
}

// Each new host goes on the nearest free place around a host already placed that it is
// connected to (the one fewest hops from the IOC host), first on the side away from that
// host's own connections; hosts connected to none, or to one with no free place around it, go
// around the map. A place is free if no host is near it, and neither its connection to the
// parent nor the parent's other connections pass near a host. Fit (settle, fitView) follows.
export function placeNew(fresh, among = cy.nodes().not(OFF)) {
  if (fresh.empty()) return;
  const taken = takenPlaces(), before = new Set();
  among.forEach((n) => { if (isPlaced(n)) { before.add(n.id()); taken.put(n.position()); } });
  // Of each parent: the direction away from the connections it had, and where all its connections run to.
  const parents = new Map();
  const around = (parent) => {
    if (!parents.has(parent.id())) {
      const ends = parent.neighborhood("node").filter((m) => before.has(m.id())).map((m) => m.position());
      parents.set(parent.id(), { away: awayFrom(parent.position(), ends), ends });
    }
    return parents.get(parent.id());
  };
  const near = (parent) => {
    const c = parent.position(), { away, ends } = around(parent);
    const clear = (pos) => ends.every((q) => segmentDistance(q, c, pos) >= PLACE_CLEAR && segmentDistance(pos, c, q) >= PLACE_CLEAR);
    return placesAround(c, away).find((pos) => taken.free(pos) && clear(pos));
  };
  let outside = null;
  const aside = () => {
    if (!outside) outside = placesOutside(taken);
    return outside ? outside() : { x: 0, y: 0 };
  };
  let left = fresh;
  while (left.nonempty()) {
    const ready = left.filter((n) => n.neighborhood("node").some(isPlaced));
    for (const n of (ready.nonempty() ? ready : left.slice(0, 1))) {
      const placed = n.neighborhood("node").filter(isPlaced);
      const parent = placed.empty() ? null : placed.min((m) => m.data("depth") ?? 1e9).ele;
      const { x, y } = (parent && near(parent)) || aside();
      n.position({ x, y });
      n.scratch("_placed", true);
      taken.put({ x, y });
      if (parent) around(parent).ends.push({ x, y });
    }
    left = left.filter((n) => !isPlaced(n));
  }
}
