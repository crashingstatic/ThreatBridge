// The threat line through a connection (cases).
import { cfg, state } from "./state.js";
import { $, setStatus } from "./base.js";
import { cy } from "./canvas.js";
import { askMap, params } from "./requests.js";
import { relayout } from "./layout.js";
import { lightGroups } from "./groups.js";
import { addNode, mergeEdge } from "./elements.js";
import { focus } from "./highlight.js";
import { answerTo, draw } from "./queries.js";
import { showLineTimeline } from "./paths.js";

// Earlier hosts that could have led to the edge's source, and later hosts its target could have
// reached, following time order with at most `window` between hops. A click lights up those on
// the map; the rest are counted, and added only when asked for (D46).
export async function showThreatLine(e) {
  const q = { op: "threatline", a: e.data("source"), b: e.data("target"), from: e.data("open_from"),
              to: e.data("open_to"), window: $("window").value.trim() };
  const conn = state.flowsFor;                     // the connection's details, open since the click
  setStatus(`Tracing the threat line through ${q.a} → ${q.b}…`);
  const r = await answerTo(q, (path, fields) => askMap(path, params(fields), "threatline"));
  if (!r.edges.length) { setStatus(`${q.a} → ${q.b} never got through: no threat line`); return; }
  lightLine(q, r);
  showLineTimeline(r, conn, q);
}

// The hosts and connections of a threat line that aren't on the map.
export function lineOffMap(r) {
  const off = (id) => cy.getElementById(id).empty();
  return { hosts: r.nodes.filter((n) => off(n.id)).length,
           connections: r.edges.filter((ed) => off(`${ed.source}->${ed.target}`)).length };
}

function lightLine(q, r) {
  const ROLES = { up: "up", down: "down", both: "up down", selected: "line-selected" };
  const parts = [...r.nodes.map((n) => [n.id, n.role]),
                 ...r.edges.map((ed) => [`${ed.source}->${ed.target}`, ed.role])]
    .map(([id, role]) => [cy.getElementById(id), role]).filter(([x]) => x.nonempty());
  focus(parts.reduce((all, [x]) => all.union(x), cy.collection()));
  cy.batch(() => { for (const [x, role] of parts) if (ROLES[role]) x.addClass(ROLES[role]); });
  lightGroups();
  state.shownLine = r;
  const count = (role) => r.nodes.filter((n) => n.role === role || n.role === "both").length;
  const off = lineOffMap(r).hosts;
  setStatus(`Threat line through ${q.a} → ${q.b}: ${count("up")} earlier host(s) (violet), ` +
            `${count("down")} later host(s) (teal)${off ? `, ${off} of them not on the map` : ""}; ` +
            `≤ ${cfg.threat_hops} hops, ≤ ${q.window} at a host nobody marked.` +
            (r.truncated ? " WARNING: stopped at the host limit; the line is incomplete." : ""), false, r.truncated);
}

export function drawLine(r) {
  for (const n of r.nodes) addNode(n.id, n.time, {});
  for (const ed of r.edges) if (ed.count) mergeEdge(ed.source, ed.target, ed.role === "up" ? "in" : "out", ed);
}

// The rest of a threat line onto the map.
export function addLine(q, r) {
  state.queries.push(q);
  draw(q, r);
  relayout();
  lightLine(q, r);
}
