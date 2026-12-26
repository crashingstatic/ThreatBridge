// Hiding by the marks (D16): only marked and suspect connections stay in their part.
import { cfg } from "./state.js";
import { $, fail } from "./base.js";
import { cy, hosts, links, OFF, threatbridge } from "./canvas.js";
import { askLatest, drawn, giveUp, windowParams } from "./requests.js";
import { allInView, fitView, tellUnseen } from "./view.js";
import { relayout } from "./layout.js";
import { shown } from "./elements.js";
import { refreshProtocols } from "./highlight.js";
import { coming } from "./queries.js";
import { compromised, markedPairs, usedMarks } from "./marks.js";
import { pathsBusy } from "./paths.js";

let hidingAsked = 0, hidingTimer = null, hidingWaiting = false, hidingBusy = 0;
let hidingOurs = false;        // whether something this analyst did asked for it (D51)
let drawingTheirs = false;     // while what another analyst's mark brings is drawn

export function asTheirs(draw) {
  drawingTheirs = true;
  try { draw(); } finally { drawingTheirs = false; }
}

export function hidingDue() {
  if (!drawingTheirs) hidingOurs = true;
  clearTimeout(hidingTimer);
  hidingWaiting = true;
  hidingTimer = setTimeout(() => { hidingWaiting = false; refreshHiding(true).catch(fail); }, 30);
}

// Whether the hiding is still being worked out (the map may yet be laid out again).
threatbridge.settling = () => hidingWaiting || hidingBusy > 0 || pathsBusy !== null || coming !== null;

cy.on("add remove", "edge[!clients]", () => { if (cfg.suspects) hidingDue(); });
cy.on("add", "edge", (evt) => { evt.target.toggleClass("marked", markedPairs.has(evt.target.id())); });

export let hiddenWith = null;         // the settings that what is hidden was worked out with
export async function refreshHiding(theirs) {
  if (!cfg.suspects) return;
  if (!theirs) hidingOurs = true;
  const asked = ++hidingAsked;
  const edges = links();
  giveUp("suspect"); giveUp("joining");
  const marked = hosts().filter((n) => compromised.has(n.id())).length;
  if (edges.empty() || !marked) { applyHiding(null); hiddenWith = null; applyJoining([]); return; }
  hidingBusy += 1;
  try {
    const sent = { edges: drawn(edges) };
    const r = await askLatest("suspect", "/api/suspect", windowParams(), sent);
    if (asked !== hidingAsked) return;
    applyHiding(r.edges);
    hiddenWith = r.made_with;
    usedMarks(r);
    if (marked > 1) await refreshJoining(sent, () => asked === hidingAsked); else applyJoining([]);
  } catch (err) {
    if (asked === hidingAsked) throw err;            // else a newer request took its place
  } finally {
    hidingBusy -= 1;
    if (asked === hidingAsked) hidingOurs = false;
  }
}

// Which of them are on a path between compromised hosts (D45): asked for once the rest is shown, as
// on a large map it can take longer. Until then those of before stay red, for a second at most.
async function refreshJoining(sent, wanted) {
  const slow = setTimeout(() => { if (wanted()) applyJoining([]); }, 1000);
  try {
    const r = await askLatest("joining", "/api/joining", windowParams(), sent);
    if (!wanted()) return;
    applyJoining(r.connections);
    usedMarks(r);
  } catch (err) {
    if (wanted()) {
      applyJoining([]);
      $("hidden-note").textContent += " The search for paths between compromised hosts stopped early: none is red.";
    }
    throw err;
  } finally {
    clearTimeout(slow);
  }
}

function applyJoining(connections) {
  const joining = new Set(connections.map((c) => `${c.source}->${c.target}`));
  cy.batch(() => { for (const e of links()) e.toggleClass("joining", joining.has(e.id())); });
}

// Show what /api/suspect said of each connection (null: nothing hidden): a hidden one goes, a
// kept one shows only its marked and suspect flows (dashed if none is marked), and a host
// left with no connection in a part of the map the marks affect goes too, unless marked.
function applyHiding(entries) {
  const hiddenNow = () => cy.elements(".mark-hidden").map((x) => x.id()).sort().join(" ");
  const before = hiddenNow(), were = cy.nodes(".mark-hidden"), follow = hidingOurs && allInView();
  cy.batch(() => {
    cy.elements("[!clients]").removeClass("mark-hidden suspect called-back");
    for (const e of links()) if (e.data("kept")) { e.removeData("kept"); e.data(shown(e.data("full"))); }
    if (entries) hideStranded(hideEdges(entries));
  });
  const hidden = cy.edges(".mark-hidden").length;
  $("hidden-note").textContent = hidden ? `${hidden} connection(s) hidden by marks` : "";
  if (hiddenNow() !== before) {
    relayout(!hidingOurs);
    if (follow) fitView(); else tellUnseen(were.not(OFF));
  }
  hidingOurs = false;
  refreshProtocols();
}

// Hide or narrow each connection the marks affect; the hosts at their ends.
function hideEdges(entries) {
  const affected = new Set();
  for (const x of entries) {
    const e = cy.getElementById(`${x.source}->${x.target}`);
    if (e.empty() || x.status === "unaffected") continue;
    affected.add(x.source); affected.add(x.target);
    if (x.status === "hidden") { e.addClass("mark-hidden"); continue; }
    e.data(Object.assign(shown(x), { kept: { marked: x.marked, suspect: x.suspect, within: x.within } }));
    if (!x.marked) e.addClass(x.called_back ? "suspect called-back" : "suspect");
  }
  return affected;
}

function hideStranded(affected) {
  for (const n of hosts()) {
    if (affected.has(n.id()) && !compromised.has(n.id()) && !n.data("root") &&
        n.connectedEdges().not(".mark-hidden").empty()) n.addClass("mark-hidden");
  }
}
