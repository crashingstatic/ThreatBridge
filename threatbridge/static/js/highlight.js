// What is lit up on the map, the rest faded: the elements of a threat line or a path, and the
// connections carrying the protocol chosen in the toolbar.
import { state } from "./state.js";
import { protocolName } from "./text.js";
import { $ } from "./base.js";
import { cy } from "./canvas.js";
import { lightGroups } from "./groups.js";
import { tellMore } from "./toolbar.js";

export const protocolSelect = $("protocol");

function applyProtocol() {
  const want = protocolSelect.value;
  cy.batch(() => {
    cy.edges().removeClass("proto-hit proto-dim");
    if (!want) return;
    for (const e of cy.edges().not(".mark-hidden")) {
      e.addClass(e.data("protocols").includes(want) ? "proto-hit" : "proto-dim");
    }
  });
  $("apply-protocol").hidden = !want;
}

// The drop-down lists every protocol on the map's edges, by name. A choice holds until
// another is made (or Clear): while no edge carries it, it says so, and every edge fades.
export function refreshProtocols() {
  const found = new Set(cy.edges().not(".mark-hidden").map((e) => e.data("protocols")).flat());
  const chosen = protocolSelect.value;
  const options = [...found].sort((a, b) => protocolName(a).localeCompare(protocolName(b)))
    .map((p) => new Option(protocolName(p), p));
  if (chosen && !found.has(chosen)) options.unshift(new Option(`${protocolName(chosen)} (not on the map)`, chosen));
  protocolSelect.replaceChildren(new Option("All", ""), ...options);
  protocolSelect.value = chosen;
  tellMore();
  applyProtocol();
}

// Once per change to the map, however many edges it added, removed or updated.
let protocolsDue = false;
cy.on("add remove data", "edge", () => {
  if (protocolsDue) return;
  protocolsDue = true;
  queueMicrotask(() => { protocolsDue = false; refreshProtocols(); });
});
protocolSelect.addEventListener("change", refreshProtocols);

export function clearHighlight() {
  cy.elements().removeClass("up down line-selected faded");
  lightGroups();
  state.shownLine = null;
}

export function focus(elements) {
  clearHighlight();
  cy.elements().not(elements).addClass("faded");
  lightGroups();
}
