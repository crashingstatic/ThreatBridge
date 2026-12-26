// The map itself: Cytoscape, and what each host and connection looks like.
import { $ } from "./base.js";

// Each colour says one thing (D47). Every pair that can meet is told apart by colour-blind
// analysts, too, and stands out from the background: tests/test_colours.py computes it.
const COLORS = { node: "#9aa7bd", edge: "#76859c", root: "#47a4ff", outside: "#ffd447",
                 up: "#9152ff", down: "#10d0a8", attack: "#ff7f57", compromised: "#d42a2a",
                 outline: "#ff8a8a", route: "#f5a3f7", protocol: "#ffe066", selected: "#ffffff", mark: "#d8dee9" };

export const STYLE = [
  // Labels are sized with the map: they shrink as it zooms out, and are never hidden (D34).
  { selector: "node", style: {
      "background-color": COLORS.node, label: "data(label)", color: "#d8dee9", "text-wrap": "wrap",
      "font-size": 12, "text-valign": "bottom", "text-margin-y": 4, width: 18, height: 18,
      "text-background-color": "#11151c", "text-background-opacity": 0.85, "text-background-padding": 1 } },
  { selector: "node[?outside]", style: { "background-color": COLORS.outside, shape: "round-rectangle" } },
  // The IOC host: a diamond with a white border, not only its blue (D34); an
  // expanded host's border, below, still says how it was expanded.
  // (round-diamond: this Cytoscape misses a click at the centre of a plain diamond.)
  { selector: "node[?root]", style: { "background-color": COLORS.root, shape: "round-diamond", width: 32, height: 32,
                                      "border-width": 2, "border-color": "#fff" } },
  { selector: "node[?expandedIn], node[?expandedOut]", style: { "border-width": 2, "border-color": COLORS.mark } },
  { selector: "node[?expandedIn][?expandedOut]", style: { "border-width": 3, "border-color": "#fff" } },
  // A host's ordinary clients, drawn as one (D53).
  { selector: "node[?clients]", style: { width: 34, height: 34, "border-width": 7, "border-style": "double", "border-color": COLORS.mark } },
  // A connection is as wide as its bytes are many, from 100 to 10 GB (D47).
  { selector: "edge", style: {
      width: "mapData(logBytes, 2, 10, 1, 8)", "curve-style": "bezier",
      "line-color": COLORS.edge, "target-arrow-color": COLORS.edge, "source-arrow-color": COLORS.edge,
      "target-arrow-shape": "triangle", "arrow-scale": 0.9, "font-size": 10, color: "#8a94a6", "text-rotation": "autorotate", "text-background-color": "#11151c",
      "text-background-opacity": 0.85, "text-background-padding": 1 } },
  // Its label only when it, or a host at its end, is chosen or pointed at (D61).
  { selector: "edge.told, edge:selected, edge.pointed", style: { label: "data(label)" } },
  { selector: "node[?compromised]", style: {
      "background-color": COLORS.compromised, "border-width": 3, "border-color": COLORS.outline } },
  // Marked connections are solid, suspect ones dashed (D16). Marked ones, and those on a path
  // between compromised hosts (D45), are dark red, outlined light red. An attack path or a path
  // between two hosts keeps its own colour, dashed or solid as above.
  { selector: "edge.marked, edge.joining", style: {
      width: "mapData(logBytes, 2, 10, 3, 8)", "line-color": COLORS.compromised,
      "target-arrow-color": COLORS.compromised, "source-arrow-color": COLORS.compromised,
      "line-outline-width": 1.5, "line-outline-color": COLORS.outline, "z-index": 9 } },
  { selector: "edge.suspect", style: { "line-style": "dashed", "line-dash-pattern": [10, 6] } },
  { selector: "edge.marked", style: { "line-style": "solid" } },
  // One that is there because its source called a compromised host: a hollow arrow back to it (D16).
  { selector: "edge.called-back, edge.attack-back, edge.route-back", style: {
      "source-arrow-shape": "triangle", "source-arrow-fill": "hollow" } },
  // Attack paths, paths between two hosts, and the threat line through a clicked edge.
  { selector: "edge.attack", style: {
      "line-color": COLORS.attack, "target-arrow-color": COLORS.attack, "source-arrow-color": COLORS.attack,
      width: 6, "z-index": 10 } },
  { selector: "edge.route", style: {
      "line-color": COLORS.route, "target-arrow-color": COLORS.route, "source-arrow-color": COLORS.route,
      width: 6, "z-index": 10 } },
  { selector: "edge.up", style: {
      "line-color": COLORS.up, "target-arrow-color": COLORS.up, width: 5, "z-index": 11 } },
  { selector: "edge.down", style: {
      "line-color": COLORS.down, "target-arrow-color": COLORS.down, width: 5, "z-index": 11 } },
  { selector: "edge.line-selected", style: {
      "line-color": COLORS.selected, "target-arrow-color": COLORS.selected, width: 6, "z-index": 12 } },
  { selector: "node.up", style: { "border-width": 4, "border-color": COLORS.up } },
  { selector: "node.down", style: { "border-width": 4, "border-color": COLORS.down } },
  { selector: ".faded", style: { opacity: 0.15 } },
  // The protocol filter (toolbar): edges carrying the chosen protocol glow, the rest fade.
  { selector: "edge.proto-dim", style: { opacity: 0.2 } },
  { selector: "edge.proto-hit", style: {
      opacity: 1, "underlay-color": COLORS.protocol, "underlay-opacity": 0.55, "underlay-padding": 4,
      "z-index": 20 } },
  // An address more than one machine held in the time range (D27): a dashed outline, outside
  // the border, which says whether the host was expanded.
  { selector: "node[?shared]", style: { "outline-width": 2, "outline-style": "dashed", "outline-color": COLORS.mark,
                                        "outline-offset": 2 } },
  // Beacons and long connections (ATK-12): a marker halfway along, the label level below it, clear of it
  // whichever way the connection runs, and of names, which are below their hosts.
  { selector: "edge[?long], edge[?beacon]", style: {
      "text-rotation": "none", "text-margin-y": "mapData(logBytes, 2, 10, 10, 19)" } },
  { selector: "edge[?long]", style: { "mid-target-arrow-shape": "square", "mid-target-arrow-color": COLORS.mark } },
  { selector: "edge[?beacon]", style: { "mid-target-arrow-shape": "diamond", "mid-target-arrow-color": COLORS.mark } },
  // Hidden by the marks: restored when they change (D16). Hiding comes before any dimming.
  { selector: ".mark-hidden, .grouped", style: { display: "none" } },
  { selector: ":selected", style: { "overlay-color": "#fff", "overlay-opacity": 0.15 } },
  // The connection of the row pointed at in the list under the map, and its hosts (D47).
  { selector: ".pointed", style: { opacity: 1, "overlay-color": "#fff", "overlay-opacity": 0.3, "z-index": 30 } },
];
export const cy = cytoscape({ container: $("cy"), wheelSensitivity: 0.3, maxZoom: 1.6, style: STYLE });

// The connections of the host selected have their labels (D61).
let telling = false;
cy.on("select unselect add", () => {
  if (telling) return;
  telling = true;
  queueMicrotask(() => {
    telling = false;
    const told = cy.nodes(":selected").connectedEdges();
    cy.batch(() => { cy.edges(".told").not(told).removeClass("told"); told.addClass("told"); });
  });
});

export const threatbridge = window.threatbridge = { cy };      // for debugging, and for the browser tests
// The map's hosts and connections, those in a group too (D53), but not the groups drawn for them.
export const hosts = (more = "") => cy.nodes(`[!clients]${more}`);
export const links = (more = "") => cy.edges(`[!clients]${more}`);
export const linksOf = (n) => n.connectedEdges("[!clients]");
export const isGroup = (x) => Boolean(x.data("clients"));
export const OFF = ".mark-hidden, .grouped";          // not drawn
