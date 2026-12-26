// The legend: it has what is on the map. And the map as a picture, with that legend below it.
import { el } from "./base.js";
import { cy, OFF, STYLE } from "./canvas.js";

// The map as a picture, its legend below it, at most PICTURE pixels a side: {blob, url}.
const PICTURE = 4000, LEGEND_ROOM = 440;
export async function mapPicture() {
  const box = cy.elements().boundingBox(), scale = Math.min(2, (PICTURE - 40) / box.w, (PICTURE - LEGEND_ROOM) / box.h);
  // In a picture nothing can be selected: it has every connection's label (D61).
  const untold = cy.edges().not(".told");
  untold.addClass("told");
  const picture = cy.png({ full: true, scale, output: "blob" });
  untold.removeClass("told");
  const map = await createImageBitmap(picture);
  const legend = await createImageBitmap(legendPicture(Math.max(map.width, 1360) / 2));
  const canvas = document.createElement("canvas"), g = canvas.getContext("2d");
  canvas.width = Math.min(PICTURE, Math.max(map.width, legend.width) + 40);
  canvas.height = Math.min(PICTURE, map.height + legend.height + 60);
  g.fillStyle = "#11151c";
  g.fillRect(0, 0, canvas.width, canvas.height);
  g.drawImage(map, Math.round((canvas.width - map.width) / 2), 20);
  g.drawImage(legend, 20, map.height + 40);
  return { url: canvas.toDataURL("image/png"), blob: await new Promise((done) => canvas.toBlob(done, "image/png")) };
}

// What the page's legend explains: which elements of the map it is there for, and the sample drawn
// for it, a host's or a connection's [data, classes]. A path's or a threat line's colour covers the marks'.
const COVERED = ".attack, .route, .up, .down, .line-selected";
const LEGEND = {
  root: ["node[?root]", "node", { root: true }], clients: ["node[?clients]", "node", { clients: [""] }], outside: ["node[?outside][!root][!compromised]", "node", { outside: true }],
  compromised: ["node[?compromised]", "node", { compromised: true }], shared: ["node[?shared]", "node", { shared: true }],
  wider: ["edge", "edge", { logBytes: 9 }], "marked-line": ["edge.marked", "edge", {}, "marked"],
  "joining-line": ["edge.joining", "edge", {}, "joining suspect"], "suspect-line": ["edge.suspect", "edge", {}, "suspect"],
  "called-line": ["edge.called-back", "edge", {}, "suspect called-back"], attack: ["edge.attack", "edge", {}, "attack"],
  route: ["edge.route", "edge", {}, "route"], beacon: ["edge[?beacon]", "edge", { beacon: true }],
  long: ["edge[?long]", "edge", { long: true }], up: ["edge.up", "edge", {}, "up"], down: ["edge.down", "edge", {}, "down"],
};

// A report's reader has no manual at hand: what the picture says where the page has a short name (D61).
const IN_FULL = { clients: "ordinary clients of a host", "joining-line": "suspect, on a path between compromised hosts",
                  "called-line": "suspect, connected to a compromised host", shared: "address held by several machines" };

// What on the map an entry explains.
const explained = (kind) => cy.elements(LEGEND[kind][0]).not(OFF).not(kind.endsWith("-line") ? COVERED : null);

// The page's legend has what is on the map, once it stops changing.
let legendTimer = null;
function showLegend() {
  legendTimer = null;
  for (const sample of document.querySelectorAll(".legend > span > .sw")) sample.parentNode.hidden = explained(sample.classList[1]).empty();
}
cy.on("add remove data class", () => { legendTimer = legendTimer || setTimeout(showLegend, 100); });
showLegend();

// The legend of what is on the map, `width` wide: drawn as the map is, by the same styles.
function legendPicture(width) {
  const elements = [], pen = document.createElement("canvas").getContext("2d"), LINE = 26, SAMPLE = 44;
  pen.font = "12px sans-serif";
  let x = 0, y = 0;
  const put = (id, at, data, classes) => elements.push({ data: Object.assign({ id, label: "" }, data), classes, position: { x: at, y } });
  for (const entry of document.querySelectorAll(".legend > span")) {
    const kind = entry.querySelector(".sw").classList[1], text = IN_FULL[kind] || entry.textContent.trim();
    const [, group, data, classes] = LEGEND[kind], wide = SAMPLE + pen.measureText(text).width + 24;
    const there = explained(kind);
    if (there.empty()) continue;
    if (kind === "root") data.compromised = there[0].data("compromised");
    if (x && x + wide > width) { x = 0; y += LINE; }
    if (group === "node") put(kind, x + SAMPLE / 2, data, classes);
    else {
      put(`${kind}-from`, x, {}, "end");
      put(`${kind}-to`, x + SAMPLE - 8, {}, "end");
      elements.push({ data: Object.assign({ id: kind, source: `${kind}-from`, target: `${kind}-to`, label: "", logBytes: 5 }, data), classes });
    }
    put(`${kind}-text`, x + SAMPLE, { label: text }, "text");
    x += wide;
  }
  const container = el("div", { className: "legend-picture" });
  document.body.append(container);
  const key = cytoscape({ container, elements, layout: { name: "preset" }, style: [...STYLE,
    { selector: "node[?root]", style: { width: 22, height: 22 } },
    { selector: "node[?clients]", style: { width: 20, height: 20, "border-width": 5 } },
    { selector: ".end, .text", style: { "background-opacity": 0, width: 1, height: 1 } },
    { selector: ".text", style: { "text-halign": "right", "text-valign": "center", "text-margin-y": 0 } }] });
  const picture = key.png({ full: true, scale: 2, output: "blob" });
  key.destroy();
  container.remove();
  return picture;
}
