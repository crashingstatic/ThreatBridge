// The part of the map in view: all of it, held while the map's size changes, and how many hosts are outside it.
import { $ } from "./base.js";
import { cy, OFF } from "./canvas.js";

// Fit: the whole map in view, at the map's size now (Cytoscape notices a resized window only
// a little later).
export const fitView = () => { cy.resize(); measureLabels(); cy.fit(cy.elements().not(OFF), 20); };
// Cytoscape measures a changed label when it next draws it. Asked before that how big the map is, it
// goes by the old label, and then cuts the new one to that size: so measure those first.
const relabelled = cy.collection();
cy.on("data", "node, edge", (e) => {
  if (e.target.scratch("_label") === e.target.data("label")) return;
  e.target.scratch("_label", e.target.data("label"));
  relabelled.merge(e.target);
});
function measureLabels() {
  relabelled.recalculateRenderedStyle(false);
  relabelled.unmerge(relabelled);
}
export const allInView = () => {
  measureLabels();
  const box = cy.elements().not(OFF).boundingBox(), view = cy.extent();
  return box.x1 >= view.x1 && box.x2 <= view.x2 && box.y1 >= view.y1 && box.y2 <= view.y2;
};
// Hosts that came to the map out of sight (D51): how many still are, with a button that brings them into view.
let unseen = new Set();
export function tellUnseen(more = []) {
  for (const n of more) unseen.add(n.id());
  if (!unseen.size) return;
  const inView = (p) => p.x >= 0 && p.y >= 0 && p.x <= cy.width() && p.y <= cy.height();
  unseen = new Set([...unseen].filter((id) => {
    const n = cy.getElementById(id);
    return n.nonempty() && !n.is(OFF) && !inView(n.renderedPosition());
  }));
  $("unseen").hidden = !unseen.size;
  const many = [...unseen].reduce((sum, id) => sum + (cy.getElementById(id).data("clients") || [id]).length, 0);
  $("unseen-count").textContent = `${many} host(s) outside the view`;
}
cy.on("viewport", () => tellUnseen());
$("unseen-fit").addEventListener("click", () => { fitView(); $("cy").focus(); });      // the button goes
// Before the map's size changes; call what it returns after. The whole map stays in view if it was;
// if the analyst had zoomed in, what is in the middle stays there.
export function holdView() {
  const whole = allInView(), height = cy.height();
  return () => {
    cy.resize();
    if (whole) fitView(); else cy.panBy({ x: 0, y: (cy.height() - height) / 2 });
  };
}
