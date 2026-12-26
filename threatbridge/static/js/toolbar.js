// What the toolbar and the map's buttons show (D61): the settings behind More, how many of them are
// set, and no button for what can't be done.
import { cfg } from "./state.js";
import { $ } from "./base.js";
import { cy } from "./canvas.js";
import { remember, remembered } from "./panel.js";
import { holdView } from "./view.js";

// The settings behind More that aren't as they are at first: out of sight, they still limit the map.
const USUAL = { "range-from": () => "", "range-to": () => "", order: () => "top", limit: () => String(cfg.default_limit || 50), protocol: () => "" };
export function tellMore() {
  const set = Object.entries(USUAL).filter(([id, usual]) => $(id).value.trim() !== usual()).length;
  $("more").textContent = set ? `More (${set})` : "More";
}

function openMore(open) {
  $("more-fields").hidden = !open;
  $("more").setAttribute("aria-expanded", open);
}
openMore(remembered("more") === true);
$("more").addEventListener("click", () => {
  const open = $("more-fields").hidden, after = cy.nodes().nonempty() ? holdView() : () => {};
  openMore(open);
  after();                                  // the map has less room now, or more
  remember("more", open);
});
for (const kind of ["input", "change"]) $("more-fields").addEventListener(kind, tellMore);

// Without a map there is nothing to lay out or to save.
let due = false;
cy.on("add remove", "node", () => {
  if (due) return;
  due = true;
  queueMicrotask(() => {
    due = false;
    for (const id of ["tidy", "exports"]) $(id).hidden = cy.nodes().empty();
  });
});
