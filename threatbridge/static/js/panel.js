// The side panel: its parts fold (D49), as the analyst left them in this browser. A part that has
// what was just asked for opens. Beside its title: how much is in it.
import { $ } from "./base.js";

const PANEL_KEPT = "threatbridge-panel";
const unfolded = {};
try { Object.assign(unfolded, JSON.parse(localStorage.getItem(PANEL_KEPT) || "{}")); } catch (_) { /* storage blocked */ }

// Whether something was left open, by its name; undefined if it wasn't touched yet.
export const remembered = (name) => unfolded[name];
export function remember(name, open) {
  unfolded[name] = open;
  try { localStorage.setItem(PANEL_KEPT, JSON.stringify(unfolded)); } catch (_) { /* storage blocked */ }
}

for (const part of document.querySelectorAll("#panel > .part")) {
  if (typeof remembered(part.id) === "boolean") part.open = remembered(part.id);
  part.querySelector("summary").addEventListener("click", () => {
    remember(part.id, !part.open);                 // as it is once this click has done its work
  });
}
// Open the part `id`, and bring it into view unless the analyst is already at work in it.
export function unfold(id) {
  $(id).open = true;
  if (!$(id).contains(document.activeElement)) $("panel").scrollTop += $(id).getBoundingClientRect().top - $("panel").getBoundingClientRect().top;
}
