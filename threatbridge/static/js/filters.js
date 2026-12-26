// Filters (D17): typed expressions, applied with Enter, each removable.
import { state } from "./state.js";
import { protocolName } from "./text.js";
import { $, button, el, fail, keepFocus } from "./base.js";
import { clearForm, getJSON } from "./requests.js";
import { protocolSelect, refreshProtocols } from "./highlight.js";
import { filtersAsked, requery } from "./queries.js";
import { keepWorking, maxFilters } from "./maps.js";

const filterInput = $("filter");

export function renderFilters() {
  keepWorking();
  const items = state.filters.map((f) => el("li", {}, el("span", { textContent: f }),
    button("×", () => removeFilter(f), { title: `Remove the filter ${f}`, ariaLabel: `Remove the filter ${f}` })));
  keepFocus($("filter-list"), () => $("filter-list").replaceChildren(...items));
}

async function addFilter(text) {
  const r = await getJSON(`/api/filter?${new URLSearchParams({ filter: text })}`).catch((err) => {
    filterInput.classList.add("invalid");
    throw err;
  });
  const now = filtersAsked();
  if (now.includes(r.filter)) return;
  if (now.length >= maxFilters()) throw new Error(`At most ${maxFilters()} filters at once`);
  await requery([...now, r.filter]);
}

const removeFilter = (f) => requery(filtersAsked().filter((x) => x !== f)).catch(fail);

filterInput.addEventListener("keydown", (e) => {
  if (e.key !== "Enter") return;
  const text = filterInput.value;
  if (!text.trim()) return;
  const added = () => clearForm(["filter"], [text.trim()]);
  // Late: a map asked for since has it too.
  addFilter(text).then(added).catch((err) => { if (err.late) added(); else fail(err); });
});
filterInput.addEventListener("input", () => filterInput.classList.remove("invalid"));

// The protocol previewed, as a filter (INT-6).
$("apply-protocol").addEventListener("click", () => {
  const want = protocolSelect.value;
  if (!want) return;
  addFilter(protocolName(want)).then(() => {
    if (protocolSelect.value !== want) return;
    protocolSelect.value = "";
    refreshProtocols();
  }).catch(fail);
});
