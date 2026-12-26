// The menus of a host, a connection and the map, and Security Onion's searches they open.
import { cfg, state } from "./state.js";
import { $, el, fail, menu, setStatus } from "./base.js";
import { cy, isGroup } from "./canvas.js";
import { ask, getJSON, withRange } from "./requests.js";
import { gather, groupable, groupMenu } from "./groups.js";
import { contactsShown, withinOf } from "./elements.js";
import { expand } from "./queries.js";
import { edgeDetails, nodeDetails } from "./details.js";
import { compromiseItems, removeHost } from "./keyboard.js";
import { rowOf } from "./list.js";
import { addExclude } from "./excludes.js";
import { confirmUnmarkFlow, flowKey, flowOf, markedFlows, markedPairs, markFlow } from "./marks.js";
import { routeEnd } from "./paths.js";
import { findContacts } from "./contacts.js";

export function hideMenu() { menu.hidden = true; menu.replaceChildren(); menuFrom = null; }

let menuFrom = null;             // what had the focus when the menu was opened from the keyboard

// Close the menu, and give the focus back to what had it: the map, or a row of the list.
function leaveMenu() {
  const from = menuFrom;
  hideMenu();
  if (from) ((from.dataset.edge ? rowOf(from.dataset.edge) : from.isConnected && from !== document.body && from) || $("cy")).focus();
}

// A menu at (x, y). Opened from the keyboard, its first item has the focus; the arrow keys,
// Home and End move it, Enter or Space chooses, Escape closes it.
export function showMenu(x, y, items, fromKeyboard) {
  menuFrom = fromKeyboard ? document.activeElement : null;
  menu.replaceChildren(...items.map((it) => {
    if (it === "-") return el("li", { className: "sep", role: "separator" });
    if (it.title) return el("li", { className: "title", textContent: it.title });
    const li = el("li", { textContent: it.label, tabIndex: -1 });
    li.setAttribute("role", "menuitem");
    li.addEventListener("click", () => { leaveMenu(); Promise.resolve(it.action()).catch(fail); });
    return li;
  }));
  menu.hidden = false;
  const r = menu.getBoundingClientRect();
  menu.style.left = `${Math.min(x, window.innerWidth - r.width - 4)}px`;
  menu.style.top = `${Math.min(y, window.innerHeight - r.height - 4)}px`;
  if (fromKeyboard) menu.querySelector("[role=menuitem]")?.focus();
}

menu.addEventListener("keydown", (e) => {
  const items = [...menu.querySelectorAll("[role=menuitem]")];
  const at = items.indexOf(document.activeElement);
  const go = { ArrowDown: at + 1, ArrowUp: at - 1, Home: 0, End: items.length - 1 }[e.key];
  if (go !== undefined) {
    e.preventDefault();
    items[(go + items.length) % items.length]?.focus();
  } else if ((e.key === "Enter" || e.key === " ") && at >= 0) {
    e.preventDefault();
    items[at].click();
  } else if (e.key === "Escape" || e.key === "Tab") {
    e.preventDefault();
    e.stopPropagation();
    leaveMenu();
  }
});

// The menu was opened with the mouse, and the map has the keyboard: the arrows go into it.
export function enterMenu(e) {
  const items = menu.querySelectorAll("[role=menuitem]");
  if (e.key !== "ArrowDown" && e.key !== "ArrowUp") return;
  e.preventDefault();
  menuFrom = $("cy");
  items[e.key === "ArrowDown" ? 0 : items.length - 1].focus();
}

async function pivot(a, b, until) {
  const params = withRange(new URLSearchParams({ a }));
  if (b) params.set("b", b);
  if (until) params.set("until", until);
  return getJSON(`/api/pivot?${params}`);
}

async function openPivot(a, b, until) {
  const p = await pivot(a, b, until);
  window.open(p.url, "_blank", "noopener");
  setStatus(`Opened SOC filter: ${p.query}`);
}

async function copyPivot(a, b, until) {
  const p = await pivot(a, b, until);
  await navigator.clipboard.writeText(p.query);
  setStatus("SOC query copied to clipboard");
}

cy.on("cxttap", "edge", (evt) => connectionMenu(evt.target, evt.originalEvent.clientX, evt.originalEvent.clientY));

export function connectionMenu(e, x, y, fromKeyboard) {
  if (isGroup(e)) { groupMenu(e.source(), x, y, fromKeyboard); return; }
  const [a, b, until] = [e.data("source"), e.data("target"), state.iocTime];
  edgeDetails(e);
  const items = [];
  if (e.data("count") === 1) {     // one flow: mark it here (D15); otherwise in the flow list
    items.push({ label: markedPairs.has(e.id()) ? "Unmark compromised" : "Mark compromised",
                 action: () => toggleOnlyFlow(e) });
  }
  if (cfg.soc_pivots !== false) {
    items.push({ label: `Filter SOC Dashboards: all conversations up to IOC time`, action: () => openPivot(a, b, until) },
               { label: "Copy SOC query", action: () => copyPivot(a, b, until) });
  }
  if (items.length) showMenu(x, y, [{ title: `${a} ↔ ${b}` }, ...items], fromKeyboard);
}

// The flow of a single-flow connection, marked or unmarked.
async function toggleOnlyFlow(e) {
  const conn = { src: e.data("source"), dst: e.data("target"), from: e.data("open_from"), to: e.data("open_to") };
  const params = withRange(new URLSearchParams({ src: conn.src, dst: conn.dst, from: conn.from, to: conn.to,
                                                 offset: 0, limit: 1 }));
  const within = withinOf(e);
  const r = await ask("/api/flows", params, within ? { within } : null);
  const key = r.flows.length ? flowOf(conn, r.flows[0]) : null;
  if (!key) throw new Error(`No flow of ${conn.src} → ${conn.dst} to mark`);
  return markedFlows.has(flowKey(key)) ? confirmUnmarkFlow(key) : markFlow(key);
}

cy.on("cxttap", "node", (evt) => hostMenu(evt.target, evt.originalEvent.clientX, evt.originalEvent.clientY));

export function hostMenu(n, x, y, fromKeyboard) {
  if (isGroup(n)) { groupMenu(n, x, y, fromKeyboard); return; }
  nodeDetails(n);
  showMenu(x, y, [
    { title: `${n.id()} @ ${contactsShown(n).join(" → ") || "now"}` },
    { label: "Expand inbound: who connected to it (past)", action: () => expand(n.id(), "in", "before") },
    { label: "Expand outbound: who it connected to (future)", action: () => expand(n.id(), "out", "after") },
    { label: "Expand outbound: who it connected to (past)", action: () => expand(n.id(), "out", "before") },
    { label: "Expand inbound: who connected to it (future)", action: () => expand(n.id(), "in", "after") },
    "-",
    ...(cfg.soc_pivots === false ? [] :
      [{ label: "Open host in SOC dashboard", action: () => openPivot(n.id(), null, null) }]),
    ...compromiseItems(n),
    ...(cfg.contacts ? [{ label: "Inside hosts that talked to it", action: () => findContacts(n.id()) }] : []),
    ...(cfg.analysis ? [
      { label: "Find paths from this host…", action: () => routeEnd(n.id(), "src") },
      { label: "Find paths to this host…", action: () => routeEnd(n.id(), "dst") }] : []),
    ...(groupable(n.id()).length ? [{ label: "Group its ordinary clients", action: () => gather(n.id()) }] : []),
    { label: "Remove from map", action: () => removeHost(n) },
    { label: "Add to shared exclude list", action: () => addExclude(n.id()) },
  ], fromKeyboard);
}
