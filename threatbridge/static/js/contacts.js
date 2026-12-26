// Who talked to it (ATK-11): the inside hosts that exchanged flows with an address, a
// network or a domain name. The first N (the toolbar's) go on the map; the rest are listed.
import { cfg } from "./state.js";
import { $, agrees, fail, listEntry, setStatus } from "./base.js";
import { unfold } from "./panel.js";
import { relayout } from "./layout.js";
import { addNode, mergeEdge } from "./elements.js";
import { draw, logged, settingsNow } from "./queries.js";

export async function findContacts(target) {
  unfold("contacts");
  const q = { op: "contacts", target, limit: settingsNow().limit };
  setStatus(`Looking for inside hosts that talked to ${target}…`);
  const r = await logged(q);
  draw(q, r);
  const onMap = new Set(r.connections.filter((e) => e.count).flatMap((e) => [e.source, e.target]));
  const rest = r.hosts.filter((h) => !onMap.has(h.ip));
  renderContacts(r, rest);
  relayout();
  setStatus(contactsText(r, r.hosts.length - rest.length, rest.length), false, r.truncated);
}

export function drawContacts(r) {
  const hosts = new Set(r.hosts.map((h) => h.ip));
  for (const e of r.connections) {
    if (!e.count) continue;
    const inside = hosts.has(e.source) ? e.source : e.target;
    for (const ip of [inside === e.source ? e.target : e.source, inside]) {
      addNode(ip, e.open_from || e.first_seen, {}, e.open_to || e.last_seen);
    }
    mergeEdge(e.source, e.target, inside === e.source ? "out" : "in", e, [r.start || "", r.end || "\uffff"]);
  }
}

function contactsText(r, drawn, rest) {
  if (!r.distinct_hosts) {
    return `${r.target}: no inside host talked to it` +
           (r.kind === "domain" && !r.addresses.length ? " (no address for it in the capture's DNS answers)" : "");
  }
  let msg = `${r.target}: ${r.distinct_hosts} inside host(s) talked to it, the first at ${r.hosts[0].first_seen}`;
  if (rest) msg += `; ${drawn} on the map, ${rest} listed`;
  if (r.truncated) msg += ` (the first ${r.hosts.length} only)`;
  return msg;
}

function renderContacts(r, rest) {
  $("contact-summary").textContent = r.distinct_hosts
    ? `${r.target}: ${r.distinct_hosts} inside host(s)` + (rest.length ? `, ${rest.length} not on the map:` : "")
    : `${r.target}: none`;
  $("contact-list").replaceChildren(...rest.map((h) => listEntry(
    h.ip, `first ${h.first_seen} · ${h.flows} flow(s): ${h.out} out, ${h.in} in`, "Add", () => addContact(h))));
}

// A listed host onto the map: its connections with the target's addresses, each way.
async function addContact(h) {
  if (h.peers.length > cfg.limits.contact_connections &&
      !agrees(`Draw ${h.ip}'s connections with ${h.peers.length} addresses?`)) return;
  for (const peer of h.peers) {
    for (const [source, target, direction] of [[h.ip, peer, "out"], [peer, h.ip, "in"]]) {
      const q = { op: "edge", source, target, direction, from: h.first_seen, to: h.last_seen };
      draw(q, await logged(q));
    }
  }
  relayout();
  for (const li of $("contact-list").children) {
    if (li.firstChild.firstChild.textContent === h.ip) li.remove();
  }
  setStatus(`Added ${h.ip}`);
}

$("contact-form").addEventListener("submit", (e) => {
  e.preventDefault();
  const target = $("contact-target").value.trim();
  if (!target) { setStatus("Enter an address, a network or a domain name", true); return; }
  findContacts(target).catch((err) => fail(err));
});
