// The details of the host or connection selected, and a connection's flows, a page at a time.
import { cfg, state } from "./state.js";
import { accountEvents, accountNames, bytesText, duration, protocolName, thousands } from "./text.js";
import { $, button, el, fail, keepFocus, setStatus, withTimes } from "./base.js";
import { cy, isGroup, linksOf } from "./canvas.js";
import { ask, getJSON, request, saveFile, withRange, WRITE_HEADERS } from "./requests.js";
import { groupDetails } from "./groups.js";
import { contactsShown, withinOf } from "./elements.js";
import { hasLeases, hasLogons, machineText, readAsUtc } from "./names.js";
import { incompleteText } from "./queries.js";
import { compromised, confirmUnmarkFlow, flowKey, flowOf, markedFlows, markFlow, markTimes } from "./marks.js";
import { beaconText, flagged } from "./flagged.js";

const FLOW_PAGE = 50;

export function showDetails(rows) {
  state.flowsFor = null;
  state.lastFlows = null;
  const dl = el("dl");
  for (const [k, v] of rows) dl.append(el("dt", { textContent: k }), el("dd", {}, ...withTimes(v == null ? "—" : String(v))));
  $("detail-body").replaceChildren(dl);
}

export function refreshDetails(ip) {
  const n = cy.getElementById(ip);
  if (state.detailsFor === ip && n.nonempty()) nodeDetails(n);
}

function compromisedText(ip) {
  const h = compromised.get(ip);
  if (!h) return "no";
  const time = markTimes(h.time, h.since, "yes, time unknown");
  const through = h.count - (h.direct ? 1 : 0);
  return through ? `${time} (through ${through} marked flow(s))` : time;
}

export function nodeDetails(n) {
  if (isGroup(n)) { groupDetails(n); return; }
  state.detailsFor = n.id();
  const names = (n.data("names") || []).map((x) => `${x.name} (${x.source})`);
  const rows = [
    ["Host", n.id()], ...(names.length ? [[names.length > 1 ? "Names" : "Name", names.join(", ")]] : []),
    ...(n.data("outside") ? [["Outside address", "yes"]] : []), [n.data("root") ? "Anchor time" : "First contact", n.data("anchor")],
    ...contactsShown(n).slice(1).map((t) => ["Last contact", t]), ["IOC root", n.data("root") ? "yes" : "no"],
    ["Compromised", compromisedText(n.id())],
    ...((compromised.get(n.id()) || {}).note ? [["Note", compromised.get(n.id()).note]] : []),
    ["Hops from IOC", n.data("depth")],
    ["Inbound expanded", n.data("expandedIn") ? "yes" : "no"],
    ["Outbound expanded", n.data("expandedOut") ? "yes" : "no"],
    ["Degree", linksOf(n).length],
  ];
  if (hasLeases()) rows.push(["Machine", machineText(n.data("machine"))]);
  if (readAsUtc(n.data("machine"))) rows.push(["Lease times", "the DHCP server's local time, read as UTC"]);
  showDetails(rows);
  if (hasLeases() && n.data("shared")) showHolders(n.id()).catch(() => {});
}

// Every machine that held the address in the time range, under the host's details.
async function showHolders(ip) {
  const dl = $("detail-body").querySelector("dl");       // drawn again meanwhile, the panel has another
  const r = await getJSON(`/api/machines?${withRange(new URLSearchParams({ ip }))}`);
  for (const m of r.held_by) {
    dl.append(el("dt", { textContent: "Held by" }),
              el("dd", {}, ...withTimes(`${machineText(m)}, ${m.from} → ${m.until || "end"}`)));
  }
}

export function edgeDetails(e) {
  if (isGroup(e)) { groupDetails(e.source()); return; }
  state.detailsFor = null;
  const rows = [
    ["Source", e.data("source")], ["Destination", e.data("target")],
    ["Connections", e.data("count")], ["Bytes", bytesText(e.data("bytes"))], ["Top dst ports", (e.data("ports") || []).join(", ")],
    ["Protocols", e.data("protocols").map(protocolName).join(", ")],
    ...(e.data("sensors").length ? [["Sensors", e.data("sensors").join(", ") + (e.data("sensors").length > 1 ? "; a flow that several saw counts once for each" : "")]] : []),
    ["First seen", e.data("first_seen")], ["Last seen", e.data("last_seen")],
  ];
  const beacon = flagged.beacons.get(e.id()), long = flagged.long.get(e.id());
  if (beacon) rows.push(["Beacon", beaconText(beacon)]);
  if (long) rows.push(["Long flows", `${long.flows}, the longest ${duration(long.longest)}`]);
  if (e.data("kept")) rows.push(["Marks keep", `${e.data("kept").marked} marked, ${e.data("kept").suspect} suspect ` +
                                               `of ${e.data("full").count}`]);
  const why = [];
  if (e.hasClass("called-back")) why.push(`${e.data("source")} connected to ${e.data("target")}, compromised by then`);
  if (e.hasClass("joining") && e.hasClass("suspect")) why.push("on a path between compromised hosts");
  if (why.length) rows.push(["Suspect because", why.join("; ")]);
  showDetails(rows);
  if (cfg.analysis) $("detail-body").append(el("section", { id: "line-timeline" }));
  state.flowsFor = { src: e.data("source"), dst: e.data("target"), from: e.data("open_from"), to: e.data("open_to"),
               within: withinOf(e) };
  if (hasLogons()) showAccounts(state.flowsFor).catch(() => {});
  loadFlows(state.flowsFor, 0).catch((err) => fail(err));
}

// The accounts that made the connection's flows (D28), under its details when any are known.
async function showAccounts(conn) {
  const r = await getJSON(`/api/accounts?${withRange(new URLSearchParams({ src: conn.src, dst: conn.dst,
                                                                           from: conn.from, to: conn.to }))}`);
  if (state.flowsFor !== conn || !r.accounts.length) return;
  const text = r.accounts.map((a) => `${a.account} (${a.flows} flow${a.flows === 1 ? "" : "s"})`).join(", ");
  $("detail-body").querySelector("dl").append(el("dt", { textContent: "Accounts" }),
                                              el("dd", { className: "accounts", textContent: text }));
}

async function loadFlows(conn, offset) {
  const params = withRange(new URLSearchParams({ src: conn.src, dst: conn.dst, from: conn.from,
                                                 to: conn.to, offset, limit: FLOW_PAGE }));
  const r = await ask("/api/flows", params, conn.within ? { within: conn.within } : null);
  if (state.flowsFor === conn) renderFlows(conn, r); // else another element was clicked meanwhile
}

// "SMB · tcp 51234 → 445 · 1.204 s · 12 pkts · 3,410 B"; missing values are left out.
export function flowMeta(f) {
  const ports = f.proto === "tcp" || f.proto === "udp" ? ` ${f.sport} → ${f.dport}` : "";
  return [f.protocols.map(protocolName).join("/"), `${f.proto || "?"}${ports}`,
          f.duration == null ? null : `${f.duration.toFixed(6).replace(/0{1,3}$/, "")} s`,
          f.packets == null ? null : `${thousands(f.packets)} pkts`,
          f.bytes == null ? null : `${thousands(f.bytes)} B` + (f.bytes_sent == null || f.bytes_received == null ? ""
            : ` (${thousands(f.bytes_sent)} sent, ${thousands(f.bytes_received)} received)`),
          f.state, f.sensor].filter((x) => x).join(" · ");
}

export function renderFlows(conn, r) {
  let section = $("flows");
  const stay = section && state.lastFlows && state.lastFlows.offset === r.offset ? section.querySelector("ol").scrollTop : 0;
  state.lastFlows = r;
  if (!section) $("detail-body").append(section = el("section", { id: "flows" }));
  const page = (label, offset, enabled) => button(label, () => loadFlows(conn, offset), { disabled: !enabled });
  const last = Math.max(0, Math.floor((r.total - 1) / FLOW_PAGE) * FLOW_PAGE);
  const info = el("span", { textContent: r.flows.length
    ? `${r.offset + 1}–${r.offset + r.flows.length} of ${thousands(r.total)}`
    : "none in the time range" });
  const pager = el("div", { className: "pager" }, page("First", 0, r.offset > 0),
                   page("Older", Math.max(0, r.offset - FLOW_PAGE), r.offset > 0), info,
                   page("Newer", r.offset + FLOW_PAGE, r.offset + FLOW_PAGE < r.total),
                   page("Last", last, r.offset < last));
  const list = el("ol", { className: "flows", start: r.offset + 1 }, ...r.flows.map((f) => {
    const li = el("li", { textContent: f.start }, el("small", { textContent: flowMeta(f) }));
    if (f.accounts && f.accounts.length) {
      li.append(el("small", { className: "accounts", textContent: `Account: ${accountNames(f.accounts).join(", ")}`,
                              title: accountEvents(f.accounts) }));
    }
    if (f.community_id) li.append(el("code", { className: "cid", textContent: f.community_id, title: "Community ID" }));
    const key = flowOf(conn, f), mark = key && markedFlows.get(flowKey(key));
    if (mark && mark.note) li.append(el("small", { className: "note", textContent: mark.note }));
    const actions = flowActions(conn, f);
    if (actions) li.append(actions);
    return li;
  }));
  keepFocus(section, () => {
    const lacks = incompleteText("The list", r.incomplete);
    section.replaceChildren(el("h3", { textContent: "Flows, oldest first" }), ...(lacks ? [el("p", { className: "warn", textContent: lacks })] : []), pager, list);
    list.scrollTop = stay;             // a flow marked in the middle of it stays under the pointer
  });
}

// A flow's own actions: mark it compromised (D15), and in Security Onion mode its packets.
function flowActions(conn, f) {
  const span = el("span", { className: "actions" });
  const key = flowOf(conn, f);
  if (key) {
    const marked = markedFlows.has(flowKey(key));
    span.append(button(marked ? "Unmark" : "Mark compromised", () => (marked ? confirmUnmarkFlow(key) : markFlow(key)),
                       { className: "mark", ariaLabel: `${marked ? "Unmark" : "Mark compromised"}, flow of ${f.start}` }));
  }
  if (f.id && cfg.soc_pivots !== false) {
    if (f.soc_pcap) {
      span.append(el("a", { href: f.soc_pcap, target: "_blank", rel: "noopener noreferrer", textContent: "PCAP in SOC" }));
    }
    if (cfg.pcap_download) span.append(button("Download PCAP", () => downloadPcap(conn, f)));
  }
  return span.childElementCount ? span : null;
}

async function downloadPcap(conn, f) {
  setStatus(`Asking the sensor for the packets of ${conn.src} → ${conn.dst} at ${f.start}…`);
  const blob = await request("/api/pcap", { method: "POST", headers: WRITE_HEADERS,
                                            body: JSON.stringify({ id: f.id, time: f.start }) }, "blob");
  saveFile(blob, `${conn.src}_${conn.dst}_${f.start}.pcap`.replace(/[:]/g, "-"));
  setStatus(`PCAP of ${conn.src} → ${conn.dst} at ${f.start}: ${thousands(blob.size)} B`);
}
