// What the report says (D31), as sections: [{title, parts, appendix}], each part {text}, {heading}, {image}
// or {table: {columns, rows}}. The findings come first; what they rest on is in the appendix.
import { cfg, state } from "./state.js";
import { accountNames, protocolName } from "./text.js";
import { cy, hosts, links } from "./canvas.js";
import { groupText, groupWith } from "./groups.js";
import { hasLeases, machineText } from "./names.js";
import { answered, defaultTime, incompleteText, lacking, nobodyText } from "./queries.js";
import { hiddenWith } from "./hiding.js";
import { lineTimeline, pathsMissing, pathsWith, pathTimeline, shownPaths } from "./paths.js";
import { ofOther } from "./maps.js";
import { clockName, clockText, notReadReason } from "./evidence.js";

// The settings a result was worked out with; `excludes`: the exclude list as the report prints it.
function withText(w, excludes) {
  const range = w.range_from || w.range_to;
  return [`Window ${w.window}`, `at most ${w.hops} hops`, range && `${w.range_from || "…"} → ${w.range_to || "…"}`,
          w.filters.length && `filters: ${w.filters.join(" AND ")}`,
          JSON.stringify(w.excludes) !== JSON.stringify(excludes) ? `excluded then: ${w.excludes.join(", ") || "nothing"}`
            : excludes.length && "without what the exclude list names"].filter((t) => t).join(" · ");
}

// A query the map was built from: [what was asked, its Window, the time searched, what it found].
function queryRow(q) {
  const r = answered.get(q) || {}, span = (from, to) => (from ? `${from} → ${to || from}` : null);
  switch (q.op) {
    case "root": case "expand": {
      const found = r.peers && (r.distinct_peers == null ? `${r.peers.length} peer(s)` : `${r.peers.length} of ${r.distinct_peers} peer(s)`);
      const order = `${{ bottom: "rarest", bytes: "most bytes" }[q.order] || "most connections"} first`;
      return [`${q.ip}: ${q.direction === "in" ? "inbound" : "outbound"}, ${(q.time || defaultTime(q.direction)) === "before" ? "past" : "future"}`,
              q.window, span(r.start, r.end),
              found && (r.peers.length ? `${found}, ${order}${r.truncated ? "; others may belong here" : ""}` : r.nothing && !r.nothing.seen ? "not in the evidence" : nobodyText(r, ""))];
    }
    case "threatline": return [`Threat line through ${q.a} → ${q.b}`, q.window, span(q.from, q.to), r.nodes && `${r.nodes.length} host(s)`];
    case "routes": return [`Paths ${q.src} → ${q.dst}`, q.window,
                           q.src_time || q.dst_time ? span(q.src_time || "…", q.dst_time || "…") : null, r.paths && `${r.paths.length} path(s)`];
    case "contacts": return [`Who talked to ${q.target}`, null, null, r.hosts && `${r.hosts.length} host(s)`];
    case "edge": return [`Connection ${q.source} → ${q.target}`, null, span(q.from, q.to), r.count != null ? `${r.count} flow(s)` : null];
    case "remove": return [`${q.ip} removed from the map`, null, null, null];
    default: return null;
  }
}

const NONE = { text: "None." };
const dash = (v) => (v == null || v === "" ? "—" : v);
const table = (columns, rows) => ({ table: { columns, rows } });
const tableOr = (columns, rows) => (rows.length ? table(columns, rows) : NONE);

// `made`: what the report is of, {evidence, exported, excludes, names, image}: the evidence files hashed
// (null: not a case), /api/export's answer, the exclude list, each host's name, and the map's picture.
export function reportSections(made) {
  const about = Object.assign({}, made, {
    host: (ip) => (made.names.get(ip) ? `${ip} (${made.names.get(ip)})` : ip),
    with: (w) => (w ? [{ text: withText(w, made.excludes) }] : []),
    hops: [],                      // each path listed, hop by hop, for the appendix
  });
  const findings = [markedHosts(about), attackPaths(about), pathsBetween(about), threatLine(about), theMap(about), theCase(),
                    filtersAndExcludes(about)];
  const appendix = [pathsByHop(about), flowsMarked(about), hostsShown(), queriesMade(), evidenceFiles(about), clocks(), notRead(),
                    settings(about)];
  const there = (s) => s;
  return [...findings.filter(there), ...appendix.filter(there).map((s) => Object.assign(s, { appendix: true }))];
}

function markedHosts({ exported, names }) {
  return { title: "Marked hosts", parts: [tableOr(["Host", "Name", "In by", "Active from", "Note", "Marked itself", "Marked flows"],
    exported.hosts.map((h) => [h.ip, dash(names.get(h.ip)), dash(h.time), dash(h.since), h.note,
                               h.marked === "flows" ? "no" : "yes", h.marked === "flows" ? h.count : h.count - 1]))] };
}

// ---- paths: each in one row; hop by hop in the appendix, under its number --------------------
const howMany = ({ paths, truncated }) => (truncated ? `the first ${paths.length} paths` : `${paths.length} path(s)`);

function pathTable({ host, hops }, paths, letter, what) {
  const labelled = paths.some((p) => p.hops.some((h) => accountNames(h.accounts).length));
  const over = (h) => [h.protocols.map(protocolName).join("/") || h.proto, h.dport, h.called_back && "called back"].filter((t) => t).join(" ");
  return table(["", "Path", "First hop", "Last hop", "Over", ...(labelled ? ["Accounts"] : [])], paths.map((p, i) => {
    const t = pathTimeline(p, what), id = `${letter}${i + 1}`;
    hops.push({ heading: `${id}. ${t.title}` }, table(t.columns, t.rows.map((r) => r.cells)));
    return [id, [p.hops[0].source, ...p.hops.map((h) => h.target)].map(host).join(" → "), p.hops[0].time, p.hops[p.hops.length - 1].time,
            p.hops.map(over).join(" → "),
            ...(labelled ? [p.hops.map((h) => accountNames(h.accounts).join("/") || "?").join(" → ")] : [])];
  }));
}

function attackPaths(about) {
  if (!cfg.analysis) return null;
  const found = (shownPaths || []).filter((pair) => pair.paths.length);
  const parts = found.flatMap((pair, i) => [
    { heading: `${about.host(pair.from)} → ${about.host(pair.to)}: ${howMany(pair)}` },
    pathTable(about, pair.paths, found.length > 1 ? `A${i + 1}.` : "A", "Attack path")]);
  return { title: "Attack paths", parts: [
    ...(parts.length ? parts : [pathsMissing ? { text: pathsMissing } : NONE]), ...about.with(pathsWith)] };
}

function pathsBetween(about) {
  const found = state.shownRoutes;
  if (!found || !found.paths.length) return null;
  return { title: "Paths between two hosts", parts: [
    { heading: `${about.host(found.src)} → ${about.host(found.dst)}: ${howMany(found)}` },
    pathTable(about, found.paths, "B", "Path"), ...about.with(found.made_with)] };
}

function threatLine(about) {
  const line = state.shownLine;
  if (!line) return null;
  const t = lineTimeline(line);
  return { title: "Threat line", parts: [{ heading: t.title }, table(t.columns, t.rows.map((r) => r.cells)),
    ...(line.truncated ? [{ text: "Stopped at the host limit: the line is incomplete." }] : []), ...about.with(line.made_with)] };
}

function pathsByHop({ hops }) {
  return hops.length ? { title: "Paths, hop by hop", parts: hops } : null;
}

// ---- the map, and what it was made from ----------------------------------------------------------
const onMap = () => hosts().union(links()).not(".mark-hidden");

function theMap({ image, host, excludes }) {
  const shown = onMap(), hidden = cy.edges(".mark-hidden").length, root = cy.nodes("[?root]").map((n) => n.id())[0];
  const some = state.queries.filter((q) => { const r = answered.get(q); return r && r.peers && r.distinct_peers > r.peers.length; });
  const ioc = root ? ` IOC host ${host(root)}${state.iocTime ? `, ${state.iocTime}` : ""}.` : "";
  return { title: "Map", parts: [{ image },
    { text: `${shown.nodes().length} host(s), ${shown.edges().length} connection(s).${ioc}` },
    ...cy.nodes("[?clients]").map((n) => ({ text: `Drawn as one: ${groupText(n)} of ${host(n.data("host"))}, ` +
      "which did what most of its clients did." })),
    ...(ofOther() ? [{ text: "This map was made from other evidence than this report's." }] : []),
    ...(lacking().length ? [{ text: incompleteText("The map", lacking()) }] : []),
    ...(hidden ? [{ text: `${hidden} connection(s) hidden: on no line in time to or from a marked host. ${withText(hiddenWith, excludes)}` }] : []),
    ...some.map((q) => { const [what, , , found] = queryRow(q); return { text: `${what}: ${found}.` }; })] };
}

function hostsShown() {
  const shown = onMap().nodes().sort((a, b) => a.id().localeCompare(b.id(), "en", { numeric: true }));
  const grouped = cy.nodes("[?clients]").nonempty(), leases = hasLeases();
  return { title: "Hosts on the map", parts: [tableOr(
    ["Host", "Names", "Outside", "First contact", ...(leases ? ["Machine"] : []), ...(grouped ? ["Drawn as one with"] : [])],
    shown.map((n) => [
      n.id(), dash((n.data("names") || []).map((x) => `${x.name} (${x.source})`).join(", ")), n.data("outside") ? "yes" : "no",
      dash(n.data("anchor")), ...(leases ? [machineText(n.data("machine"))] : []),
      ...(grouped ? [n.hasClass("grouped") ? `clients of ${groupWith(n.id()).data("host")}` : "—"] : [])]))] };
}

// Hosts removed one after the other are in one row.
function queriesMade() {
  const rows = [];
  for (const [i, q] of state.queries.entries()) {
    const row = queryRow(q), last = rows[rows.length - 1];
    if (row && q.op === "remove" && i && state.queries[i - 1].op === "remove") last[0] = last[0].replace(" removed", `, ${q.ip} removed`);
    else if (row) rows.push(row);
  }
  return { title: "Queries the map was built from", parts: [
    tableOr(["Query", "Window", "Time searched", "Found"], rows.map((row) => row.map(dash)))] };
}

function filtersAndExcludes({ excludes }) {
  return { title: "Filters and excludes", parts: [
    { heading: "Filters" }, tableOr(["Filter"], state.filters.map((f) => [f])),
    { heading: "Shared exclude list" }, tableOr(["Entry"], excludes.map((e) => [e]))] };
}

const FLOW_COLUMNS = [["Start", "start"], ["End", "end"], ["Source", "src"], ["Src port", "sport"], ["Destination", "dst"], ["Dst port", "dport"],
  ["Proto", "proto"], ["Protocols", "protocols"], ["Packets", "packets"], ["Bytes", "bytes"], ["Bytes sent", "bytes_sent"],
  ["Bytes received", "bytes_received"], ["Community ID", "community_id"], ["Accounts", "accounts"], ["Status", "status"]];

function flowsMarked({ exported, with: made }) {
  const cell = (f, k) => (k === "protocols" ? f[k].map(protocolName).join("/") : Array.isArray(f[k]) ? f[k].join(", ") : f[k]);
  const flows = exported.flows.slice().sort((x, y) => x.start.localeCompare(y.start));
  return { title: "Marked and suspect flows", parts: [
    tableOr(FLOW_COLUMNS.map(([title]) => title), flows.map((f) => FLOW_COLUMNS.map(([, k]) => cell(f, k)))),
    ...(exported.truncated ? [{ text: `The first ${exported.flows.length} only.` }] : []), ...made(exported.made_with)] };
}

// ---- the evidence ----------------------------------------------------------------------------
const more = ({ total, list }) => (total > list.length ? [{ text: `${total - list.length} more.` }] : []);

function theCase() {
  const c = cfg.case, rows = [["Source", cfg.backend === "case" ? "Evidence files (post-mortem mode)" : "Security Onion"]];
  if (c) {
    rows.push(["First flow", dash(c.start)], ["Last flow", dash(c.end)], ["Flows", c.flows],
              ["Refused connections, not counted", c.refused], ["Denied connections, not counted", c.denied], ["Hosts", c.hosts],
              ["Names in DNS answers", c.dns_names], ["DHCP holdings", c.leases], ["Flows with an account", c.logons],
              ["Files not read, whole or in part", c.unread.total]);
    if (c.dhcp_read_as_utc.length) rows.push(["DHCP logs whose local times were read as UTC", c.dhcp_read_as_utc.join(", ")]);
  }
  return { title: "Case", parts: [table(["", ""], rows)] };
}

function evidenceFiles({ evidence }) {
  if (!evidence) return null;
  return { title: "Evidence files", parts: [evidence.files.length
    ? table(["File", "Bytes", "Modified (UTC)", "SHA-256", "Since the case was built"],
            evidence.files.map((f) => [f.path, f.size, f.modified, dash(f.sha256), f.state]))
    : { text: "None: the flows were given directly." }] };
}

function clocks() {
  if (!cfg.case || !cfg.case.clocks.total) return null;
  const k = cfg.case.clocks;
  return { title: "Clocks", parts: [table(["Source", "Clock"], k.list.map((c) => [clockName(c), dash(clockText(c, k.list))])), ...more(k),
                                    { text: `Tolerance: ${k.tolerance} s.` }] };
}

function notRead() {
  if (!cfg.case) return null;
  const u = cfg.case.unread;
  return { title: "Not read", parts: [tableOr(["File", "What"], u.list.map((i) => [i.file, notReadReason(i)])), ...more(u)] };
}

function settings({ evidence }) {
  const rows = [["Inside networks (TB_INTERNAL_NETS)", (cfg.internal_nets || []).join(", ")],
                ["Beacon score (TB_BEACON_SCORE)", cfg.beacon_score], ["Beacon flows (TB_BEACON_MIN)", cfg.beacon_min],
                ["Long connection, seconds (TB_LONG_CONNECTION)", cfg.long_connection],
                ...Object.entries((evidence && evidence.settings) || {})];
  return { title: "Settings", parts: [table(["", ""], rows.map(([k, v]) => [k, dash(v)]))] };
}
