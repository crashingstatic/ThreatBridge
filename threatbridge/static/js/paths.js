// Attack paths between marked hosts, every path between two hosts, and the timelines of both and of
// threat lines.
import { cfg, state } from "./state.js";
import { accountNames, cellText, duration, protocolName, thousands, timesText } from "./text.js";
import { $, button, clickable, count, el, fail, hintItem, keepFocus, setStatus, sleep } from "./base.js";
import { cy } from "./canvas.js";
import { unfold } from "./panel.js";
import { askLatest, giveUp, windowParams } from "./requests.js";
import { relayout } from "./layout.js";
import { addNode, mergeEdge } from "./elements.js";
import { hasLogons } from "./names.js";
import { focus } from "./highlight.js";
import { draw, logged } from "./queries.js";
import { flowMeta } from "./details.js";
import { addLine, lineOffMap } from "./line.js";
import { compromised, markEdges, usedMarks } from "./marks.js";
import { asTheirs } from "./hiding.js";

export let shownPaths = null;       // the attack paths listed: /api/paths' pairs (for the report, D31)

// The connection a hop goes over: a call back goes over one that its target opened.
const opened = (h) => (h.called_back ? [h.target, h.source] : [h.source, h.target]);

function pathElements(p) {
  let els = cy.collection();
  for (const h of p.hops) {
    els = els.union(cy.getElementById(h.source)).union(cy.getElementById(h.target))
      .union(cy.getElementById(opened(h).join("->")));
  }
  return els;
}

// Put paths on the map, their connections marked with `cls`.
// Attack paths are searched again after every change to the marks: they don't bring back a host the
// analyst took off the map (D51).
const takenOff = () => new Set(state.queries.filter((q) => q.op === "remove" && cy.getElementById(q.ip).empty()).map((q) => q.ip));

function drawPaths(paths, cls) {
  const off = cls === "attack" ? takenOff() : new Set();
  cy.batch(() => {
    cy.edges().removeClass(`${cls} ${cls}-back`);
    for (const p of paths) {
      for (const h of p.hops) {
        if (off.has(h.source) || off.has(h.target)) continue;
        addNode(h.source, h.time, {});
        addNode(h.target, h.time, {});
        const ports = h.proto === "tcp" || h.proto === "udp" ? [h.dport] : [];
        mergeEdge(...opened(h), "out", { count: 1, ports, protocols: h.protocols, first_seen: h.start, last_seen: h.start,
                                         open_from: h.time, open_to: h.time })
          .addClass(h.called_back ? `${cls} ${cls}-back` : cls);
      }
    }
    markEdges();
  });
}

// The accounts of each hop of a path (D28), "CORP\\alice → CORP\\admin", a hop whose account
// differs from the hop before it highlighted; null when no hop's account is known.
function pathAccounts(p) {
  const names = p.hops.map((h) => accountNames(h.accounts));
  if (!names.some((n) => n.length)) return null;
  const small = el("small", { className: "accounts" });
  let before = null;
  names.forEach((n, i) => {
    if (i) small.append(" → ");
    const changed = before && n.length && !n.some((a) => before.includes(a));
    small.append(el("span", { className: changed ? "changed" : "", textContent: n.length ? n.join("/") : "?" }));
    if (n.length) before = n;
  });
  return small;
}

// ---- timelines (D30): a path's hops, or a threat line's connections, in time order ----------
// Less than 0 where the two times are of clocks that differ (D42).
const gapText = (from, to) => {
  const seconds = (Date.parse(to) - Date.parse(from)) / 1000;
  return seconds <= -0.5 ? `−${duration(-seconds)}` : `+${duration(Math.max(0, seconds))}`;
};
const LINE_PARTS = { up: "earlier", selected: "selected", down: "later" };

const callBack = (h) => `${h.target} connected to ${h.source}`;

// {title, columns, rows: [{cells (the copied text), time, gap, hosts, meta, accounts, part}]}.
export function pathTimeline(p, what) {
  const columns = ["Time", "Gap", "From", "To", "Opened by", "Opened", "Proto", "Src port", "Dst port", "Protocol", "Packets", "Bytes",
                   "Bytes sent", "Bytes received"];
  if (hasLogons()) columns.push("Accounts");
  const rows = p.hops.map((h, i) => {
    const gap = i ? gapText(p.hops[i - 1].time, h.time) : "";
    const accounts = accountNames(h.accounts);
    const cells = [h.time, gap, h.source, h.target, opened(h)[0], h.start, h.proto, h.sport, h.dport,
                   h.protocols.map(protocolName).join("/"), h.packets, h.bytes, h.bytes_sent, h.bytes_received];
    if (hasLogons()) cells.push(accounts.join(", "));
    const meta = [h.called_back && callBack(h), h.start < h.time && `open since ${h.start}`, flowMeta(h)]
      .filter((x) => x).join(" · ");
    return { cells, time: h.time, gap, hosts: `${h.source} → ${h.target}`, meta, accounts };
  });
  const hosts = [p.hops[0].source, ...p.hops.map((h) => h.target)];
  return { title: `${what} ${hosts.join(" → ")}`, columns, rows };
}

export function lineTimeline(r) {
  const columns = ["First flow", "Last flow", "Gap", "From", "To", "Part", "Flows", "Dst ports", "Protocols"];
  const labelled = r.edges.some((e) => e.accounts);
  if (labelled) columns.push("Accounts");
  const edges = r.edges.filter((e) => e.count && e.first_seen)
    .sort((x, y) => x.first_seen.localeCompare(y.first_seen) || x.source.localeCompare(y.source));
  const rows = edges.map((e, i) => {
    const gap = i ? gapText(edges[i - 1].first_seen, e.first_seen) : "";
    const accounts = e.accounts || [];
    const protocols = e.protocols.map(protocolName).join("/");
    const cells = [e.first_seen, e.last_seen, gap, e.source, e.target, LINE_PARTS[e.role], e.count,
                   e.ports.join(", "), protocols];
    if (labelled) cells.push(accounts.join(", "));
    const meta = [`${thousands(e.count)} flow${e.count === 1 ? "" : "s"}`, e.ports.join(", "), protocols]
      .filter((x) => x).join(" · ");
    return { cells, time: e.first_seen, gap, hosts: `${e.source} → ${e.target}`, meta, accounts, part: e.role };
  });
  return { title: `Threat line through ${r.a} → ${r.b}`, columns, rows };
}

// Tab-separated, a header line first: pastes into a spreadsheet or a report. A spreadsheet takes the quotes off
// a cell that starts with one, so that is never the first character either. The gaps ("+10 min") stay as shown.
function timelineText(t) {
  const cell = (v, gap) => (v === gap ? v : cellText(String(v ?? "").replace(/[\t\r\n]+/g, " ")).replace(/^\s*"/, "'$&"));
  return [t.columns.join("\t"), ...t.rows.map((r) => r.cells.map((v) => cell(v, r.gap)).join("\t"))].join("\n") + "\n";
}

function timelineList(t) {
  const copy = button("Copy", () => navigator.clipboard.writeText(timelineText(t))
    .then(() => setStatus(`${t.title}: timeline copied to clipboard`)).catch(fail), { className: "copy" });
  const list = el("ol", { className: "timeline" }, ...t.rows.map((r) => {
    const li = el("li", { className: r.part || "" },
                  el("span", { className: "time", textContent: timesText(r.time) }),
                  r.gap ? el("span", { className: "gap", textContent: r.gap }) : "",
                  el("div", { textContent: r.hosts }), el("small", { textContent: r.meta }));
    if (r.accounts.length) li.append(el("small", { className: "accounts", textContent: `Account: ${r.accounts.join(", ")}` }));
    return li;
  }));
  return [list, copy];
}

// A path's timeline in the details panel.
function showPathTimeline(p, what) {
  const t = pathTimeline(p, what);
  state.detailsFor = null;
  state.flowsFor = null;
  state.lastFlows = null;
  $("detail-body").replaceChildren(el("h3", { className: "timeline-title", textContent: t.title }), ...timelineList(t));
}

// A threat line's timeline under its connection's details, folded.
export function showLineTimeline(r, conn, q) {
  const section = $("line-timeline");
  if (!section || state.flowsFor !== conn) return;          // another element was clicked meanwhile
  const t = lineTimeline(r);
  section.replaceChildren(el("details", {}, el("summary", { textContent: `Threat line timeline (${t.rows.length})` }),
                              ...timelineList(t)));
  const off = lineOffMap(r), few = (n, what) => (n ? [`${n} ${what}${n === 1 ? "" : "s"}`] : []);
  const rest = [...few(off.hosts, "host"), ...few(off.connections, "connection")].join(" and ");
  if (!rest) return;
  const add = button(`Add ${rest} to the map`, () => {
    add.remove();
    addLine(q, r);
  }, { className: "add-line" });
  section.prepend(add);
}

// "a → b → c", and below it the first and last hop's times; click to focus on the path.
function pathItem(p, what) {
  const hosts = [p.hops[0].source, ...p.hops.map((h) => h.target)];
  // In spans: a timestamp wraps as a whole.
  const [first, last] = [p.hops[0], p.hops[p.hops.length - 1]].map((h) => el("span", { textContent: timesText(h.time) }));
  const entry = el("div", { textContent: hosts.join(" → ") }, el("small", {}, first, " → ", last));
  const li = el("li", { className: "path" }, entry);
  if (p.hops[0].called_back) entry.append(el("small", { textContent: callBack(p.hops[0]) }));
  const accounts = pathAccounts(p);
  if (accounts) {
    entry.append(accounts);
    if (accounts.querySelector(".changed")) li.classList.add("account-change");
  }
  clickable(entry, () => {
    focus(pathElements(p));
    setStatus(`${what} ${hosts[0]} → ${hosts[hosts.length - 1]}, ${p.hops.length} hop(s)`);
    showPathTimeline(p, what);
  });
  return li;
}

// Re-run after every change to compromised hosts or excludes, in the background; draws the
// paths in red. The server sends the first few paths per pair of hosts; "Show all" lists the rest.
export let pathsBusy = null;     // the search under way (a promise), until its answer is shown
export let pathsMissing = null;  // why the list isn't the answer; null if it is
export let pathsWith = null;     // the settings it was worked out with
let pathsOurs = false;    // whether something this analyst did asked for it (D51)
export async function refreshPaths(quiet, goOn, theirs) {
  if (!cfg.analysis) return;
  if (!theirs) pathsOurs = true;
  giveUp("paths");
  const mine = pathsBusy = searchPaths(quiet, goOn, () => mine === pathsBusy);
  try { await mine; } finally { if (mine === pathsBusy) { pathsBusy = null; pathsOurs = false; } }
}

async function searchPaths(quiet, goOn, wanted) {
  await sleep(100);                    // marks made in quick succession are searched once
  if (!wanted()) return;
  const slow = setTimeout(() => { if (wanted()) noPaths("Searching…"); }, 1000);
  const params = windowParams();
  if (goOn) params.set("go_on", "true");
  let r;
  try {
    r = await askLatest("paths", "/api/paths", params);
  } catch (err) {
    if (!wanted()) return;             // a newer search took its place
    if (err.seconds) {
      noPaths(`The search would take about ${duration(err.seconds)}.`, "Search anyway");
      setStatus(`Attack paths not searched: that would take about ${duration(err.seconds)}`);
      return;
    }
    noPaths("The search stopped early.", "Search again");
    throw err;
  } finally {
    clearTimeout(slow);
  }
  if (wanted()) showPaths(r, quiet);
}

// No list of paths, and why; with a button that searches, however long it takes.
function noPaths(why, again) {
  shownPaths = pathsWith = null;
  pathsMissing = why;
  drawPaths([], "attack");
  count("paths", "");
  const li = hintItem(why);
  if (again) li.append(" ", button(again, () => refreshPaths(false, true)));
  $("paths").hidden = false;
  keepFocus($("path-list"), () => $("path-list").replaceChildren(li));
}

const PATHS_SHOWN = 3;            // of each pair of hosts, until the analyst asks for the rest
const openPairs = new Set();      // the pairs asked for: "from->to"
const absentText = (hosts) => `Not in the evidence: ${hosts.join(", ")}`;

function showPaths(r, quiet) {
  shownPaths = r.pairs;
  pathsWith = r.made_with;
  usedMarks(r);
  pathsMissing = null;
  const paths = r.pairs.flatMap((pair) => pair.paths);
  if (pathsOurs) drawPaths(paths, "attack"); else asTheirs(() => drawPaths(paths, "attack"));
  if (paths.length) relayout(!pathsOurs);
  const entries = r.pairs.flatMap((pair) => {
    const head = el("li", { className: "pair" }, el("span", { textContent: `${pair.from} → ${pair.to}: ` +
      (pair.truncated ? `first ${pair.paths.length} paths` : `${pair.paths.length} path(s)`) }));
    if (pair.truncated) head.append(button("Show all", () => findRoutesBetween(pair.from, pair.to)));
    const id = `${pair.from}->${pair.to}`, items = pair.paths.map((p) => pathItem(p, "Attack path"));
    if (items.length <= PATHS_SHOWN + 1 || openPairs.has(id)) return [head, ...items];
    const rest = items.splice(PATHS_SHOWN), more = el("li", { className: "more" });
    more.append(button(`${rest.length} more`, () => { openPairs.add(id); more.replaceWith(...rest); rest[0].firstChild.focus(); }));
    return [head, ...items, more];
  });
  if (!r.pairs.length && compromised.size > 1) entries.push(hintItem("No time-consistent path between the marked hosts."));
  if (r.absent.length) entries.push(hintItem(absentText(r.absent)));
  // Nothing to say: not there, and the focus is with the marks it came from (D61).
  if (!entries.length && $("paths").contains(document.activeElement)) $("compromised-section").querySelector("summary").focus();
  $("paths").hidden = !entries.length;
  keepFocus($("path-list"), () => $("path-list").replaceChildren(...entries));
  const more = r.pairs.some((pair) => pair.truncated) ? "+" : "";
  count("paths", compromised.size > 1 ? `${thousands(paths.length)}${more}` : "");
  if (!quiet) setStatus(`${paths.length}${more} attack path(s) between ${compromised.size} compromised host(s)`);
}

// ---- every path between two hosts -----------------------------------------
// The attacker leaves the first host once active on it, and is in on the second by its time.
function compromiseTime(ip, end) {
  const h = compromised.get(ip);
  return (h && (end === "src" ? h.since : h.by)) || "";
}

// From the host menu: set one end (with its compromise time, if marked); search once both are set.
export function routeEnd(ip, end) {
  const other = end === "src" ? "dst" : "src";
  $(`route-${end}`).value = ip;
  $(`route-${end}-time`).value = timesText(compromiseTime(ip, end));
  const otherIp = $(`route-${other}`).value.trim();
  if (otherIp && otherIp !== ip) return findRoutes();
  unfold("routes");
  $(`route-${other}`).focus();
  return null;
}

async function findRoutesBetween(src, dst) {
  for (const [end, ip] of [["src", src], ["dst", dst]]) {
    $(`route-${end}`).value = ip;
    $(`route-${end}-time`).value = timesText(compromiseTime(ip, end));
  }
  await findRoutes();
}

async function findRoutes() {
  unfold("routes");
  const src = $("route-src").value.trim(), dst = $("route-dst").value.trim();
  if (!src || !dst) { setStatus("Enter both hosts to find the paths between them", true); return; }
  const q = { op: "routes", src, dst, src_time: $("route-src-time").value.trim(),
              dst_time: $("route-dst-time").value.trim(), window: $("window").value.trim() };
  setStatus(`Finding every path from ${src} to ${dst}…`);
  state.shownRoutes = null;
  drawPaths([], "route");
  $("route-list").replaceChildren();
  $("route-summary").textContent = "";
  let r;
  try {
    r = await logged(q, "routes");
  } catch (err) {
    if (!err.late) $("route-summary").textContent = `${src} to ${dst}: the search stopped early`;
    throw err;
  }
  draw(q, r);
  relayout();
  if (r.paths.length) {
    const edges = cy.edges(".route");
    focus(edges.union(edges.connectedNodes()));
  }
  setStatus($("route-summary").textContent, false, r.truncated);
}

// Every path between two hosts, drawn and listed.
export function showRoutes(r) {
  drawPaths(r.paths, "route");
  state.shownRoutes = r;
  $("route-list").replaceChildren(...r.paths.map((p) => pathItem(p, "Path")));
  if (!r.paths.length) $("route-list").append(hintItem("No time-consistent path."));
  if (r.absent.length) $("route-list").append(hintItem(absentText(r.absent)));
  $("route-summary").textContent = r.truncated
    ? `First ${r.paths.length} paths from ${r.src} to ${r.dst}, shortest first; there are more`
    : `${r.paths.length} path(s) from ${r.src} to ${r.dst}`;
}

$("route-form").addEventListener("submit", (e) => {
  e.preventDefault();
  findRoutes().catch((err) => fail(err));
});
