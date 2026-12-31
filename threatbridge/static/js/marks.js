// Marks (D15): hosts and flows marked compromised, shared or an opened map's own.
import { cfg, state } from "./state.js";
import { pick } from "./text.js";
import { $, agrees, button, by, count, el, fail, keepFocus, listEntry, setStatus, some } from "./base.js";
import { cy, links } from "./canvas.js";
import { clearForm, getJSON, refreshChanges, write, writes } from "./requests.js";
import { refreshDetails, renderFlows } from "./details.js";
import { covered, excludeList, excludesChanged, renderExcludes, usedExcludes } from "./excludes.js";
import { refreshHiding } from "./hiding.js";
import { refreshPaths } from "./paths.js";
import { keepWorking } from "./maps.js";

export let compromised = new Map(); // ip -> {ip, time, note, direct, count}: every marked host (D15)
export let markedFlows = new Map(); // flowKey -> marked flow
export let markedPairs = new Set(); // "src->dst" of the connections holding a marked flow
export let marks = { hosts: [], flows: [] };   // the marks shown: hosts marked themselves, and flows
let shared = null;           // the shared marks as last read: {hosts, marked, flows, version}

export const flowKey = (f) => [f.src, f.dst, f.start, f.sport, f.dport, f.proto].join("|");

// A listed flow as a mark names it; null if it lacks what a mark needs.
export function flowOf(conn, f) {
  if (!Number.isInteger(f.sport) || !Number.isInteger(f.dport) || f.proto == null) return null;
  return { src: conn.src, dst: conn.dst, start: f.start, sport: f.sport, dport: f.dport, proto: String(f.proto) };
}

// When a mark says the attacker was in by, and active on the host from.
export const markTimes = (time, since, unknown) => (time || unknown) + (since ? `, active from ${since}` : "");

// Every marked host, as the server works them out (compromised.marked_hosts, and `by` as
// compromised.reached: the latest a path may reach it, null for any time).
function markedHosts(hosts, flows) {
  const out = new Map(hosts.map((h) => [h.ip, { ip: h.ip, time: h.time, since: h.since, by: h.time, note: h.note || "",
                                                direct: true, count: 1 }]));
  for (const f of flows) {
    for (const ip of new Set([f.src, f.dst])) {
      if (!out.has(ip)) out.set(ip, { ip, time: null, since: null, by: f.start, note: "", direct: false, count: 0 });
      const row = out.get(ip);
      row.count += 1;
      if (row.time == null || f.start < row.time) row.time = f.start;
      if (row.since != null && f.start < row.since) row.since = f.start;
      if (row.by != null && f.start > row.by) row.by = f.start;
    }
  }
  const cmp = (x, y) => (x < y ? -1 : x > y ? 1 : 0);
  return [...out.values()].sort((a, b) => cmp(a.time || "", b.time || "") || cmp(a.ip, b.ip));
}

export function markEdges() {
  links().forEach((e) => { e.toggleClass("marked", markedPairs.has(e.id())); });
}

export const FLOW_MARK = ["src", "dst", "start", "sport", "dport", "proto", "note"];

export function setMarks(hosts, flows) {
  marks = { hosts: hosts.map((h) => ({ ip: h.ip, time: h.time, since: h.since || null, note: h.note || "" })),
            flows: flows.map((f) => pick(f, FLOW_MARK)) };
  keepWorking();
  const rows = markedHosts(marks.hosts, marks.flows);
  compromised = new Map(rows.map((h) => [h.ip, h]));
  markedFlows = new Map(marks.flows.map((f) => [flowKey(f), f]));
  markedPairs = new Set(marks.flows.map((f) => `${f.src}->${f.dst}`));
  cy.batch(() => {
    cy.nodes("[!clients]").forEach((n) => { n.data("compromised", compromised.has(n.id())); });
    markEdges();
  });
  renderCompromised(rows);
}

// The marks changed: show them, and redo what depends on them.
function marksChanged(hosts, flows, quiet, theirs) {
  const before = new Set(compromised.keys());
  setMarks(hosts, flows);
  if (state.detailsFor) refreshDetails(state.detailsFor);
  if (state.flowsFor && state.lastFlows) renderFlows(state.flowsFor, state.lastFlows);
  if (state.filters.length) {          // shown only for its mark, a host with no flow left goes (C2)
    cy.nodes("[!clients]").filter((n) => before.has(n.id()) && !compromised.has(n.id()) && n.degree() === 0 &&
                             !n.data("root")).remove();
  }
  refreshPaths(quiet, false, theirs).catch(fail);   // in the background: the map stays usable meanwhile
  refreshHiding(theirs).catch(fail);
}

let makers = new Map();        // address or flow key -> the shared mark, with who made it (D56)
const maker = (key) => (state.localMap ? "" : by(makers.get(key) || {}).trim());

export function showShared(view, quiet, theirs) {
  shared = view;
  makers = new Map([...view.marked.map((h) => [h.ip, h]), ...view.flows.map((f) => [flowKey(f), f])]);
  marksChanged(view.marked, view.flows, quiet, theirs);
}

function renderCompromised(rows) {
  count("compromised-section", rows.length);
  const typing = noting && noting.form.contains(document.activeElement) ? document.activeElement : null;
  const hosts = rows.map((h) => {
    const through = h.count - (h.direct ? 1 : 0);
    const note = [through && `${h.direct ? "marked, and " : ""}through ${through} marked flow(s)`, h.direct && maker(h.ip)];
    return withNote(listEntry(`${h.ip} @ ${markTimes(h.time, h.since, "time unknown")}`, note.filter(Boolean).join(" · "),
                              "Remove", () => confirmUnmark(h.ip)), h.direct ? h.ip : null, h.ip, h.note);
  });
  const flows = marks.flows.map((f) => withNote(listEntry(
    `${f.src} → ${f.dst} @ ${f.start}`, [`${f.proto} ${f.sport} → ${f.dport}`, maker(flowKey(f))].filter(Boolean).join(" · "),
    "Remove", () => confirmUnmarkFlow(f)), flowKey(f), `the flow ${f.src} → ${f.dst} at ${f.start}`, f.note));
  if (noting && !hosts.concat(flows).some((li) => li.contains(noting.form))) noting = null;     // its mark is gone
  keepFocus($("compromised-list"), () => $("compromised-list").replaceChildren(...hosts));
  keepFocus($("marked-flow-list"), () => $("marked-flow-list").replaceChildren(...flows));
  if (typing && typing.isConnected) typing.focus();
}

// ---- notes on marks: written in the mark's entry. Drawn again meanwhile, the list keeps what is typed.
let noting = null;        // {key, form}: the note being written

// A mark's entry, with its note and a button to write it. key: the address or flow key, null for a host that is
// marked through its flows only.
function withNote(li, key, what, note) {
  if (key === null) return li;
  if (noting && noting.key === key) { li.classList.add("noting"); li.append(noting.form); return li; }
  if (note) li.firstChild.append(el("small", { className: "note", textContent: note }));
  li.append(el("span", { className: "buttons" }, li.lastChild,
               button("Note", () => writeNote(key, what), { ariaLabel: `Note on ${what}` })));
  return li;
}

const markOf = (key) => marks.hosts.find((h) => h.ip === key) || marks.flows.find((f) => flowKey(f) === key);
const drawMarks = () => renderCompromised([...compromised.values()]);

function writeNote(key, what) {
  const box = el("input", { value: markOf(key).note || "", maxLength: cfg.limits.note, ariaLabel: `Note on ${what}` });
  const form = el("form", { className: "entry-form note-form" }, box, el("button", { type: "submit", textContent: "Save" }));
  const close = () => {
    noting = null;
    drawMarks();
    const again = [...document.querySelectorAll("#compromised-section .buttons button")].find((b) => b.ariaLabel === `Note on ${what}`);
    if (again) again.focus();
  };
  form.addEventListener("submit", (e) => {
    e.preventDefault();
    saveNote(key, what, box.value.trim()).then((done) => done && noting && noting.form === form && close()).catch(fail);
  });
  box.addEventListener("keydown", (e) => { if (e.key === "Escape") { e.stopPropagation(); close(); } });
  noting = { key, form };
  drawMarks();
  box.focus();
}

// Asks before another note goes (D37). False if the analyst says no.
async function saveNote(key, what, note) {
  const was = markOf(key);
  if (!was || (was.note || "") === note) return true;
  if (was.note && !agrees(`${note ? "Replace" : "Remove"} the note on ${what} ${state.localMap ? "in this map" : "for everyone"}: “${was.note}”?`)) {
    return false;
  }
  const { since: _, ...mark } = was;                 // the mark's own stays, whatever it is by now
  await changeMarks(() => write(`/api/compromised${was.ip ? "" : "/flows"}`, "POST", { ...mark, note }), () => { was.note = note; });
  setStatus(`${note ? "Saved" : "Removed"} the note on ${what}`);
  return true;
}

// A change to the marks: written to the shared list, or, with an opened map, to its own.
async function changeMarks(sharedWrite, localChange) {
  if (state.localMap) {
    localChange();
    marksChanged(marks.hosts, marks.flows);
  } else {
    showShared(await sharedWrite());
  }
}

// A time as it was typed, in ms: UTC unless it says otherwise, as the server reads it (parse_time).
function instant(text) {
  if (!text) return null;
  if (/^\d{10,13}(\.\d+)?$/.test(text)) return Math.floor(text > 1e11 ? +text : text * 1000);
  const [day, time] = [text.slice(0, 10), text.slice(11)];
  return Date.parse(time ? `${day}T${time}${/Z$|[+-]\d\d(:?\d\d)?$/i.test(time) ? "" : "Z"}` : day);
}

// Marking a host marked already keeps its note, and asks before changing its times (D37): the
// mark may be another analyst's. `since` (active from) left out: the mark's own stays.
export async function markCompromised(ip, time, since, note) {
  const before = marks.hosts.find((h) => h.ip === ip);
  const active = since === undefined ? before && before.since : since;
  const goes = before && note && before.note && before.note !== note;         // its note, for another
  const changes = [];
  if (before && (instant(before.time) !== instant(time) || instant(before.since) !== instant(active))) {
    changes.push(`it to ${markTimes(time, active, "time unknown")}`);
  }
  if (goes) changes.push(`its note to “${note}”`);
  if (changes.length &&
      !agrees(`${ip} is marked compromised ${before.time ? "at " : ""}` +
                      `${markTimes(before.time, before.since, "(time unknown)")} ${state.localMap ? "in this map" : "for everyone"}` +
                      `${goes ? `, with the note “${before.note}”` : ""}. Change ${changes.join(" and ")}?`)) {
    return false;
  }
  let local = null;
  if (state.localMap) {      // checked and written as the server would (an IP, times to the ms)
    const resolved = async (ts) => {
      const params = new URLSearchParams({ ip });
      if (ts) params.set("ts", ts);
      const r = await getJSON(`/api/resolve?${params}`);
      return { ip: r.ip, time: ts ? r.anchor : null };
    };
    const [by, from] = [await resolved(time), await resolved(active)];
    local = { ip: by.ip, time: by.time, since: from.time, note: note || (before ? before.note : "") };
  }
  // Not sent, the server keeps what it has, which may be newer than this page's copy.
  await changeMarks(() => write("/api/compromised", "POST", { ip, time, since, note: note || undefined }),
                    () => { marks.hosts = marks.hosts.filter((h) => h.ip !== local.ip).concat([local]); });
  refreshDetails(ip);
  setStatus(`Marked ${ip} compromised${time ? " at" : ""} ${markTimes(time, active, "(time unknown)")}`);
  return true;
}

// The side panel's Remove: asks first, naming the marked flows that go with the host (D32).
export async function confirmUnmark(ip) {
  const flows = marks.flows.filter((f) => f.src === ip || f.dst === ip).length;
  const what = flows ? `${ip} and its ${flows} marked flow${flows === 1 ? "" : "s"}` : ip;
  if (!agrees(`Unmark ${what} ${state.localMap ? "in this map" : "for everyone"}?`)) return;
  await unmarkCompromised(ip);
}

async function unmarkCompromised(ip) {
  await changeMarks(() => write("/api/compromised", "DELETE", { ip }), () => {
    marks.hosts = marks.hosts.filter((h) => h.ip !== ip);
    marks.flows = marks.flows.filter((f) => f.src !== ip && f.dst !== ip);
  });
  refreshDetails(ip);
  setStatus(`Unmarked ${ip}`);
}

export async function markFlow(key) {
  const before = marks.flows.find((f) => flowKey(f) === flowKey(key));
  const { note: _, ...flow } = key;                 // no note: a flow marked already keeps its own
  await changeMarks(() => write("/api/compromised/flows", "POST", flow), () => {
    marks.flows = marks.flows.filter((f) => flowKey(f) !== flowKey(key))
      .concat([Object.assign({}, flow, { note: before ? before.note : "" })]);
  });
  setStatus(`Marked the flow ${key.src} → ${key.dst} at ${key.start} compromised`);
}

export async function confirmUnmarkFlow(key) {
  if (!agrees(`Unmark the flow ${key.src} → ${key.dst} at ${key.start} ${state.localMap ? "in this map" : "for everyone"}?`)) return;
  await unmarkFlow(key);
}

async function unmarkFlow(key) {
  await changeMarks(() => write("/api/compromised/flows", "DELETE", key), () => {
    marks.flows = marks.flows.filter((f) => flowKey(f) !== flowKey(key));
  });
  setStatus(`Unmarked the flow ${key.src} → ${key.dst} at ${key.start}`);
}

$("compromised-ip").addEventListener("focus", () => $("compromised-form").classList.add("used"));
$("compromised-form").addEventListener("submit", (e) => {
  e.preventDefault();
  const fields = ["compromised-ip", "compromised-time", "compromised-since", "compromised-note"];
  const values = fields.map((id) => $(id).value.trim());
  if (!values[0]) return;
  markCompromised(...values).then((done) => done && clearForm(fields, values)).catch((err) => fail(err));
});

// What other analysts changed appears within a few seconds: marks (D15; an opened map keeps its own) and the
// exclude list (D55). A server that no longer answers, or no longer knows this browser, is told: the map
// would go on showing what it last heard.
const POLL_PATIENCE = 10000;   // ms, to wait for an answer
let heard = new Date(), polling = false;

export async function pollShared() {
  if (polling) return;
  polling = true;
  const get = async (url) => {
    const r = await fetch(url, { credentials: "same-origin", signal: AbortSignal.timeout(POLL_PATIENCE) });
    if (!r.ok) throw Object.assign(new Error(), { status: r.status });
    return r.json();
  };
  try {
    const before = writes;
    const [view, list] = await Promise.all([get("/api/compromised"), get("/api/excludes")]);
    heard = new Date();
    tellLost();
    if (before !== writes) return;             // asked before this analyst's own change: the next check tells
    if (!shared || view.version !== shared.version || !excludeList || covered(list) !== covered(excludeList)) refreshChanges();
    if (!shared || view.version !== shared.version) {
      if (state.localMap) shared = view; else showShared(view, true, true);
    }
    if (!excludeList || covered(list) !== covered(excludeList)) {
      const gone = await excludesChanged(list, true);
      if (gone.length) setStatus(`The exclude list changed: ${some(gone)} left the map`);
    } else if (JSON.stringify(list.resolved) !== JSON.stringify(excludeList.resolved)) {
      renderExcludes(list);                    // a name that can't be looked up any more, or can again
    }
  } catch (err) {
    tellLost(err.status || 0);
  } finally {
    polling = false;
  }
}

// Over the map: since when it hasn't heard from the server. A lost login at once, no answer after two checks.
function tellLost(status) {
  const lost = status !== undefined && (status === 401 || new Date() - heard > 2.4 * pollEvery());
  const what = status === 401 ? "Login expired" : status ? `The server answers with an error (HTTP ${status})` : "No answer from the server";
  const text = lost ? `${what}. Marks and excludes are as of ${heard.toISOString().slice(11, 19)} UTC.` : "";
  if ($("lost").textContent !== text) $("lost").textContent = text;       // read out once
  $("lost").hidden = !lost;
}
export const pollEvery = () => (cfg.marks_poll || 5) * 1000;

// An answer worked out with other shared marks, or another exclude list, than the page knows: someone changed them since its last check.
// The next one takes them as changed, even if they were changed back by then.
export function usedMarks(r) {
  if (shared && !state.localMap && r.made_with.marks !== shared.version) shared = Object.assign({}, shared, { version: null });
  usedExcludes(r);
}

// ---- an opened map's own marks, until shared (D19) ------------------------------------------
export function showLocal() {
  $("local-marks").hidden = !state.localMap;
  $("local-marks-name").textContent = state.localMap || "";
}

export function leaveLocal() {
  state.localMap = null;
  showLocal();
  if (shared) showShared(shared, true);
}

// The shared marks as they are now, those that go named (D37). The server refuses if they have changed since
// (D55): then the question is asked again.
async function shareMarks() {
  const mine = marks.hosts.length + marks.flows.length;
  let r = null;
  for (let changed = ""; !r; changed = "The shared marks have changed meanwhile. ") {
    const now = await getJSON("/api/compromised");
    const own = new Map(marks.hosts.map((h) => [h.ip, h])), ownFlows = new Set(marks.flows.map(flowKey));
    const gone = [...now.marked.filter((h) => !own.has(h.ip)).map((h) => h.ip),
                  ...now.flows.filter((f) => !ownFlows.has(flowKey(f))).map((f) => `${f.src} → ${f.dst} at ${f.start}`)];
    const others = now.marked.filter((h) => own.has(h.ip) && ["time", "since", "note"].some((k) => (h[k] || "") !== (own.get(h.ip)[k] || "")));
    if (!agrees(`${changed}Replace the ${now.marked.length + now.flows.length} shared mark(s) with this map's ${mine}, for every analyst?` +
                `${gone.length ? ` Unmarked: ${some(gone)}.` : ""}` +
                `${others.length ? ` Times or notes replaced: ${some(others.map((h) => h.ip))}.` : ""}`)) return;
    try {
      r = await write("/api/compromised", "PUT", { hosts: marks.hosts, flows: marks.flows, version: now.version });
    } catch (err) {
      if (err.status !== 409) throw err;
    }
  }
  state.localMap = null;
  showLocal();
  showShared(r, true);
  setStatus(`Shared this map's ${mine} mark(s) with every analyst`);
}

$("share-marks").addEventListener("click", () => shareMarks().catch(fail));
