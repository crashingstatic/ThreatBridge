// Requests: one still running after a second shows its time and can be cancelled.
import { state } from "./state.js";
import { $, count, el, withTimes } from "./base.js";
import { marks } from "./marks.js";

export const WRITE_HEADERS = { "Content-Type": "application/json", "X-ThreatBridge": "1" };

// The analyst's time range (toolbar): sent with every query, which it limits. Blank = open.
export function withRange(params) {
  const lo = $("range-from").value.trim(), hi = $("range-to").value.trim();
  if (lo) params.set("range_from", lo);
  if (hi) params.set("range_to", hi);
  return params;
}

const inFlight = new Set();   // AbortControllers
let busySince = 0, busyTimer = null;

function showBusy() {
  const secs = Math.floor((Date.now() - busySince) / 1000);
  $("busy").hidden = !inFlight.size || secs < 1;
  $("busy-text").textContent = `Working… ${secs} s`;
  if (!inFlight.size) { clearInterval(busyTimer); busyTimer = null; }
}

// The response read as `read` ("json" or "blob"); an error answer becomes an Error with
// the server's message, the HTTP status and, of a search that would take very long, how long.
// Aborted, it ends on the server, too (D43).
export async function request(url, opts, read, controller = new AbortController()) {
  if (!inFlight.size) { busySince = Date.now(); busyTimer = setInterval(showBusy, 250); }
  inFlight.add(controller);
  try {
    const r = await fetch(url, Object.assign({ credentials: "same-origin", signal: controller.signal }, opts || {}));
    if (!r.ok) {
      let body = null;
      try { body = await r.json(); } catch (_) { /* not JSON */ }
      throw Object.assign(new Error((body && body.error) || `HTTP ${r.status}`),
                          { status: r.status, seconds: body && body.seconds, there: body && body.there });
    }
    return await r[read]();
  } catch (err) {
    if (err.name === "AbortError") throw Object.assign(new Error("Cancelled"), { cancelled: true });
    throw err;
  } finally {
    inFlight.delete(controller);
    showBusy();
  }
}

export const getJSON = (url, opts, controller) => request(url, opts, "json", controller);

// A query about the map's data, with the analyst's filters (D17). An opened map's own marks
// (D19), and `extra` fields, go in a POST; otherwise a GET says it all. `as`: the filters and
// the marks to ask with, for a map being made.
export function ask(path, params, extra, controller, as = { filters: state.filters, marks: state.localMap && marks }) {
  if (as.marks || extra) {
    const body = Object.assign(Object.fromEntries(params.entries()), extra || {}, { filters: as.filters });
    if (as.marks) body.marks = as.marks;
    return getJSON(path, { method: "POST", headers: WRITE_HEADERS, body: JSON.stringify(body) }, controller);
  }
  const all = new URLSearchParams(params);
  for (const f of as.filters) all.append("filter", f);
  if (`${all}`.length > 4000) return ask(path, params, {}, controller, as);          // longer than servers take in an address
  return getJSON(`${path}?${all}`, undefined, controller);
}

// The same, where only the latest answer counts: asking again gives up the request before it.
export const latest = {};    // what is asked -> its AbortController
export const giveUp = (what) => { if (latest[what]) latest[what].abort(); };
export function askLatest(what, path, params, extra) {
  giveUp(what);
  latest[what] = new AbortController();
  return ask(path, params, extra, latest[what]);
}

$("cancel").addEventListener("click", () => { for (const c of inFlight) c.abort(); });

// What the map shown waits for (D46). Once another map has taken its place (replaceMap), or a
// newer request for the same thing (`what`) was made, an answer isn't drawn: it ends as an error,
// `late`, that isn't told.
export let mapNumber = 0;              // goes up with each map
export const forMap = new Set();       // the AbortControllers of its requests
export function dropRequests() {
  mapNumber += 1;
  for (const c of forMap) c.abort();
}

export async function askMap(path, params, what, extra) {
  const number = mapNumber, controller = new AbortController();
  if (what) { giveUp(what); latest[what] = controller; }
  forMap.add(controller);
  const check = (err) => {
    const replaced = number !== mapNumber;
    return replaced || (what && latest[what] !== controller) ? Object.assign(err, { late: true, replaced }) : err;
  };
  try {
    const r = await ask(path, params, extra, controller);
    if (check({}).late) throw new Error("No longer wanted");
    return r;
  } catch (err) {
    throw check(err);
  } finally {
    forMap.delete(controller);
  }
}

// Writes to a shared list go one at a time, in the order made, so each answer includes the
// writes before it (the server may run two at once and answer them in either order).
const writing = {};   // url -> the last write to it
export let writes = 0;       // how many were made
export function write(url, method, body) {
  writes += 1;
  const payload = JSON.stringify(body);
  const sent = (writing[url] || Promise.resolve()).then(() =>
    getJSON(url, { method, headers: WRITE_HEADERS, body: payload }));
  writing[url] = sent.catch(() => {}).finally(() => { writes += 1; refreshChanges(); });
  return sent;
}

// Once a submitted entry is stored, empty its form, unless the analyst has typed something
// else in it meanwhile.
export function clearForm(ids, submitted) {
  if (ids.every((id, i) => $(id).value.trim() === submitted[i])) for (const id of ids) $(id).value = "";
}

// What was changed of what the analysts share, the latest first, and by whom (D56).
const DID = { mark: "marked", unmark: "unmarked", share: "replaced the shared marks", exclude: "excluded",
              unexclude: "took off the exclude list:", save: "saved the map", delete: "deleted the map",
              pcap: "fetched the packets of" };
export function refreshChanges() {
  getJSON("/api/changes").then((r) => {
    count("changes", r.total);
    $("changes-list").replaceChildren(...r.changes.map((c) => el("li", {}, el("span", {},
      ...withTimes(`${c.by ? `${c.by} ` : ""}${DID[c.did] || c.did} ${c.what}`), el("small", { className: "resolved", textContent: c.at })))));
  }).catch(() => {});
}

// Offer `blob` to the analyst as a file called `name`.
export function saveFile(blob, name) {
  const a = el("a", { href: URL.createObjectURL(blob), download: name });
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(a.href), 60000);
}

// A request's parameters, with the time range; those with nothing in them left out.
export const params = (fields) => withRange(new URLSearchParams(Object.entries(fields).filter(([, v]) => v)));

// The toolbar's Window and time range, as a query sends them.
export const windowParams = () => withRange(new URLSearchParams({ window: $("window").value.trim() }));

// Connections as first drawn, before the marks narrowed them.
export const drawn = (edges) => edges.map((e) => ({ source: e.data("source"), target: e.data("target"),
                                             from: e.data("full").open_from, to: e.data("full").open_to }));
export const LONG_TASK = 300;     // seconds: a task projected to take longer asks first (D37)
