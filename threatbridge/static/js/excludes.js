// The shared exclude list.
import { $, agrees, by, count, fail, keepFocus, listEntry, setStatus, some } from "./base.js";
import { hosts } from "./canvas.js";
import { clearForm, write } from "./requests.js";
import { allInView, fitView } from "./view.js";
import { settle } from "./layout.js";
import { regroup } from "./groups.js";
import { machinesOf } from "./names.js";
import { compromised } from "./marks.js";
import { refreshHiding } from "./hiding.js";
import { refreshPaths } from "./paths.js";

// What a domain entry stands for: DNS answers seen in the capture, and a live lookup.
function resolutionText(r) {
  const parts = [];
  if (r.capture.length) parts.push(`capture: ${r.capture.join(", ")}`);
  if (r.dns.length) parts.push(`DNS: ${r.dns.join(", ")}`);
  if (r.error) parts.push(r.error);
  if (!r.capture.length && !r.dns.length && !r.error) parts.push("no addresses found");
  return parts.join(" · ");
}

export let excludeList = null;        // as the server last gave it
export const covered = (r) => JSON.stringify([r.entries, r.resolved && Object.entries(r.resolved).map(([name, x]) => [name, x.capture, x.dns])]);

export function renderExcludes(r) {
  excludeList = r;
  count("excludes", r.entries.length);
  const items = r.entries.map((entry) => {
    const resolved = (r.resolved || {})[entry];
    const note = [resolved && resolutionText(resolved), by((r.added || {})[entry] || {}).trim()].filter(Boolean).join(" · ");
    return listEntry(entry, note, "Remove", () => removeExclude(entry));
  });
  keepFocus($("exclude-list"), () => $("exclude-list").replaceChildren(...items));
}

// The same of the exclude list (usedMarks): the next check takes it as changed.
export function usedExcludes(r) {
  if (excludeList && r.made_with.excludes.join(" ") !== excludeList.entries.join(" ")) excludeList = Object.assign({}, excludeList, { resolved: null });
}

// Which of these addresses the exclude list covers. The server says: an entry may be a network or a name.
export async function excludedOf(ips) {
  if (!ips.length || (excludeList && !excludeList.entries.length)) return new Set();
  const found = await machinesOf([...new Set(ips)].map((ip) => ({ ip, time: null })));
  return new Set(found.filter((h) => h.excluded).map((h) => h.ip));
}

// The hosts on the exclude list go from the map, and with them those left with no connection. The map's IOC
// host stays, as do marked hosts left alone. The hosts that were on the list.
async function dropExcluded(theirs) {
  const off = await excludedOf(hosts().filter((n) => !n.data("root")).map((n) => n.id()));
  drop(off, theirs);
  return [...off];
}

export function drop(off, theirs) {
  const gone = hosts().filter((n) => off.has(n.id()) && !n.data("root"));
  if (gone.empty()) return [];
  const whole = allInView(), names = gone.map((n) => n.id());
  const beside = gone.neighborhood("node[!clients]").difference(gone);
  gone.remove();
  beside.filter((n) => n.degree() === 0 && !n.data("root") && !compromised.has(n.id())).remove();
  regroup();
  if (!theirs) { settle(); if (whole) fitView(); }
  return names;
}

// The exclude list changed (`theirs`: not by this analyst): what is on it goes from the map, and what was
// worked out without it is worked out again.
export async function excludesChanged(r, theirs) {
  renderExcludes(r);
  const gone = await dropExcluded(theirs);
  refreshPaths(true, false, theirs).catch(fail);   // in the background: the map stays usable meanwhile
  refreshHiding(theirs).catch(fail);
  return gone;
}

// Changes to the shared exclude list ask first (D37): they change every analyst's map, and
// what an entry hid doesn't come back to a map by itself.
export async function addExclude(entry) {
  if (!agrees(`Add ${entry} to the shared exclude list? It goes from every analyst's map, and threat ` +
                      "lines and paths won't cross it.")) return false;
  const r = await write("/api/excludes", "POST", { entry });
  const gone = await excludesChanged(r);
  const resolved = (r.resolved || {})[r.entry];
  setStatus(`Excluded ${r.entry}${resolved ? ` (${resolved.capture.concat(resolved.dns).length} address(es))` : ""} for everyone` +
            (gone.length ? `: ${some(gone)} left the map` : ""));
  return true;
}

async function removeExclude(entry) {
  if (!agrees(`Remove ${entry} from the shared exclude list, for every analyst?`)) return;
  await excludesChanged(await write("/api/excludes", "DELETE", { entry }));
  setStatus(`Removed ${entry} from exclude list`);
}

$("exclude-form").addEventListener("submit", (e) => {
  e.preventDefault();
  const v = $("exclude-input").value.trim();
  if (!v) return;
  addExclude(v).then((done) => done && clearForm(["exclude-input"], [v])).catch((err) => fail(err));
});
