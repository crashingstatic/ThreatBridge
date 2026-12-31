// Names (D47) and machines behind addresses (D27): what each host was called at its time, from
// the hosts file and the evidence, and whether it is an outside address; from DHCP evidence, the
// machine it was then, and whether its address changed hands in the time range.
import { cfg, state } from "./state.js";
import { setStatus, some } from "./base.js";
import { cy, hosts } from "./canvas.js";
import { getJSON, withRange, WRITE_HEADERS } from "./requests.js";
import { allInView, fitView } from "./view.js";
import { refreshDetails } from "./details.js";
import { drop } from "./excludes.js";

let machinesAsked = 0;
export const hasLeases = () => Boolean(cfg.case && cfg.case.leases);
export const hasLogons = () => Boolean(cfg.case && cfg.case.logons);   // D28: accounts from Windows events
// Whether a machine's lease, or that there is none, rests on a local time read as UTC.
export const readAsUtc = (m) => cfg.case && cfg.case.dhcp_read_as_utc.length &&
  (!m || m.sources.some((s) => cfg.case.dhcp_read_as_utc.includes(s)));
export const machineText = (m) => (m ? `${m.name || "no name"} (${m.mac})` : "unknown");

// A host's name as the map has room for it, "" if it has none. Of an inside host's, the first
// part: "dc01" of dc01.corp.example. An outside host's keeps its end, which says whose it is:
// login.microsoft.com.evil.example isn't Microsoft's.
const NAME_SHOWN = 22;
export function shorten({ names, outside }) {
  if (!names || !names.length) return "";
  const full = names[0].name, name = outside || /^[\d.]+$/.test(full) ? full : full.split(".")[0];
  if (name.length <= NAME_SHOWN) return name;
  return outside ? `…${name.slice(1 - NAME_SHOWN)}` : `${name.slice(0, NAME_SHOWN - 1)}…`;
}
export const shortName = (n) => shorten(n.data());
// Names in evidence may be an attacker's choice: the address is always there, too.
const hostLabel = (n) => [shortName(n), n.id()].filter((t) => t).join("\n");

// What /api/machines says of hosts [{ip, time}].
export async function machinesOf(hosts) {
  const body = Object.assign({ hosts }, Object.fromEntries(withRange(new URLSearchParams())));
  return (await getJSON("/api/machines", { method: "POST", headers: WRITE_HEADERS, body: JSON.stringify(body) })).hosts;
}

// Also takes away what the exclude list covers. Those hosts.
export async function refreshMachines(theirs) {
  const asked = ++machinesAsked;
  const found = await machinesOf(hosts().map((n) => ({ ip: n.id(), time: n.data("anchor") || null })));
  if (asked !== machinesAsked) return [];       // the map changed meanwhile: a newer answer comes
  // Drawn by an answer that was on its way when the exclude list changed.
  const gone = drop(new Set(found.filter((h) => h.excluded).map((h) => h.ip)), theirs);
  if (gone.length) setStatus(`On the exclude list, and left out: ${some(gone)}`);
  const whole = allInView();
  cy.batch(() => {
    for (const h of found) {
      const n = cy.getElementById(h.ip);
      if (n.empty()) continue;
      n.data({ machine: h.machine, shared: h.machines > 1, names: h.names, outside: h.outside });
      n.data("label", hostLabel(n));
    }
  });
  if (whole && !theirs && !allInView()) fitView();         // longer labels at the edge
  if (state.detailsFor) refreshDetails(state.detailsFor);
  return gone;
}
