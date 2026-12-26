// The export: the marked hosts, and the marked and suspect flows on the map, as CSV.
import { cellText } from "./text.js";
import { $, fail, setStatus } from "./base.js";
import { cy, links } from "./canvas.js";
import { ask, drawn, saveFile, windowParams } from "./requests.js";

// A CSV cell: quoted when it must be.
function csvCell(v) {
  const s = cellText(Array.isArray(v) ? v.join("/") : v);
  return /[",\r\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

function csv(columns, rows) {
  return [columns.join(","), ...rows.map((r) => columns.map((c) => csvCell(r[c])).join(","))].join("\r\n") + "\r\n";
}

// What exported files are named after: the map's name, else its IOC host.
export const fileStem = () => ($("session-name").value.trim() || cy.nodes("[?root]").map((n) => n.id())[0] || "map")
  .replace(/[^\w.-]+/g, "_");

async function exportCsv() {
  const r = await ask("/api/export", windowParams(), { edges: drawn(links()) });
  const name = fileStem();
  saveFile(new Blob([csv(["ip", "time", "since", "note", "marked", "count"], r.hosts)], { type: "text/csv" }),
           `threatbridge-${name}-hosts.csv`);
  saveFile(new Blob([csv(["start", "end", "src", "sport", "dst", "dport", "proto", "protocols", "packets", "bytes",
                          "bytes_sent", "bytes_received", "community_id", "accounts", "status"], r.flows)], { type: "text/csv" }),
           `threatbridge-${name}-flows.csv`);
  setStatus(`Exported ${r.hosts.length} marked host(s) and ${r.flows.length} marked or suspect flow(s)` +
            (r.truncated ? " (the first ones only)" : ""), false, r.truncated);
}

$("export-csv").addEventListener("click", () => exportCsv().catch(fail));
