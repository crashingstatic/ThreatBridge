// The report (D31): the analysis as a self-contained HTML file, the same in Markdown, and the map as an
// image. Built here from what the map holds; the server adds the evidence files' digests (hashed when
// asked) and the marked and suspect flows (as Export CSV).
import { cfg } from "./state.js";
import { duration, sizeText } from "./text.js";
import { $, agrees, fail, setStatus, sleep } from "./base.js";
import { cy, hosts, links } from "./canvas.js";
import { ask, drawn, getJSON, LONG_TASK, saveFile, windowParams } from "./requests.js";
import { machinesOf, shorten, shortName } from "./names.js";
import { hiddenWith } from "./hiding.js";
import { pathsBusy } from "./paths.js";
import { fileStem } from "./csv.js";
import { mapPicture } from "./legend.js";
import { reportHtml, reportMarkdown } from "./report_files.js";
import { reportSections } from "./report_sections.js";

// The evidence files with their digests, once the server has hashed them all.
async function hashedEvidence() {
  for (;;) {
    const r = await getJSON("/api/evidence");
    if (r.done) return r;
    setStatus(`Hashing the evidence files: ${r.total ? Math.floor((100 * r.hashed) / r.total) : 0}% of ` +
              `${sizeText(r.total)}${r.left != null ? `, about ${duration(r.left)} left` : ""}…`);
    await sleep(700);
  }
}

// Whether to hash the evidence files now: asked first when that takes long.
async function mayHash() {
  const guess = await getJSON("/api/evidence/estimate");
  return guess.seconds <= LONG_TASK || agrees(
    `Hashing the evidence files (${sizeText(guess.total)}) for the report will take about ${duration(guess.seconds)}. Continue?`);
}

// The marked hosts, and the marked and suspect flows of what is shown: with the settings that was worked
// out with, if the toolbar's changed since.
function exportedNow() {
  const as = hiddenWith ? new URLSearchParams(Object.entries(hiddenWith)
    .filter(([k, v]) => v && ["window", "range_from", "range_to"].includes(k))) : windowParams();
  return ask("/api/export", as, { edges: drawn(links()) });
}

// Each host's name, those marked and not on the map too: Map(address -> name).
async function namesOf(marked) {
  const names = new Map(hosts().map((n) => [n.id(), shortName(n)]));
  const elsewhere = marked.filter((h) => !names.has(h.ip)).map((h) => ({ ip: h.ip, time: h.time }));
  if (elsewhere.length) for (const h of await machinesOf(elsewhere)) names.set(h.ip, shorten(h));
  return names;
}

let reporting = false;
async function saveReport() {
  if (reporting) return;
  reporting = true;
  $("report").disabled = true;
  try {
    const isCase = cfg.backend === "case";
    if (isCase && !(await mayHash())) { setStatus("No report saved"); return; }
    const evidence = isCase ? await hashedEvidence() : null;
    if (pathsBusy) setStatus("Finding the attack paths for the report…");
    while (pathsBusy) await pathsBusy.catch(() => {});
    setStatus("Writing the report…");
    const exported = await exportedNow();
    const { entries: excludes } = await getJSON("/api/excludes");
    const names = await namesOf(exported.hosts);
    const picture = cy.elements().not(".mark-hidden").nonempty() ? await mapPicture() : { url: "", blob: null };
    const sections = reportSections({ evidence, exported, excludes, names, image: picture.url });
    const title = `ThreatBridge report: ${$("session-name").value.trim() || $("ip").value.trim() || "map"}`;
    const generated = `Generated ${new Date().toISOString()} by ThreatBridge ${cfg.version || "?"}.`;
    const name = (end) => `threatbridge-${fileStem()}-${end}`;
    saveFile(new Blob([reportHtml(title, generated, sections)], { type: "text/html" }), name("report.html"));
    saveFile(new Blob([reportMarkdown(title, generated, sections, name("map.png"))], { type: "text/markdown" }), name("report.md"));
    if (picture.blob) saveFile(picture.blob, name("map.png"));
    setStatus(`Saved the report: ${name("report.html")}, ${name("report.md")}${picture.blob ? ` and ${name("map.png")}` : ""}`);
  } finally {
    reporting = false;
    $("report").disabled = false;
  }
}

$("report").addEventListener("click", () => saveReport().catch(fail));
