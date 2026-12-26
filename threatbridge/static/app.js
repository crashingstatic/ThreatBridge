// ThreatBridge's map. It starts here, with the server's settings and the map a link names (a Security
// Onion action's, or an earlier map's address). Each part of it is a file in js/.
//
// Whatever comes from the evidence is shown as text (textContent), never as HTML.
import { cfg } from "./js/state.js";
import { thousands } from "./js/text.js";
import { $, fail, setStatus } from "./js/base.js";
import { getJSON, refreshChanges } from "./js/requests.js";
import { showBlankTime, start } from "./js/queries.js";
import { renderExcludes } from "./js/excludes.js";
import { pollEvery, pollShared, showShared } from "./js/marks.js";
import { refreshPaths } from "./js/paths.js";
import { loadFlagged } from "./js/flagged.js";
import { renderSessions, restoreWorking } from "./js/maps.js";
import { clocksText, notReadText, showClocks, showNotRead } from "./js/evidence.js";
import { tellMore } from "./js/toolbar.js";
import "./js/csv.js";
import "./js/report.js";

(async function init() {
  try { applyConfig(await getJSON("/api/config")); } catch (_) { /* keep HTML defaults */ }
  getJSON("/api/excludes").then(renderExcludes).catch(() => {});
  $("routes").hidden = !cfg.analysis;
  $("contacts").hidden = !cfg.contacts;
  $("flagged").hidden = !cfg.flagged;
  loadFlagged().catch(() => {});
  try { showShared(await getJSON("/api/compromised"), true); } catch (_) { /* none */ }
  setInterval(pollShared, pollEvery());
  getJSON("/api/sessions").then((r) => renderSessions(r.sessions)).catch(() => {});
  refreshChanges();
  if (!(await restoreWorking().catch((e) => { fail(e); return false; }))) openLinked();
})();

function applyConfig(config) {
  Object.assign(cfg, config);
  $("window").value = cfg.default_window;
  $("limit").value = cfg.default_limit;
  tellMore();
  $("compromised-note").maxLength = cfg.limits.note;
  if (!cfg.case) return;
  showBlankTime();
  $("range-from").placeholder = "start of data";
  $("range-to").placeholder = "end of data";
  const stopped = ["refused", "denied"].filter((s) => cfg.case[s]).map((s) => `${thousands(cfg.case[s])} ${s}`);
  setStatus(`Case: ${cfg.case.flows} flows between ${cfg.case.hosts} hosts, ${cfg.case.start} → ${cfg.case.end}` +
            (stopped.length ? `. Not shown: ${stopped.join(" and ")} connection(s)` : "") +
            (cfg.case.clocks.corrected ? `. Clocks: ${clocksText(cfg.case.clocks)}` : "") +
            (cfg.case.unread.total ? `. Not read: ${notReadText(cfg.case.unread)}` : ""));
  showClocks(cfg.case.clocks);
  showNotRead(cfg.case.unread);
}

// The map a link names (rememberInUrl): its fields, and a choice only if it is one.
function openLinked() {
  const q = new URLSearchParams(location.search);
  const fields = { ip: "ip", ts: "ts", window: "window", range_from: "range-from", range_to: "range-to" };
  for (const [param, id] of Object.entries(fields)) if (q.get(param)) $(id).value = q.get(param);
  if (["both", "in", "out"].includes(q.get("dir"))) $("direction").value = q.get("dir");
  showBlankTime();
  if (["top", "bottom", "bytes"].includes(q.get("order"))) $("order").value = q.get("order");
  tellMore();
  // Looking back both ways from the end of what there was: no time was typed, so none is shown.
  const back = q.get("dir") === "both" && q.get("time") === "before" && q.get("ts");
  if (back) $("ts").value = "";
  if (q.get("ip")) start(back ? { ts: back, time: "before" } : undefined);
  else refreshPaths(true).catch((e) => fail(e));
}
