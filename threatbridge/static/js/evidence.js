// What to know of the evidence (cases): how its sources' clocks differ, and what wasn't read.
import { duration, thousands } from "./text.js";
import { $, count, el } from "./base.js";

// The clocks of the evidence's sources (D42): what was corrected, and which couldn't be compared. In
// the status line, the side panel and the report.
export const clocksText = (k) => [k.corrected && `${k.corrected} of ${k.total} corrected`,
                           k.groups > 1 && `up to ${duration(k.tolerance)} apart`].filter(Boolean).join(", ");
const offText = (s) => `${Math.abs(s).toLocaleString("en-US", { minimumFractionDigits: 1, maximumFractionDigits: 1 })} s`;
export function clockText(c, all) {
  if (c.reference) {
    return all.some((o) => o !== c && o.group === c.group) ? "the reference" : all.length > 1 ? "not compared: no connections in common" : "";
  }
  const side = c.behind + c.behind_last < 0 ? "ahead" : "behind";
  const off = offText(c.behind) === offText(c.behind_last) ? `${offText(c.behind)} ${side}`
    : `${offText(c.behind)} ${side} at first, ${offText(c.behind_last)} at last`;
  return `${c.corrected ? `${off}, corrected` : "agrees"}; ${thousands(c.agreeing)} connection(s) in common`;
}
export const clockName = (c) => c.name + (c.files > 1 ? ` and ${thousands(c.files - 1)} more` : "");

export function showClocks(k) {
  $("clocks").hidden = !k.corrected && k.groups < 2;
  count("clocks", clocksText(k));
  $("clocks-list").replaceChildren(
    ...k.list.map((c) => el("li", {}, el("span", {}, clockName(c), el("small", { className: "resolved", textContent: clockText(c, k.list) })))),
    ...(k.total > k.list.length ? [el("li", { textContent: `${thousands(k.total - k.list.length)} more` })] : []));
}

// What of the evidence wasn't read (D39): in the status line, the side panel and the report.
export const notReadText = (u) => [u.files && `${thousands(u.files)} file(s)`,
                            u.in_part && `parts of ${thousands(u.in_part)} file(s)`].filter(Boolean).join(" and ");
export const notReadReason = (i) => (i.count == null ? i.reason : `${thousands(i.count)} ${i.reason}`);

export function showNotRead(u) {
  $("not-read").hidden = !u.total;
  count("not-read", notReadText(u));
  $("not-read-list").replaceChildren(
    ...u.list.map((i) => el("li", {}, el("span", {}, i.file, el("small", { className: "resolved", textContent: notReadReason(i) })))),
    ...(u.total > u.list.length ? [el("li", { textContent: `${thousands(u.total - u.list.length)} more` })] : []));
}
