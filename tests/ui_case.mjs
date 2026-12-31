// Headless browser test of post-mortem mode: threat line, compromised hosts, attack paths,
// paths between two hosts, flow list, domain excludes and the time range.
//   python tests/make_case.py DIR && python -m threatbridge --case DIR --port 5056
//   TB_URL=http://127.0.0.1:5056 node tests/ui_case.mjs [screenshot-dir]
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { accepting, checkpoint, clearMarks, clickMap, exclude, finish, inPage, launch, unexclude } from "./ui_helpers.mjs";

const BASE = process.env.TB_URL || "http://127.0.0.1:5056";
const SHOTS = process.argv[2];
const { browser, page, errors, at, answer, settled } = await launch({ base: BASE });

// Load the page again, or another address: what ran so far is counted before it goes.
let loads = 0;
const load = async (url) => {
  await checkpoint(page, `case-${loads += 1}`);
  await (url ? page.goto(url) : page.reload());
};
const cyEval = (fn, arg) => inPage(page, fn, arg);
const classes = (id) => cyEval((i) => window.threatbridge.cy.getElementById(i).classes(), id);
const menuClick = async (text) => {
  const item = page.locator("#menu li", { hasText: text });
  await item.first().click();
};
const shot = (name) => SHOTS && page.screenshot({ path: `${SHOTS}/${name}.png` });
const status = () => page.textContent("#status");
const waitStatus = (re) => page.waitForFunction(
  (src) => new RegExp(src).test(document.getElementById("status").textContent), re.source)
  .catch(async () => { throw new Error(`the status is ${JSON.stringify(await page.textContent("#status"))}, not ${re}`); });
const pathList = () => page.$$eval("#path-list li", (l) => l.map((x) => x.innerText.split("\n")));
// A timeline's rows: [part, time, gap, hosts, flow, account] (D30).
const timeline = (within) => page.$$eval(`${within} ol.timeline li`, (l) => l.map((li) => [
  li.className, li.querySelector(".time").textContent, li.querySelector(".gap")?.textContent || "",
  li.querySelector("div").textContent, li.querySelector("small").textContent,
  li.querySelector("small.accounts")?.textContent || ""]));
// What a Copy button puts on the clipboard.
const copied = async (selector) => {
  await page.evaluate(() => { window.copiedText = null; navigator.clipboard.writeText = async (t) => { window.copiedText = t; }; });
  await page.click(selector);
  await page.waitForFunction(() => window.copiedText !== null);
  return page.evaluate(() => window.copiedText);
};
const routeList = () => page.$$eval("#route-list li", (l) => l.map((x) => x.innerText.split("\n")));
const findRoutes = async (src, srcTime, dst, dstTime) => {
  await page.fill("#route-src", src);
  await page.fill("#route-src-time", srcTime);
  await page.fill("#route-dst", dst);
  await page.fill("#route-dst-time", dstTime);
  await page.$eval("#route-summary", (s) => { s.textContent = ""; });     // to see the new answer arrive
  await page.click("#route-form button");
  await page.waitForFunction(([s, d]) => document.getElementById("route-summary").textContent
    .includes(` from ${s} to ${d}`), [src, dst]);
};
const remap = async () => {          // Map again; its attack paths are recomputed too
  await clickMap(page);
  await waitStatus(/^10\.0\.0\.9: (showing|nobody connected to it)/);
};
const TWO_PATHS = [
  ["203.0.113.66 → 10.0.0.20: 2 path(s)"],
  ["203.0.113.66 → 10.0.0.5 → 10.0.0.20", "2024-05-01T12:00:00Z → 2024-05-01T12:15:00Z", "? → CORP\\alice"],
  ["203.0.113.66 → 10.0.0.5 → 10.0.0.9 → 10.0.0.20", "2024-05-01T12:00:00Z → 2024-05-01T12:20:00Z",
   "? → CORP\\alice → CORP\\admin"]];

const protocolOptions = () => page.$$eval("#protocol option", (l) => l.map((o) => [o.value, o.textContent]));
const style = (id, prop) => cyEval(([i, p]) => window.threatbridge.cy.getElementById(i).style(p), [id, prop]);

try {
  await page.goto(`${BASE}/?ip=10.0.0.9&dir=in`);
  await page.waitForFunction(() => window.threatbridge.cy.nodes().length >= 3);

  // The protocol drop-down lists the protocols on the map's connections, by name. Choosing one
  // makes the connections carrying it glow and the others fade.
  await page.waitForFunction(() => document.querySelectorAll("#protocol option").length === 3);
  assert.deepEqual(await protocolOptions(), [["", "All"], ["http", "HTTP"], ["smb", "SMB"]]);
  await page.selectOption("#protocol", "smb");
  assert.ok((await classes("10.0.0.5->10.0.0.9")).includes("proto-hit"));
  assert.ok((await classes("10.0.0.77->10.0.0.9")).includes("proto-dim"));
  assert.equal(await style("10.0.0.77->10.0.0.9", "opacity"), "0.2");
  assert.equal(await style("10.0.0.5->10.0.0.9", "underlay-color"), "rgb(255,224,102)");
  // Expanded again, a connection already drawn may carry more (say, the analyst changed the
  // window): the drop-down follows, with no connection added or removed.
  await page.route("**/api/neighbors?*", async (route) => {
    const r = await route.fetch();
    const json = await r.json();
    for (const peer of json.peers) if (peer.peer === "10.0.0.5") peer.protocols = ["dce_rpc", "smb"];
    await route.fulfill({ response: r, json });
  });
  const root = await at("node#10\\.0\\.0\\.9");
  await page.mouse.click(root.x, root.y, { button: "right" });
  await menuClick("Expand inbound, before");
  await page.waitForFunction(() => document.querySelectorAll("#protocol option").length === 4);
  assert.deepEqual(await protocolOptions(), [["", "All"], ["dce_rpc", "DCE-RPC"], ["http", "HTTP"], ["smb", "SMB"]]);
  assert.equal(await page.inputValue("#protocol"), "smb");
  await remap();                                                    // mapping again keeps the choice
  assert.equal(await page.inputValue("#protocol"), "smb");
  // A choice no connection carries any more holds, says so, and fades every connection, until
  // another is chosen.
  await page.selectOption("#protocol", "dce_rpc");
  await page.unroute("**/api/neighbors?*");
  await remap();
  await page.waitForFunction(() => document.querySelector("#protocol option[value=dce_rpc]")?.textContent ===
                                   "DCE-RPC (not on the map)");
  assert.equal(await page.inputValue("#protocol"), "dce_rpc");
  assert.equal(await cyEval(() => window.threatbridge.cy.edges().not(".proto-dim").length), 0);
  await page.selectOption("#protocol", "smb");
  assert.deepEqual(await protocolOptions(), [["", "All"], ["http", "HTTP"], ["smb", "SMB"]]);

  // Machines behind addresses (D27): 10.0.0.5 changed hands at 12:30, so it has a dashed
  // outline; at its time (12:10) it was ws-042, and its details list both machines.
  const outline = (id) => cyEval((i) => {
    const n = window.threatbridge.cy.getElementById(i);
    return `${n.style("outline-width")} ${n.style("outline-style")}`;
  }, id);
  await page.waitForFunction(() => window.threatbridge.cy.getElementById("10.0.0.5").data("shared") === true);
  assert.equal(await outline("10.0.0.5"), "2px dashed");
  assert.equal(await outline("10.0.0.9"), "0px solid");
  const m5 = await at("node#10\\.0\\.0\\.5");
  await page.mouse.click(m5.x, m5.y, { button: "right" });
  await page.keyboard.press("Escape");
  await page.waitForFunction(() => [...document.querySelectorAll("#detail-body dt")].filter((d) => d.textContent === "Held by").length === 2);
  const machineRows = await page.$$eval("#detail-body dt", (dts) => dts.filter((d) => ["Machine", "Held by"].includes(d.textContent))
    .map((d) => [d.textContent, d.nextElementSibling.textContent]));
  assert.deepEqual(machineRows, [
    ["Machine", "ws-042 (00:11:22:33:44:55)"],
    ["Held by", "ws-042 (00:11:22:33:44:55), 2024-05-01T06:00:00Z → 2024-05-01T12:30:00Z"],
    ["Held by", "laptop-7 (66:77:88:99:aa:bb), 2024-05-01T12:30:00Z → end"]]);
  {
    // Asked for again before the first answer came, each machine is listed once.
    const slow = async (route) => { await new Promise((r) => setTimeout(r, 300)); await route.continue(); };
    await page.route("**/api/machines?*", slow);
    for (let i = 0; i < 2; i += 1) {
      await page.mouse.click(m5.x, m5.y, { button: "right" });
      await page.keyboard.press("Escape");
    }
    await page.waitForTimeout(900);
    assert.equal(await page.$$eval("#detail-body dt", (l) => l.filter((d) => d.textContent === "Held by").length), 2);
    await page.unroute("**/api/machines?*", slow);
  }
  // The lease its machine is known from came from a log in UTC: nothing to say about its times.
  assert.ok(!(await page.textContent("#detail-body")).includes("read as UTC"));
  assert.ok(await page.locator(".legend > span", { hasText: "several machines" }).isVisible());
  // Timestamps in the details never break across lines (D34).
  assert.deepEqual(await page.$$eval("#detail-body dd span.nowrap", (l) => l.map((x) => x.getClientRects().length)), [1, 1, 1, 1]);
  // The IOC host is a diamond with a white border, not only red. Labels are sized with the map:
  // zoomed out they shrink, and are never hidden (D34).
  const look = (id, props) => cyEval(([i, p]) => p.map((k) => window.threatbridge.cy.getElementById(i).style(k)), [id, props]);
  assert.deepEqual(await look("10.0.0.9", ["shape", "border-color"]), ["round-diamond", "rgb(216,222,233)"]);   // white; light grey once expanded
  assert.deepEqual(await look("10.0.0.5", ["shape"]), ["ellipse"]);
  for (const id of ["10.0.0.5", "10.0.0.9", "10.0.0.5->10.0.0.9"]) assert.deepEqual(await look(id, ["min-zoomed-font-size"]), ["0px"]);
  const labelHeight = () => cyEval(() => window.threatbridge.cy.getElementById("10.0.0.5")
    .renderedBoundingBox({ includeNodes: false, includeLabels: true }).h);
  const zoomed = await cyEval(() => window.threatbridge.cy.zoom());
  const near = await labelHeight();
  await cyEval((z) => window.threatbridge.cy.zoom(z / 4), zoomed);
  const far = await labelHeight();
  assert.ok(far > 0 && Math.abs(far - near / 4) < near * 0.1, `label height ${near} -> ${far}`);
  await cyEval((z) => window.threatbridge.cy.zoom(z), zoomed);

  // Click the 10.0.0.5 -> 10.0.0.9 edge: the threat line runs back to the external host and
  // forward to 10.0.0.20, which are not on the map yet. The click adds neither, nor moves a host
  // (D46): it lights up what is there, and a button adds the rest.
  let p = await at("edge#10\\.0\\.0\\.5-\\>10\\.0\\.0\\.9", "edge");
  const asPlaced = () => cyEval(() => window.threatbridge.cy.nodes().map((n) => [n.id(), n.renderedPosition()]));
  const placed = await asPlaced();
  await page.mouse.click(p.x, p.y);
  await page.waitForFunction(() => document.getElementById("status").textContent.startsWith("Threat line"));
  assert.equal(await status(), "Threat line through 10.0.0.5 → 10.0.0.9: 1 earlier host(s), 1 later, 2 of them not on the map");
  assert.deepEqual(await asPlaced(), placed);
  assert.ok((await classes("10.0.0.5->10.0.0.9")).includes("line-selected"));
  assert.ok((await classes("10.0.0.77")).includes("faded"));
  assert.equal(await page.textContent("#line-timeline button.add-line"), "Add 2 hosts and 2 connections to the map");
  await page.click("#line-timeline button.add-line");
  assert.equal(await page.locator("#line-timeline button.add-line").count(), 0);
  assert.equal(await status(), "Threat line through 10.0.0.5 → 10.0.0.9: 1 earlier host(s), 1 later");
  assert.ok((await classes("203.0.113.66")).includes("up"));
  assert.ok((await classes("10.0.0.20")).includes("down"));
  assert.ok((await classes("10.0.0.5->10.0.0.9")).includes("line-selected"));
  assert.ok((await classes("10.0.0.77")).includes("faded"), "inbound peer after the hop is not on the line");
  // The line's new connections join the drop-down, and the choice holds: SMB still glows (even
  // where the line fades the map), the new ones fade.
  await page.waitForFunction(() => document.querySelectorAll("#protocol option").length === 5);
  assert.deepEqual(await protocolOptions(),
                   [["", "All"], ["http", "HTTP"], ["rdp", "RDP"], ["smb", "SMB"], ["ssl", "TLS"]]);
  assert.equal(await page.inputValue("#protocol"), "smb");
  assert.ok((await classes("203.0.113.66->10.0.0.5")).includes("proto-dim"));
  assert.ok((await classes("10.0.0.9->10.0.0.20")).includes("proto-dim"));
  await page.selectOption("#protocol", "ssl");
  assert.deepEqual([await style("203.0.113.66->10.0.0.5", "opacity"), await style("10.0.0.5->10.0.0.9", "opacity")],
                   ["1", "0.2"]);
  await page.selectOption("#protocol", "http");                    // glows though the line faded it
  assert.ok((await classes("10.0.0.77->10.0.0.9")).includes("faded"));
  assert.equal(await style("10.0.0.77->10.0.0.9", "opacity"), "1");
  await page.selectOption("#protocol", "");                       // All: no filter
  assert.equal(await cyEval(() => window.threatbridge.cy.$(".proto-hit, .proto-dim").length), 0);
  // The same click lists the connection's flows, oldest first.
  await page.waitForSelector("#flows ol.flows li");
  assert.equal(await page.textContent("#flows .pager span"), "1–1 of 1");
  assert.equal(await page.$eval("#flows ol.flows li", (li) => li.firstChild.textContent),
               "2024-05-01T12:10:00Z");
  assert.match(await page.textContent("#flows ol.flows li small"), /^SMB · tcp 50001 → 445 · 0\.001 s · 2 pkts · 80 B \(40 sent, 40 received\)$/);
  // Its Community ID: the string Zeek, Suricata and Arkime record for 10.0.0.5:50001 -> 10.0.0.9:445/tcp.
  assert.equal(await page.textContent("#flows ol.flows li code.cid"), "1:8MBOhLc7pAkGPTFKiKHeNLwIK0Q=");
  // The account that made it (D28), from the Windows event on FS01, and the connection's accounts.
  assert.equal(await page.textContent("#flows ol.flows li small.accounts"), "Account: CORP\\alice");
  assert.equal(await page.getAttribute("#flows ol.flows li small.accounts", "title"),
               "CORP\\alice: 4624 (type 3) on FS01.corp.example at 2024-05-01T12:10:01Z");
  await page.waitForSelector("#detail-body dd.accounts");
  assert.equal(await page.textContent("#detail-body dd.accounts"), "CORP\\alice (1 flow)");
  // The threat line's timeline (D30), folded under the details: its connections in time order,
  // each with the gap since the one before, its part of the line and its accounts.
  await page.waitForSelector("#line-timeline summary");
  assert.equal(await page.textContent("#line-timeline summary"), "Threat line timeline (3)");
  await page.click("#line-timeline summary");
  assert.deepEqual(await timeline("#line-timeline"), [
    ["up", "2024-05-01T12:00:00Z", "", "203.0.113.66 → 10.0.0.5", "1 flow · 443 · TLS", ""],
    ["selected", "2024-05-01T12:10:00Z", "+10 min", "10.0.0.5 → 10.0.0.9", "1 flow · 445 · SMB", "Account: CORP\\alice"],
    ["down", "2024-05-01T12:20:00Z", "+10 min", "10.0.0.9 → 10.0.0.20", "1 flow · 3389 · RDP", "Account: CORP\\admin"]]);
  assert.deepEqual((await copied("#line-timeline button.copy")).split("\n").slice(0, 2), [
    "First flow\tLast flow\tGap\tFrom\tTo\tPart\tFlows\tDst ports\tProtocols\tAccounts",
    "2024-05-01T12:00:00.000Z\t2024-05-01T12:00:00.000Z\t\t203.0.113.66\t10.0.0.5\tearlier\t1\t443\tTLS\t"]);
  assert.equal(await status(), "Threat line through 10.0.0.5 → 10.0.0.9: timeline copied to clipboard");
  // Names come from the evidence: no cell of a copied timeline is a formula to a spreadsheet, or starts with a
  // quote, which it would take off first. What the map works out stays as it is shown.
  const names = ["=HYPERLINK(1)", "\t =1", '"=1+1"', ' "x', "+1", "-1", "@SUM(1)", "＝1", "\r\n=1", "CORP\\a=b"];
  await page.route("**/api/threatline?*", async (route) => {
    const response = await route.fetch(), r = await response.json(), one = r.edges.find((e) => e.role === "selected");
    r.edges = names.map((name) => ({ ...one, accounts: [name] }));
    await route.fulfill({ response, json: r });
  });
  p = await at("edge#10\\.0\\.0\\.5-\\>10\\.0\\.0\\.9", "edge");       // the added hosts moved it
  await page.mouse.click(p.x, p.y);
  await page.waitForFunction(() => document.querySelector("#line-timeline summary")?.textContent === "Threat line timeline (10)");
  await page.unroute("**/api/threatline?*");
  await page.click("#line-timeline summary");
  const cells = (await copied("#line-timeline button.copy")).split("\n").slice(1, -1).map((l) => l.split("\t"));
  assert.deepEqual(cells.map((c) => c[9]), ["'=HYPERLINK(1)", "'  =1", `'"=1+1"`, `' "x`, "'+1", "'-1", "'@SUM(1)", "'＝1", "' =1", "CORP\\a=b"]);
  assert.deepEqual([cells.map((c) => c[2]), new Set(cells.map((c) => c.length))], [["", ...Array(9).fill("+0 s")], new Set([10])]);
  await page.mouse.click(p.x, p.y);
  await page.waitForFunction(() => document.querySelector("#line-timeline summary")?.textContent === "Threat line timeline (3)");
  assert.equal(await page.locator("#flows a, #flows button:has-text('PCAP')").count(), 0);   // no PCAP for case files
  await shot("threat-line");

  // Clicking the background clears the highlight.
  const box = await page.locator("#cy").boundingBox();
  await page.mouse.click(box.x + 5, box.y + 5);
  assert.equal(await cyEval(() => window.threatbridge.cy.$(".faded, .up, .down").length), 0);

  // Mark the external host (time unknown) and 10.0.0.20 (at its anchor) compromised.
  p = await at("node#203\\.0\\.113\\.66");
  await page.mouse.click(p.x, p.y, { button: "right" });
  await menuClick("Mark compromised (time unknown)");
  await page.waitForFunction(() => document.querySelectorAll("#compromised-list li").length === 1);
  p = await at("node#10\\.0\\.0\\.20");
  await page.mouse.click(p.x, p.y, { button: "right" });
  await menuClick("Mark compromised at");
  await page.waitForFunction(() => document.querySelector("#path-list li.path"));
  assert.deepEqual(await pathList(), TWO_PATHS);
  await waitStatus(/^2 attack path\(s\) between 2 compromised host\(s\)$/);
  // The account changes on the second path's last hop: highlighted.
  assert.deepEqual(await page.$$eval("#path-list li.path", (l) => l.map((x) => x.classList.contains("account-change"))),
                   [false, true]);
  assert.deepEqual(await page.$$eval("#path-list .changed", (l) => l.map((x) => x.textContent)), ["CORP\\admin"]);
  assert.equal(await cyEval(() => window.threatbridge.cy.edges(".attack").length), 4);
  assert.ok(await cyEval(() => window.threatbridge.cy.getElementById("10.0.0.20").data("compromised")));
  await page.locator("#path-list li.path").nth(1).click();
  assert.ok((await classes("10.0.0.77")).includes("faded"));
  assert.ok(!(await classes("10.0.0.9")).includes("faded"));
  assert.equal(await status(), "Attack path 203.0.113.66 → 10.0.0.20, 3 hop(s)");
  // Its timeline (D30) in the details panel: each hop's flow, the gap since the hop before, and
  // its account; copied as tab-separated text.
  assert.equal(await page.textContent("#detail-body .timeline-title"),
               "Attack path 203.0.113.66 → 10.0.0.5 → 10.0.0.9 → 10.0.0.20");
  const hops = await timeline("#detail-body");
  assert.deepEqual(hops.map((h) => [h[1], h[2], h[3], h[5]]), [
    ["2024-05-01T12:00:00Z", "", "203.0.113.66 → 10.0.0.5", ""],
    ["2024-05-01T12:10:00Z", "+10 min", "10.0.0.5 → 10.0.0.9", "Account: CORP\\alice"],
    ["2024-05-01T12:20:00Z", "+10 min", "10.0.0.9 → 10.0.0.20", "Account: CORP\\admin"]]);
  assert.match(hops[1][4], /^SMB · tcp 50001 → 445 · 2 pkts · 80 B \(40 sent, 40 received\)$/);
  const tsv = (await copied("#detail-body button.copy")).trimEnd().split("\n").map((l) => l.split("\t"));
  assert.deepEqual(tsv[0], ["Time", "Gap", "From", "To", "Opened by", "Opened", "Proto", "Src port", "Dst port", "Protocol", "Packets", "Bytes",
                            "Bytes sent", "Bytes received", "Accounts"]);
  assert.deepEqual(tsv.slice(1).map((r) => [r[1], r[2], r[3], r[4], r[7], r[8], r[9], r[14]]), [
    ["", "203.0.113.66", "10.0.0.5", "203.0.113.66", "50000", "443", "TLS", ""],
    ["+10 min", "10.0.0.5", "10.0.0.9", "10.0.0.5", "50001", "445", "SMB", "CORP\\alice"],
    ["+10 min", "10.0.0.9", "10.0.0.20", "10.0.0.9", "50002", "3389", "RDP", "CORP\\admin"]]);
  assert.ok(tsv.slice(1).every((r) => r.length === 15 && r[0] === r[5] && r.slice(11, 14).join() === "80,40,40"), "bytes as plain numbers");
  await shot("attack-path");
  // A path from the keyboard (D33): Enter on the entry.
  await page.locator("#path-list li.path [role=button]").nth(0).focus();
  await page.keyboard.press("Enter");
  assert.equal(await page.textContent("#detail-body .timeline-title"), "Attack path 203.0.113.66 → 10.0.0.5 → 10.0.0.20");

  // Excluded hosts are never crossed: without 10.0.0.5 there is no path, and back with it.
  await exclude(page, "10.0.0.5");
  await page.waitForSelector("#path-list li.hint >> text=No time-consistent path between the marked hosts.");
  assert.equal(await cyEval(() => window.threatbridge.cy.edges(".attack").length), 0);
  assert.ok(await cyEval(() => window.threatbridge.cy.getElementById("10.0.0.5").empty()));
  await unexclude(page, "10.0.0.5");
  await page.waitForFunction(() => document.querySelectorAll("#path-list li.path").length === 2);
  assert.deepEqual(await pathList(), TWO_PATHS);

  // The Window and the time range limit the attack paths: hops 10 min apart pass a 10m Window,
  // the 15-min shortcut doesn't, and none start after 12:05.
  await page.fill("#window", "10m");
  await remap();
  await page.waitForFunction(() => document.querySelectorAll("#path-list li.path").length === 1);
  assert.deepEqual(await pathList(), [["203.0.113.66 → 10.0.0.20: 1 path(s)"], TWO_PATHS[2]]);
  await page.fill("#window", "24h");
  await page.fill("#range-from", "2024-05-01T12:05:00Z");
  await remap();
  await page.waitForSelector("#path-list li.hint >> text=No time-consistent path between the marked hosts.");
  await page.fill("#range-from", "");
  await remap();
  await page.waitForFunction(() => document.querySelectorAll("#path-list li.path").length === 2);

  // Unmarking recomputes: no path left.
  await accepting(page, /^Unmark /, () => page.locator("#compromised-list li", { hasText: "10.0.0.20" }).locator("button >> text=Remove").click());
  await page.waitForFunction(() => !document.querySelector("#path-list li.path"));
  assert.equal(await cyEval(() => window.threatbridge.cy.edges(".attack").length), 0);

  // Every path between two hosts, from the side panel...
  await page.fill("#route-src", "203.0.113.66");
  await page.fill("#route-dst", "10.0.0.20");
  await page.click("#route-form button");
  await page.waitForFunction(() => document.querySelectorAll("#route-list li.path").length === 2);
  assert.equal(await page.textContent("#route-summary"), "2 path(s) from 203.0.113.66 to 10.0.0.20");
  assert.equal(await status(), "2 path(s) from 203.0.113.66 to 10.0.0.20");
  assert.equal(await cyEval(() => window.threatbridge.cy.edges(".route").length), 4);
  assert.ok((await classes("10.0.0.77")).includes("faded"));
  await shot("paths-between");
  // The IOC times: the first hop must leave after the first's, the path reach the second by its.
  await findRoutes("203.0.113.66", "2024-05-01T12:05:00Z", "10.0.0.20", "");
  assert.equal(await page.textContent("#route-summary"), "0 path(s) from 203.0.113.66 to 10.0.0.20");
  assert.deepEqual(await routeList(), [["No time-consistent path."]]);
  assert.equal(await status(), "0 path(s) from 203.0.113.66 to 10.0.0.20");
  assert.equal(await cyEval(() => window.threatbridge.cy.edges(".route").length), 0);
  await findRoutes("203.0.113.66", "", "10.0.0.20", "2024-05-01T12:17:00Z");
  assert.equal(await page.textContent("#route-summary"), "1 path(s) from 203.0.113.66 to 10.0.0.20");
  assert.deepEqual(await routeList(), [TWO_PATHS[1]]);
  await findRoutes("10.0.0.20", "", "203.0.113.66", "");                 // the other way: none
  assert.equal(await page.textContent("#route-summary"), "0 path(s) from 10.0.0.20 to 203.0.113.66");
  await page.fill("#route-dst", "");
  await page.click("#route-form button");
  await waitStatus(/^Enter both hosts to find the paths between them$/);
  assert.ok(await page.$eval("#status", (s) => s.classList.contains("error")));
  await findRoutes("203.0.113.66", "", "10.0.0.20", "");
  // ... and from the host menu: paths to 10.0.0.9 from the host already entered.
  p = await at("node#10\\.0\\.0\\.9");
  await page.mouse.click(p.x, p.y, { button: "right" });
  await menuClick("Find paths to this host");
  await page.waitForFunction(() => document.getElementById("route-summary").textContent.includes("to 10.0.0.9"));
  assert.deepEqual(await page.$$eval("#route-list li.path", (l) => l.map((x) => x.innerText.split("\n"))), [
    ["203.0.113.66 → 10.0.0.5 → 10.0.0.9", "2024-05-01T12:00:00Z → 2024-05-01T12:10:00Z",
     "? → CORP\\alice"]]);
  assert.equal(await cyEval(() => window.threatbridge.cy.edges(".route").length), 2);   // the old ones cleared
  await page.locator("#route-list li.path").click();
  assert.equal(await status(), "Path 203.0.113.66 → 10.0.0.9, 2 hop(s)");
  await page.mouse.click(box.x + 5, box.y + 5);

  // Exclude a domain: it resolves to 10.0.0.77 from the capture's DNS answers.
  assert.ok(await cyEval(() => window.threatbridge.cy.getElementById("10.0.0.77").nonempty()));
  await exclude(page, "Updates.Example.com");
  await waitStatus(/^Excluded updates\.example\.com /);          // the list shows it before the host leaves
  assert.match(await page.textContent("#exclude-list li"), /^updates\.example\.comcapture: 10\.0\.0\.77/);
  assert.ok(await cyEval(() => window.threatbridge.cy.getElementById("10.0.0.77").empty()));
  assert.equal(await status(), "Excluded updates.example.com (1 address(es)) for everyone: 10.0.0.77 left the map");
  await shot("domain-exclude");
  await unexclude(page, "updates.example.com");
  await page.waitForFunction(() => !document.querySelector("#exclude-list li"));

  // A time range limits the map: from 12:20 only the later inbound connection is left.
  await page.fill("#range-from", "2024-05-01T12:20:00Z");
  await clickMap(page);
  await page.waitForFunction(() => /showing top/.test(document.getElementById("status").textContent));
  assert.match(await page.textContent("#status"),
    /^10\.0\.0\.9: showing top 1 of 1 distinct peer\(s\), 2024-05-01T12:20:00Z → /);
  assert.deepEqual(await cyEval(() => window.threatbridge.cy.nodes().map((n) => n.id()).sort()),
                   ["10.0.0.77", "10.0.0.9"]);
  assert.match(page.url(), /range_from=2024-05-01T12%3A20%3A00Z/);
  await shot("time-range");

  // Outbound in the past and inbound in the future: 10.0.0.20 at 12:17 connected out to
  // 10.0.0.30 at 11:50, and 10.0.0.9 connected to it at 12:20. Each new host's first contact is
  // that connection.
  await page.fill("#range-from", "");
  await page.fill("#ip", "10.0.0.20");
  await page.fill("#ts", "2024-05-01T12:17:00Z");
  await page.selectOption("#direction", "in");
  await clickMap(page);
  await waitStatus(/^10\.0\.0\.20: showing top 1 of 1 distinct peer\(s\)/);
  const anchorOf = (id) => cyEval((i) => window.threatbridge.cy.getElementById(i).data("anchor"), id);
  for (const [item, edge, peer, anchor, span] of [
    ["Expand outbound, before", "10.0.0.20->10.0.0.30", "10.0.0.30", "2024-05-01T11:50:00.000Z",
     "2024-04-30T12:17:00Z → 2024-05-01T12:17:00Z"],
    ["Expand inbound, after", "10.0.0.9->10.0.0.20", "10.0.0.9", "2024-05-01T12:20:00.000Z",
     "2024-05-01T12:17:00Z → 2024-05-02T12:17:00Z"]]) {
    const host = await at("node#10\\.0\\.0\\.20");
    await page.mouse.click(host.x, host.y, { button: "right" });
    await menuClick(item);
    await waitStatus(new RegExp(`^10\\.0\\.0\\.20: showing top 1 of 1 distinct peer\\(s\\), ${span}$`));
    assert.ok(await cyEval((id) => window.threatbridge.cy.getElementById(id).nonempty(), edge), edge);
    assert.equal(await anchorOf(peer), anchor);
  }

  // Who talked to it (ATK-11). 10.0.0.20 talked with 10.0.0.30 (11:50), 10.0.0.5 (12:15) and
  // 10.0.0.9 (12:20): with N at 1 the earliest goes on the map and the other two are listed;
  // one of them is added from the list.
  await page.fill("#limit", "1");
  await page.fill("#contact-target", "10.0.0.20");
  await page.click("#contact-form button");
  await waitStatus(/^10\.0\.0\.20: 3 inside host\(s\) talked to it/);
  assert.equal(await status(), "10.0.0.20: 3 inside host(s) talked to it, the first at 2024-05-01T11:50:00Z; " +
               "1 on the map, 2 listed");
  assert.equal(await page.textContent("#contact-summary"), "10.0.0.20: 3 inside host(s), 2 not on the map:");
  const listed = await page.$$eval("#contact-list li", (l) => l.map((x) => x.innerText.split("\n")[0]));
  assert.deepEqual(listed, ["10.0.0.5", "10.0.0.9"]);
  await page.locator("#contact-list li", { hasText: "10.0.0.5" }).locator("button").click();
  await waitStatus(/^Added 10\.0\.0\.5$/);
  assert.ok(await cyEval(() => window.threatbridge.cy.getElementById("10.0.0.5->10.0.0.20").nonempty()));
  assert.deepEqual(await page.$$eval("#contact-list li", (l) => l.map((x) => x.innerText.split("\n")[0])), ["10.0.0.9"]);
  // From a host's menu, and for a domain through the capture's DNS answers.
  await page.fill("#limit", "50");
  const outside = await at("node#10\\.0\\.0\\.30");
  await page.mouse.click(outside.x, outside.y, { button: "right" });
  await menuClick("Inside hosts that talked to it");
  await waitStatus(/^10\.0\.0\.30: 1 inside host\(s\) talked to it, the first at 2024-05-01T11:50:00Z$/);
  await page.fill("#contact-target", "updates.example.com");
  await page.click("#contact-form button");
  await waitStatus(/^updates\.example\.com: 1 inside host\(s\) talked to it, the first at 2024-05-01T12:30:00Z$/);
  assert.ok(await cyEval(() => window.threatbridge.cy.getElementById("10.0.0.77->10.0.0.9").nonempty()));
  await page.fill("#contact-target", "nothing.example");
  await page.click("#contact-form button");
  await waitStatus(/^nothing\.example: no inside host talked to it \(no address for it in the capture's DNS answers\)$/);
  // The server lists only so many hosts: the status says when they aren't all.
  await page.route("**/api/contacts*", async (route) => {
    const response = await route.fetch();
    const json = await response.json(), peers = Array.from({ length: 501 }, (_, i) => `10.9.${i >> 8}.${i & 255}`);
    const busy = { ...json.hosts[0], ip: "10.9.9.9", first_seen: json.hosts[0].last_seen, peers };
    return route.fulfill({ response, json: { ...json, hosts: [...json.hosts, busy], distinct_hosts: 2, truncated: true } });
  });
  await page.fill("#contact-target", "10.0.0.30");
  await page.click("#contact-form button");
  await waitStatus(/^10\.0\.0\.30: 2 inside host\(s\) talked to it, .*; 1 on the map, 1 listed \(the first 2 only\)$/);
  assert.ok(await page.$eval("#status", (s) => s.classList.contains("warn")));
  await page.unroute("**/api/contacts*");
  {
    // Drawing a listed host with very many connections asks first.
    let manyAsked = null;
    answer((d) => { manyAsked = d.message(); return d.dismiss(); });
    await page.locator("#contact-list li", { hasText: "10.9.9.9" }).locator("button").click();
    assert.equal(manyAsked, "Draw 10.9.9.9's connections with 501 addresses?");
    assert.ok(await cyEval(() => window.threatbridge.cy.getElementById("10.9.9.9").empty()));
  }

  // Beacons and long connections (ATK-12): listed, added from the list, marked halfway along the
  // connection, and described in its details.
  const entries = (id) => page.$$eval(`#${id} li`, (l) => l.map((x) => x.innerText.split("\n")));
  // The 120 connections ten seconds apart are a beacon too, and a more regular one, but it stays inside.
  const beacons = await entries("beacon-list");
  assert.deepEqual(beacons.map((e) => e[0]),
                   ["To outside addresses", "10.8.0.5 → 198.51.100.9", "To inside hosts", "10.0.1.1 → 10.0.1.2"]);
  assert.match(beacons[1][1], /^every (5[4-9]|6[0-6]) s \(±\d+%\) to 443\/tcp, 30 flows, score 0\.9\d$/);
  assert.equal(beacons[3][1], "every 10 s (±0%) to 8443/tcp, 120 flows, score 1.00");
  assert.deepEqual(await entries("long-list"), [["To outside addresses"],
                                                ["10.8.0.6 → 198.51.100.10", "1 long flow(s), the longest 2 h", "Add"]]);
  await page.locator("#beacon-list li", { hasText: "10.8.0.5" }).locator("button").click();
  await waitStatus(/^Added 10\.8\.0\.5 → 198\.51\.100\.9$/);
  await page.locator("#long-list li button").click();
  await waitStatus(/^Added 10\.8\.0\.6 → 198\.51\.100\.10$/);
  // They have the connection's times, so expanding one looks around those, not around today.
  assert.deepEqual(await cyEval(() => ["10.8.0.5", "198.51.100.10"].map((i) =>
    window.threatbridge.cy.getElementById(i).data("anchor")?.slice(0, 10))), ["2024-05-01", "2024-05-01"]);
  const marker = (id) => cyEval((i) => window.threatbridge.cy.getElementById(i).style("mid-target-arrow-shape"), id);
  assert.equal(await marker("10.8.0.5->198.51.100.9"), "diamond");
  assert.equal(await marker("10.8.0.6->198.51.100.10"), "square");
  assert.equal(await marker("10.0.0.20->10.0.0.30"), "none");
  // The label doesn't cover the marker: it is level, and below it.
  const beside = (id) => cyEval((i) => { const e = window.threatbridge.cy.getElementById(i); return [e.style("text-rotation"), e.numericStyle("text-margin-y")]; }, id);
  for (const id of ["10.8.0.5->198.51.100.9", "10.8.0.6->198.51.100.10"]) {
    const [turn, down] = await beside(id);
    assert.ok(turn === "none" && down >= 10, `${id}: ${turn} ${down}`);
  }
  assert.deepEqual(await beside("10.0.0.20->10.0.0.30"), ["autorotate", 0]);
  const b = await at("edge#10\\.8\\.0\\.5-\\>198\\.51\\.100\\.9", "edge");
  await page.mouse.click(b.x, b.y);
  await page.waitForFunction(() => [...document.querySelectorAll("#detail-body dt")].some((d) => d.textContent === "Beacon"));
  assert.match(await page.$eval("#detail-body", (d) => {
    const dt = [...d.querySelectorAll("dt")].find((x) => x.textContent === "Beacon");
    return dt.nextElementSibling.textContent;
  }), /^every (5[4-9]|6[0-6]) s \(±\d+%\) to 443\/tcp, 30 flows, score 0\.9\d$/);

  // More than 20: the first 20 and how many there are, and the rest when asked for. More than the
  // server lists: it says so then, too.
  await page.route("**/api/flagged*", async (route) => {
    const response = await route.fetch();
    const r = await response.json();
    const out = r.beacons.find((b) => b.outside);
    const beacons = [...Array(1400).keys()].map((i) => Object.assign({}, out, { src: `10.8.${i >> 8}.${i & 255}`, outside: i < 15 }));
    return route.fulfill({ response, json: Object.assign(r, { beacons, beacons_total: 1500 }) });
  });
  await load(BASE);
  await page.selectOption("#direction", "in");
  const beaconItems = () => page.$$eval("#beacon-list li", (l) => [l.length, l[16].textContent, l.at(-1).textContent]);
  await page.waitForSelector("#beacon-list li >> text=20 of 1,500");
  assert.deepEqual(await beaconItems(), [23, "To inside hosts", "20 of 1,500Show all"]);
  await page.locator("#beacon-list li").last().scrollIntoViewIfNeeded();
  await shot("beacons-cut");
  await page.locator("#beacon-list li button", { hasText: "Show all" }).focus();
  const following = await page.locator("#beacon-list li").count() - 1;            // where "Show all" is now
  await page.keyboard.press("Enter");
  assert.ok(await page.$eval(`#beacon-list li:nth-child(${following + 1}) button`, (b) => b === document.activeElement));
  assert.deepEqual(await beaconItems(), [1403, "To inside hosts", "1,400 of 1,500"]);
  await page.unroute("**/api/flagged*");
  // Enter in the time range lists those active in it.
  await page.fill("#range-to", "2024-05-01T11:50:00Z");
  await page.press("#range-to", "Enter");
  await page.waitForFunction(() => document.getElementById("beacon-list").textContent === "None");
  await page.fill("#range-to", "");
  await page.press("#range-to", "Enter");
  await page.waitForFunction(() => document.querySelectorAll("#beacon-list li").length === 4);

  // Refused connections: counted, off the map, and shown when a filter asks for them.
  await load(BASE);
  await page.selectOption("#direction", "in");
  await waitStatus(/^Case: \d+ flows between \d+ hosts, .*\. Not shown: 3 refused connection\(s\)\. Clocks: 1 of 2 corrected\. Not read: 1 file\(s\) and parts of 1 file\(s\)$/);
  // The second sensor's clock, 30 s behind (D42): corrected, and told.
  assert.equal(await page.textContent("#clocks-count"), "1 of 2 corrected");
  assert.ok(!(await page.isVisible("#clocks-list")));
  await page.click("#clocks-count");
  assert.deepEqual(await page.$$eval("#clocks-list li", (lis) => lis.map((li) => [
    li.querySelector("span").firstChild.textContent.split("/").pop(), li.querySelector("small").textContent])), [
    ["chain.pcap", "the reference"], ["branch.pcap", "30.0 s behind, corrected; 24 connection(s) in common"]]);
  // What of the evidence wasn't read (D39): in the side panel, folded until it is asked for.
  assert.equal(await page.textContent("#not-read-count"), "1 file(s) and parts of 1 file(s)");
  assert.ok(!(await page.isVisible("#not-read-list")));
  await page.click("#not-read-count");
  assert.deepEqual(await page.$$eval("#not-read-list li", (lis) => lis.map((li) => [
    li.querySelector("span").firstChild.textContent.split("/").pop(), li.querySelector("small").textContent])), [
    ["notes.txt", "not a pcap, pcapng, nfcapd, Zeek log, DHCP log or Windows event log file"],
    ["chain.pcap", "1 damaged part(s), 100 bytes, skipped"]]);
  await page.screenshot({ path: `${SHOTS}/not-read.png` });
  await page.fill("#ip", "10.7.0.1");
  await page.selectOption("#direction", "out");
  await clickMap(page);
  await waitStatus(/^10\.7\.0\.1: it got through to nobody, 2024-05-01T11:40:00Z → 2024-05-02T11:40:00Z; it tried 1 host\(s\)$/);
  await page.fill("#filter", "refused");
  await page.press("#filter", "Enter");
  await waitStatus(/^Re-ran 1 of 1 query with 1 filter\(s\): 2 host\(s\), 1 connection\(s\)/);
  await settled();
  const refused = await at("edge#10\\.7\\.0\\.1-\\>10\\.7\\.0\\.2", "edge");
  await page.mouse.click(refused.x, refused.y);
  await page.waitForFunction(() => document.querySelectorAll("#flows ol.flows li").length === 3);
  assert.match(await page.textContent("#flows ol.flows li small"), / · tcp 50000 → 1001 · .* · refused$/);
  await waitStatus(/^10\.7\.0\.1 → 10\.7\.0\.2 never got through: no threat line$/);

  // Both directions (D48), as a new page has it: with no time, both look back from the end of the
  // evidence. The map's link opens the same map, and shows no time that wasn't typed.
  const END = "2024-05-01T15:40:00Z", START = "2024-04-30T15:40:00Z";
  await load(BASE);
  assert.equal(await page.inputValue("#direction"), "both");
  await page.fill("#ip", "10.0.0.5");
  await clickMap(page);
  const bothWays = `10.0.0.5: inbound: top 1 of 1 distinct peer(s), ${START} → ${END} · outbound: top 2 of 2 distinct peer(s), ${START} → ${END}`;
  await waitStatus(/^10\.0\.0\.5: inbound: .* outbound: /);
  assert.equal(await status(), bothWays);
  const FOUR = ["10.0.0.20", "10.0.0.5", "10.0.0.9", "203.0.113.66"];
  const hosts = (p) => p.evaluate(() => window.threatbridge.cy.nodes().map((n) => n.id()).sort());
  assert.deepEqual(await hosts(page), FOUR);
  assert.deepEqual(await cyEval(() => { const d = window.threatbridge.cy.$("[?root]").data(); return [d.id, d.anchor, d.last || null]; }),
                   ["10.0.0.5", END.replace("Z", ".000Z"), null]);
  const linked = await page.context().newPage();
  await linked.goto(page.url());
  await linked.waitForFunction((text) => document.getElementById("status").textContent === text, bothWays);
  assert.deepEqual([await hosts(linked), await linked.inputValue("#ts"), await linked.inputValue("#direction")], [FOUR, "", "both"]);
  await linked.close();
  await page.fill("#filter", "RDP");
  await page.press("#filter", "Enter");
  await waitStatus(/^Re-ran 2 of 2 queries with 1 filter\(s\): 2 host\(s\), 0 connection\(s\)/);      // and the marked 10.0.0.20
  await page.click("#filter-list button");
  await waitStatus(/^Re-ran 2 of 2 queries with 0 filter\(s\): 4 host\(s\), 3 connection\(s\)/);
  await settled();
  // A map as it was first drawn is not asked about. With a time: who came before, who it went to after.
  await page.fill("#ts", "2024-05-01T12:15:00Z");
  await page.fill("#ip", "10.0.0.9");
  await page.click("#go");
  await waitStatus(/^10\.0\.0\.9: inbound: top 1 of 1 .*, 2024-04-30T12:15:00Z → 2024-05-01T12:15:00Z · outbound: top 1 of 1 .*, 2024-05-01T12:15:00Z → 2024-05-02T12:15:00Z$/);
  assert.deepEqual(await hosts(page), ["10.0.0.20", "10.0.0.5", "10.0.0.9"]);
  assert.ok(!new URL(page.url()).searchParams.has("time"));
  // A double click expands both ways, too, and says why there is nobody.
  await settled();
  const dbl = await at("node#10\\.0\\.0\\.20");
  await page.mouse.dblclick(dbl.x, dbl.y);
  await waitStatus(/^10\.0\.0\.20: inbound: top 2 of 2 .* · outbound: it connected to nobody, 2024-05-01T12:20:00Z → 2024-05-02T12:20:00\.001Z; its connections: 2024-05-01T11:50:00Z → /);
  await page.fill("#ts", "");
  // An address nobody recorded: in the status, in the paths, and in the report.
  await page.fill("#ip", "10.0.0.99");
  await clickMap(page);
  await waitStatus(/^10\.0\.0\.99 is not in the evidence$/);
  await findRoutes("10.0.0.5", "", "10.0.0.99", "");
  assert.deepEqual(await routeList(), [["No time-consistent path."], ["Not in the evidence: 10.0.0.99"]]);
  const nobodyMarked = (method) => page.request[method](`${BASE}/api/compromised`, { headers: { "X-ThreatBridge": "1" }, data: { ip: "10.0.0.99" } });
  await nobodyMarked("post");
  await page.waitForSelector("#path-list li.hint >> text=Not in the evidence: 10.0.0.99");
  await nobodyMarked("delete");
  await page.waitForFunction(() => !document.getElementById("path-list").textContent.includes("10.0.0.99"));
  await settled();
  const saved = [], take = (d) => saved.push(d);
  page.on("download", take);
  await page.click("#report");
  await waitStatus(/^Saved the report: /);
  for (let i = 0; i < 100 && saved.length < 3; i++) await page.waitForTimeout(50);
  page.off("download", take);
  const markdown = await readFile(await saved.find((d) => d.suggestedFilename().endsWith(".md")).path(), "utf8");
  assert.match(markdown, /\| 10\.0\.0\.99: inbound, past \| 24h \| [^|]* \| not in the evidence \|/);

  // The side panel (D49), as someone sees it who never folded anything.
  const parts = () => page.$$eval("#panel > .part", (l) => l.filter((x) => x.checkVisibility()).map((x) => [x.id, x.open]));
  const legend = () => page.$$eval(".legend > span", (l) => l.filter((x) => x.checkVisibility()).map((x) => x.textContent.trim()));
  const inPanel = (id) => page.$eval(id, (x) => {          // its top is in the part of the panel shown
    const top = x.getBoundingClientRect().top, box = document.getElementById("panel").getBoundingClientRect();
    return top >= box.top - 1 && top < box.bottom;
  });
  // Attack paths, and nothing to say of them: not there (D61).
  const folded = { "compromised-section": true, routes: false, contacts: false, flagged: false, clocks: false, "not-read": false,
                   sessions: false, excludes: false, changes: false };
  const fresh = async () => {
    await load(`${BASE}/?ip=10.0.0.9&dir=in`);
    await waitStatus(/^10\.0\.0\.9: /);
    await settled();
    await page.waitForFunction(() => document.getElementById("flagged-count").textContent);
  };
  await clearMarks(page, BASE);
  await page.evaluate(() => { sessionStorage.clear(); localStorage.setItem("threatbridge-panel", "{}"); });
  await fresh();
  assert.deepEqual(Object.fromEntries(await parts()), folded);
  assert.ok(!(await page.locator("#selected").isVisible()), "nothing selected: no details");
  const counts = async () => Object.fromEntries(await page.$$eval("#panel .count", (l) => l.map((x) => [x.id, x.textContent])));
  const at0 = await counts();
  assert.deepEqual([at0["compromised-section-count"], at0["paths-count"], at0["flagged-count"], at0["sessions-count"], at0["excludes-count"]],
                   ["0", "", "2 beacon(s), 1 long", "0", "0"]);
  assert.deepEqual(await page.$$eval("#panel p, #panel li.hint", (l) => l.filter((x) => x.checkVisibility()).map((x) => x.textContent)), []);
  // What is left open or folded stays so; what opens because it was asked for doesn't.
  await page.click("#sessions > summary");
  const markTwo = async (method) => {
    for (const ip of ["10.0.0.5", "10.0.0.20"]) await page.request[method](`${BASE}/api/compromised`, { headers: { "X-ThreatBridge": "1" }, data: { ip } });
    await page.waitForFunction((n) => document.getElementById("compromised-section-count").textContent === n, method === "post" ? "2" : "0");
    await page.waitForFunction((shown) => document.getElementById("paths").checkVisibility() === shown, method === "post");
    await settled();
  };
  await markTwo("post");
  assert.equal((await parts()).find(([id]) => id === "paths")[1], true);
  await page.focus("#paths > summary");
  await page.keyboard.press("Enter");
  await markTwo("delete");
  assert.ok(await page.$eval("#compromised-section > summary", (x) => x === document.activeElement), "the focus isn't lost with it");
  await fresh();
  assert.deepEqual(Object.fromEntries(await parts()), { ...folded, sessions: true });
  await markTwo("post");
  assert.equal((await parts()).find(([id]) => id === "paths")[1], false);
  await markTwo("delete");
  await page.evaluate(() => { document.getElementById("panel").style.maxHeight = "150px"; });     // little of it fits
  const inbound = await at("node#10\\.0\\.0\\.5");
  await page.mouse.click(inbound.x, inbound.y, { button: "right" });
  await menuClick("Find paths to this host");
  assert.ok(await page.$eval("#route-src", (x) => x === document.activeElement));
  assert.ok(await inPanel("#route-src"));
  await page.mouse.click(inbound.x, inbound.y, { button: "right" });
  await menuClick("Inside hosts that talked to it");
  await waitStatus(/^10\.0\.0\.5: \d+ inside host\(s\) talked to it/);
  assert.deepEqual(Object.fromEntries(await parts()), { ...folded, sessions: true, routes: true, contacts: true });
  assert.ok(await inPanel("#contacts > summary"));
  // A click on the map brings its details into view. A new map has none yet.
  await settled();
  const chosen = await at("node#10\\.0\\.0\\.5");
  await page.mouse.click(chosen.x, chosen.y);
  assert.ok(await inPanel("#selected"));
  assert.match(await page.textContent("#detail-body"), /10\.0\.0\.5/);
  await clickMap(page);                                     // the same hosts, and a mark on the one chosen before
  await waitStatus(/^10\.0\.0\.9: /);
  assert.ok(!(await page.locator("#selected").isVisible()), "the old map's details are gone");
  await page.request.post(`${BASE}/api/compromised`, { headers: { "X-ThreatBridge": "1" }, data: { ip: "10.0.0.5" } });
  await page.waitForFunction(() => document.getElementById("compromised-section-count").textContent === "1");
  await settled();
  assert.ok(!(await page.locator("#selected").isVisible()), "and stay so");
  await clearMarks(page, BASE);
  await page.waitForFunction(() => document.getElementById("compromised-section-count").textContent === "0");
  await page.fill("#ip", "10.8.0.5");
  await page.selectOption("#direction", "out");
  await clickMap(page);
  await waitStatus(/^10\.8\.0\.5: /);
  // The legend: what is on this map, a beacon to an outside address, and always in sight.
  await page.waitForFunction(() => [...document.querySelectorAll(".legend > span")].filter((x) => x.checkVisibility()).length === 4);
  assert.deepEqual(await legend(), ["IOC host", "outside address", "more bytes", "beacon"]);
  assert.ok(await page.$eval(".legend", (x) => x.getBoundingClientRect().bottom <= window.innerHeight));
  await shot("panel");
  await clickMap(page);
  await fresh();
  assert.deepEqual(Object.fromEntries(await parts()), { ...folded, sessions: true });

  // What the page shows (D61). The settings used less often are behind More, which says how many are set, as they
  // limit what is asked next even out of sight.
  const seen = (id) => page.locator(id).isVisible(), more = () => page.textContent("#more");
  assert.deepEqual([await seen("#range-from"), await more(), await page.getAttribute("#more", "aria-expanded")], [false, "More", "false"]);
  const toolbar = () => page.$$eval("#toolbar > label, #toolbar > button", (l) => new Set(l.filter((x) => x.checkVisibility())
    .map((x) => Math.round(x.getBoundingClientRect().bottom))).size);
  assert.equal(await toolbar(), 1, "one row");
  assert.equal(await page.$eval("#status-line", (x) => Math.round(x.getBoundingClientRect().height / parseFloat(getComputedStyle(x).fontSize) * 10) / 10), 1.4);
  await page.click("#more");
  assert.deepEqual([await seen("#range-from"), await page.getAttribute("#more", "aria-expanded")], [true, "true"]);
  const middle = await cyEval(() => { const { cy } = window.threatbridge, b = cy.elements().renderedBoundingBox(); return [cy.height() - document.getElementById("cy").clientHeight, (b.y1 + b.y2 - cy.height()) / 2]; });
  assert.ok(middle[0] === 0 && Math.abs(middle[1]) < 2, `the whole map stays in the middle of the room it has now: ${middle}`);
  assert.ok(!(await seen("#apply-protocol")), "no protocol to apply");
  const set = [];
  await page.fill("#range-from", "2024-05-01T00:00:00Z");
  set.push(await more());
  await page.selectOption("#order", "bytes");
  await page.fill("#limit", "7");
  await page.selectOption("#protocol", "smb");
  set.push(await more());
  assert.ok(await seen("#apply-protocol"));
  await page.click("#clear");
  set.push(await more());
  assert.deepEqual(set, ["More (1)", "More (4)", "More (3)"]);
  await clickMap(page);
  await waitStatus(/^10\.0\.0\.9: showing top 2 by volume of 2 /);
  await settled();
  await page.waitForFunction(() => (JSON.parse(sessionStorage.getItem("threatbridge-working-map")) || { map: { settings: {} } }).map.settings.order === "bytes");
  await load();                                              // open as it was left; its count from the settings that came back
  await waitStatus(/^Restored /);
  assert.deepEqual([await seen("#range-from"), await more()], [true, "More (3)"]);
  await page.fill("#range-from", "");
  await page.selectOption("#order", "top");
  await page.fill("#limit", "50");
  assert.equal(await more(), "More");
  await page.click("#more");
  await load();
  await waitStatus(/^Restored /);
  assert.ok(!(await seen("#range-from")), "folded as it was left");
  await load(`${BASE}/?ip=10.0.0.9&dir=in&range_from=2024-05-01T00:00:00Z`);
  await waitStatus(/^10\.0\.0\.9: /);
  assert.deepEqual([await seen("#range-from"), await more()], [false, "More (1)"], "a link's time range");

  // Only the connections of what is selected, or pointed at in the list, have their labels.
  await fresh();
  const five = await at("node#10\\.0\\.0\\.5");
  await page.mouse.click(five.x, five.y, { button: "right" });
  await menuClick("Expand inbound, before");
  await page.waitForFunction(() => window.threatbridge.cy.getElementById("203.0.113.66").nonempty());
  await settled();
  const labels = () => cyEval(() => window.threatbridge.cy.edges().filter((e) => e.pstyle("label").strValue).map((e) => e.id()).sort());
  const select = (id) => cyEval((i) => { const cy = window.threatbridge.cy; cy.elements().unselect(); if (i) cy.getElementById(i).select(); }, id);
  await select(null);
  assert.deepEqual(await labels(), []);
  await select("10.0.0.5");
  assert.deepEqual(await labels(), ["10.0.0.5->10.0.0.9", "203.0.113.66->10.0.0.5"]);
  await select("10.0.0.77->10.0.0.9");
  assert.deepEqual(await labels(), ["10.0.0.77->10.0.0.9"]);
  await select(null);
  await page.hover('#strip-rows tr[data-edge="203.0.113.66->10.0.0.5"]');
  assert.deepEqual(await labels(), ["203.0.113.66->10.0.0.5"]);

  // A connection of one page of flows has no buttons to turn it.
  const one = await at("edge#10\\.0\\.0\\.77-\\>10\\.0\\.0\\.9", "edge");
  await page.mouse.click(one.x, one.y);
  await page.waitForFunction(() => document.querySelector("#flows .pager span"));
  assert.deepEqual([await page.textContent("#flows .pager"), await page.locator("#flows .pager button").count()], ["1–1 of 1", 0]);

  // A mark's times and note are there from the first host typed. They stay: the list under the form mustn't
  // move away from a click on it.
  const markForm = () => page.$$eval("#compromised-form input", (l) => l.map((x) => x.checkVisibility()));
  assert.deepEqual(await markForm(), [true, false, false, false]);
  const [typed, mark] = await page.$$eval("#compromised-ip, #compromised-form button", (l) => l.map((x) => { const b = x.getBoundingClientRect(); return [b.left, b.right, b.top, b.bottom]; }));
  assert.ok(mark[0] > typed[1] && mark[2] < typed[3] && mark[3] > typed[2], `Mark beside the address: ${[typed, mark]}`);
  await page.focus("#compromised-ip");
  assert.deepEqual(await markForm(), [true, true, true, true]);
  await page.focus("#ip");
  assert.deepEqual(await markForm(), [true, true, true, true]);

  // An expansion that found nobody comes back with a reload, though nothing on the map moved for it.
  const queries = () => cyEval(() => JSON.parse(sessionStorage.getItem("threatbridge-working-map")).map.queries.length);
  await page.waitForTimeout(500);                           // whatever moved is kept by now
  const before = await queries(), outsider = await at("node#203\\.0\\.113\\.66");
  await select("203.0.113.66");
  await page.mouse.click(outsider.x, outsider.y, { button: "right" });
  await menuClick("Expand inbound, before");
  await waitStatus(/^203\.0\.113\.66: nobody connected to it/);
  await page.waitForFunction((n) => JSON.parse(sessionStorage.getItem("threatbridge-working-map")).map.queries.length === n, before + 1);
  // What is only for the one looking isn't kept.
  assert.ok(await cyEval(() => window.threatbridge.cy.edges(".told").nonempty()));
  assert.doesNotMatch(await page.evaluate(() => sessionStorage.getItem("threatbridge-working-map")), /"told"/);

  // A report's reader can't select anything, and hasn't the manual at hand: its picture of the map has every
  // connection's label, and the legend's names in full. The page is as it was after it.
  await markTwo("post");
  await select(null);
  await page.evaluate(() => {
    const { cy } = window.threatbridge, make = window.cytoscape, { png } = cy, labelled = () => cy.edges(":visible").filter((e) => e.pstyle("label").strValue).length;
    window.drew = { all: cy.edges(":visible").length };
    cy.png = function (options) { window.drew.labels = labelled(); return png.call(this, options); };
    window.cytoscape = Object.assign((options) => { window.drew.legend = options.elements.map((x) => x.data.label).filter((x) => x); return make(options); }, make);
  });
  const files = [], keep = (d) => files.push(d);
  page.on("download", keep);
  await page.click("#report");
  await waitStatus(/^Saved the report: /);
  for (let i = 0; i < 100 && files.length < 3; i++) await page.waitForTimeout(50);
  page.off("download", keep);
  const drew = await page.evaluate(() => window.drew);
  assert.ok(drew.all > 1 && drew.labels === drew.all, JSON.stringify(drew));
  assert.ok(drew.legend.includes("suspect, connected to a compromised host") || drew.legend.includes("address held by several machines"), JSON.stringify(drew.legend));
  assert.deepEqual(await labels(), []);
  await markTwo("delete");

  // Without a map, no button for what needs one.
  assert.deepEqual([await seen("#tidy"), await seen("#report"), await seen("#export-csv")], [true, true, true]);
  await cyEval(() => { window.threatbridge.cy.elements().remove(); });
  await page.waitForFunction(() => document.getElementById("tidy").hidden && document.getElementById("exports").hidden);
  await page.evaluate(() => sessionStorage.clear());
  await load(`${BASE}/?range_from=2024-05-01T00:00:00Z`);
  await waitStatus(/^Case: /);
  assert.equal(await more(), "More (1)");
  assert.deepEqual([await seen("#tidy"), await seen("#report"), await seen("#export-csv")], [false, false, false]);

  assert.deepEqual(errors, [], "browser console errors");
  console.log("Case-mode UI test passed");
} finally {
  await finish(browser, page, "case");
}
