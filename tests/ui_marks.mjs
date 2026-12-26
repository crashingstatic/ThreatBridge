// Headless browser test of marks, suspect connections and filters (case mode): marking hosts
// and single flows, what the marks hide and how it looks, unmarking, typed filters and their
// list, re-running the map's queries, Apply as filter, Clear, the CSV export, other analysts'
// marks appearing, and an opened map's own marks until shared.
//   python tests/make_case.py DIR && python -m threatbridge --case DIR --port 5056
//   TB_URL=http://127.0.0.1:5056 node tests/ui_marks.mjs [screenshot-dir]
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { accepting, checkpoint, clearMarks, clickMap, finish, keepMap, launch, openFile, inPage } from "./ui_helpers.mjs";

const BASE = process.env.TB_URL || "http://127.0.0.1:5056";
const SHOTS = process.argv[2];
// The invalid filter this test types is answered with HTTP 400, on purpose.
const { browser, ctx, page, errors, at, answer, unused, settled } = await launch({ base: BASE, expected: /status of (400|409)/ });

const E = "10.9.0.1", A = "10.9.0.2", X = "10.9.0.3", B = "10.9.0.4", C = "10.9.0.5", F = "10.9.0.6", Y = "10.9.0.7";
const R1 = "10.9.1.1", R2 = "10.9.1.2", GONE = "10.9.0.99";
const told = (time) => time.replace(".000Z", "Z");          // as the page writes it (D61)
const cyEval = (fn, arg) => inPage(page, fn, arg);
const edge = (a, b) => `edge[id = "${a}->${b}"]`;
const node = (ip) => `node[id = "${ip}"]`;
const classes = (id) => cyEval((i) => window.threatbridge.cy.getElementById(i).classes(), id);
const style = (id, prop) => cyEval(([i, p]) => window.threatbridge.cy.getElementById(i).style(p), [id, prop]);
const waitStatus = (re) => page.waitForFunction(
  (src) => new RegExp(src).test(document.getElementById("status").textContent), re.source)
  .catch(async () => { throw new Error(`the status is ${JSON.stringify(await page.textContent("#status"))}, not ${re}`); });
const status = () => page.textContent("#status");
const hiddenNote = async () => { await settled(); return page.textContent("#hidden-note"); };
const hidden = () => cyEval(() => window.threatbridge.cy.elements(".mark-hidden").map((e) => e.id()).sort());
const edgeIds = () => cyEval(() => window.threatbridge.cy.edges().map((e) => e.id()).sort());
const nodeIds = () => cyEval(() => window.threatbridge.cy.nodes().map((n) => n.id()).sort());
const listed = (sel) => page.$$eval(sel, (l) => l.map((x) => x.innerText.split("\n").filter((t) => t)));
const menuItems = () => page.$$eval("#menu li", (l) => l.map((x) => x.textContent));
const menu = async (selector, item, kind) => {
  const p = await at(selector, kind);
  await page.mouse.click(p.x, p.y, { button: "right" });
  await page.locator("#menu li", { hasText: item }).first().click();
};
const shared = async () => (await (await page.request.get(`${BASE}/api/compromised`)).json());
const shot = (name) => SHOTS && page.screenshot({ path: `${SHOTS}/${name}.png` });
const ALL = [`${A}->${X}`, `${A}->${Y}`, `${B}->${F}`, `${E}->${A}`, `${R1}->${R2}`, `${X}->${B}`, `${X}->${C}`].sort();
const typeFilter = async (text) => {
  await page.fill("#filter", text);
  await page.press("#filter", "Enter");
};

try {
  // Start clean: no marks or saved maps left by an earlier test on this server.
  await clearMarks(page, BASE);
  await page.request.delete(`${BASE}/api/sessions`, { headers: { "X-ThreatBridge": "1" }, data: { name: "story" } });
  await page.goto(BASE);
  await page.selectOption("#direction", "in");
  await page.waitForFunction(() => /^Case: /.test(document.getElementById("status").textContent));

  // The map: A's connections out from 12:00, the threat line through A -> X (E before it, B, C
  // and F after), and the path 10.9.1.1 -> 10.9.1.2, a part of the map of its own.
  await page.fill("#ip", A);
  await page.fill("#ts", "2024-05-01T12:00:00Z");
  await page.selectOption("#direction", "out");
  await page.fill("#window", "1h");
  await clickMap(page);
  await waitStatus(/^10\.9\.0\.2: showing top 2 of 2 distinct peer/);
  let p = await at(edge(A, X), "edge");
  await page.mouse.click(p.x, p.y);
  await waitStatus(/^Threat line through 10\.9\.0\.2 → 10\.9\.0\.3/);
  await page.click("#line-timeline button.add-line");
  const box = await page.locator("#cy").boundingBox();
  await page.mouse.click(box.x + 5, box.y + 5);
  await page.fill("#route-src", R1);
  await page.fill("#route-dst", R2);
  await page.click("#route-form button");
  await page.waitForFunction(() => document.getElementById("route-summary").textContent.startsWith("1 path(s)"));
  await page.mouse.click(box.x + 5, box.y + 5);
  assert.deepEqual(await edgeIds(), ALL);
  assert.equal(await hiddenNote(), "");

  // Marking B: only the line into it (E -> A -> X -> B) and on from it (B -> F) stay, dashed. With
  // one host marked, none is red (D45). X -> C and A -> Y are hidden, and C and Y with them; the
  // other part of the map is left as it is (ATK-7, INT-7).
  const before = await style(`${A}->${X}`, "line-color");
  await menu(node(B), "Mark compromised (time unknown)");
  await page.waitForSelector(`#compromised-list li >> text=${B} @ time unknown`);
  assert.equal(await hiddenNote(), "2 connection(s) hidden by marks");
  assert.deepEqual(await hidden(), [`${A}->${Y}`, `${X}->${C}`, C, Y].sort());
  for (const id of [`${E}->${A}`, `${A}->${X}`, `${X}->${B}`, `${B}->${F}`]) {
    assert.ok((await classes(id)).includes("suspect"), id);
    assert.deepEqual([await style(id, "line-style"), await style(id, "line-outline-width")], ["dashed", "0px"], id);
    assert.ok(!(await classes(id)).includes("joining"), id);
  }
  assert.equal(await style(`${A}->${X}`, "line-color"), before);
  assert.ok(!(await classes(`${R1}->${R2}`)).includes("suspect"));
  assert.equal(await style(`${X}->${C}`, "display"), "none");
  // Hidden connections leave the protocol drop-down too.
  assert.deepEqual(await page.$$eval("#protocol option", (l) => l.map((o) => o.value)), ["", "rdp", "smb", "ssh", "ssl"]);
  // The legend says what each line is.
  assert.deepEqual(await page.$$eval(".legend > span", (l) => l.map((x) => x.textContent.trim()).slice(4, 8)),
                   ["compromised", "marked connection", "suspect, on a path", "suspect"]);
  await shot("marked-host");
  // Enter in the Window works it out anew. Each step came 5 minutes after the one before: with 4,
  // only X -> B leads to B.
  await page.fill("#window", "4m");
  await page.press("#window", "Enter");
  assert.equal(await hiddenNote(), "4 connection(s) hidden by marks");
  assert.ok((await hidden()).includes(`${E}->${A}`) && (await hidden()).includes(`${A}->${X}`));
  await page.fill("#window", "1h");
  await page.press("#window", "Enter");
  assert.equal(await hiddenNote(), "2 connection(s) hidden by marks");

  // A single-flow connection's menu marks its flow: A -> X turns solid, and A and X are
  // marked through it, reached at its start. From A and X, A -> Y and X -> C came after:
  // nothing is hidden now (ATK-5, INT-8).
  await menu(edge(A, X), "Mark compromised", "edge");
  await page.waitForSelector(`#marked-flow-list li >> text=${A} → ${X} @ 2024-05-01T12:06:40Z`);
  assert.equal(await hiddenNote(), "");
  assert.ok((await classes(`${A}->${X}`)).includes("marked"));
  assert.ok(!(await classes(`${A}->${X}`)).includes("suspect"));
  assert.equal(await style(`${A}->${X}`, "line-style"), "solid");
  assert.equal(await style(`${A}->${X}`, "line-outline-color"), "rgb(255,138,138)");
  // On the attack paths now between A, X and B, it is drawn in their orange; solid, as marked.
  assert.equal(await style(`${A}->${X}`, "line-color"), "rgb(255,127,87)");
  assert.equal(await style(`${X}->${B}`, "line-style"), "dashed");
  // The connections between the marked hosts are red; those that only lead to or from one aren't.
  assert.deepEqual(await cyEval(() => window.threatbridge.cy.edges(".joining").map((e) => e.id()).sort()),
                   [`${A}->${X}`, `${X}->${B}`]);
  assert.equal(await style(`${E}->${A}`, "line-outline-width"), "0px");
  assert.deepEqual(await listed("#compromised-list li"), [
    [`${B} @ time unknown`, "Remove", "Note"],
    [`${A} @ 2024-05-01T12:06:40Z`, "through 1 marked flow(s)", "Remove"],
    [`${X} @ 2024-05-01T12:06:40Z`, "through 1 marked flow(s)", "Remove"]]);
  assert.deepEqual(await listed("#marked-flow-list li"),
                   [[`${A} → ${X} @ 2024-05-01T12:06:40Z`, "tcp 50151 → 445", "Remove", "Note"]]);
  p = await at(edge(A, X), "edge");
  await page.mouse.click(p.x, p.y, { button: "right" });
  assert.deepEqual(await menuItems(), [`${A} ↔ ${X}`, "Unmark compromised"]);
  await page.keyboard.press("Escape");
  const rows = await page.$$eval("#detail-body dl > *", (l) => l.map((x) => x.textContent));
  assert.deepEqual(rows.slice(-2), ["Marks keep", "1 marked, 0 suspect of 1"]);
  await shot("marked-flow");

  // In a connection's flow list, each flow can be marked and unmarked (INT-8).
  p = await at(edge(B, F), "edge");
  await page.mouse.click(p.x, p.y, { button: "right" });
  await page.keyboard.press("Escape");
  await page.click("#flows ol.flows li button.mark");
  await page.waitForSelector(`#marked-flow-list li >> text=${B} → ${F}`);
  assert.equal(await page.textContent("#flows ol.flows li button.mark"), "Unmark");
  assert.ok((await shared()).flows.some((f) => f.src === B && f.dst === F));
  await accepting(page, /^Unmark the flow 10\.9\.0\.4 → 10\.9\.0\.6 at .* for everyone\?$/,
                  () => page.click("#flows ol.flows li button.mark"));
  await page.waitForFunction(() => document.querySelectorAll("#marked-flow-list li").length === 1);
  assert.equal(await page.textContent("#flows ol.flows li button.mark"), "Mark compromised");

  // Unmarking X takes its marked flow with it, so A goes too: back to B's lines (ATK-6).
  await accepting(page, /^Unmark 10\.9\.0\.3 and its 1 marked flow for everyone\?$/,
                  () => menu(node(X), "Unmark compromised"));
  await page.waitForFunction(() => document.querySelectorAll("#compromised-list li").length === 1);
  assert.deepEqual((await shared()).flows, []);
  assert.equal(await hiddenNote(), "2 connection(s) hidden by marks");

  // A filter that can't be read is not applied: the box turns light red and the status says
  // why. Typing again clears the red (FIL-S6).
  await typeFilter("smb");
  await waitStatus(/^at character 1: protocol names are case-sensitive: write SMB$/);
  assert.ok(await page.$eval("#status", (s) => s.classList.contains("error")));
  assert.ok(await page.$eval("#filter", (i) => i.classList.contains("invalid")));
  assert.equal(await page.$eval("#filter", (i) => getComputedStyle(i).backgroundColor), "rgb(255, 205, 210)");
  assert.equal(await page.locator("#filter-list li").count(), 0);
  assert.deepEqual(await edgeIds(), ALL);
  await page.type("#filter", "x");
  assert.ok(!(await page.$eval("#filter", (i) => i.classList.contains("invalid"))));

  // A filter re-runs the map's queries: without RDP, the threat line stops at X; B, marked,
  // stays with no connection; F goes. The hosts still on the map keep their places (FIL-S7, INT-10).
  await typeFilter("NOT RDP");
  await waitStatus(/^Re-ran 3 of 3 queries with 1 filter\(s\): 8 host\(s\), 5 connection\(s\)$/);
  await settled();
  assert.equal(await page.inputValue("#filter"), "");
  assert.deepEqual(await listed("#filter-list li"), [["NOT RDP", "×"]]);
  assert.deepEqual(await edgeIds(), [`${A}->${X}`, `${A}->${Y}`, `${E}->${A}`, `${R1}->${R2}`, `${X}->${C}`].sort());
  assert.deepEqual(await nodeIds(), [E, A, X, B, C, Y, R1, R2].sort());
  assert.equal(await hiddenNote(), "");                 // B is a part of its own, with nothing to hide
  const spots = await cyEval(() => new Set(window.threatbridge.cy.nodes().map((n) => `${n.position().x},${n.position().y}`)).size);
  assert.equal(spots, 8, "laid out: every host has its own place");
  await shot("filtered");
  // Removing it brings the map back, with B's lines and what they hide.
  await page.click("#filter-list li button");
  await waitStatus(/^Re-ran 3 of 3 queries with 0 filter\(s\): 9 host\(s\), 7 connection\(s\)$/);
  await settled();
  assert.deepEqual(await edgeIds(), ALL);
  assert.equal(await hiddenNote(), "2 connection(s) hidden by marks");

  // Apply as filter: the protocol previewed becomes a filter, and the preview goes back to All
  // (INT-6). With TLS only, the threat line's connection doesn't pass: that query is skipped.
  assert.ok(await page.$eval("#apply-protocol", (b) => b.hidden));
  await page.selectOption("#protocol", "ssl");
  await page.click("#apply-protocol");
  await waitStatus(/^Re-ran 2 of 3 queries with 1 filter\(s\): 2 host\(s\), 0 connection\(s\)\. Left out: no flows from 10\.9\.0\.2 to 10\.9\.0\.3 in that time range$/);
  await settled();
  assert.deepEqual(await listed("#filter-list li"), [["TLS", "×"]]);
  assert.equal(await page.inputValue("#protocol"), "");
  assert.deepEqual(await nodeIds(), [A, B]);           // the IOC host, and B for its mark
  await page.click("#filter-list li button");
  await waitStatus(/^Re-ran 3 of 3 queries with 0 filter\(s\)/);
  await settled();

  // Clear resets only the preview (INT-5).
  await typeFilter("port 445 OR port 443 OR port 3389 OR port 22 OR port 80 OR port 53");
  await waitStatus(/^Re-ran 3 of 3 queries with 1 filter\(s\): 9 host\(s\), 7 connection\(s\)$/);
  await settled();
  await page.selectOption("#protocol", "smb");
  assert.ok((await classes(`${A}->${X}`)).includes("proto-hit"));
  await page.click("#clear");
  assert.equal(await page.inputValue("#protocol"), "");
  assert.equal(await cyEval(() => window.threatbridge.cy.$(".proto-hit, .proto-dim").length), 0);
  assert.equal(await page.locator("#filter-list li").count(), 1);
  assert.deepEqual(await edgeIds(), ALL);
  await page.click("#filter-list li button");
  await waitStatus(/^Re-ran 3 of 3 queries with 0 filter\(s\)/);
  await settled();

  // Export CSV: the marked hosts, and the marked and suspect flows on the map (INT-S3). A note
  // is quoted as CSV needs, and never read as a formula.
  await page.request.post(`${BASE}/api/compromised`, { headers: { "X-ThreatBridge": "1" },
                                                       data: { ip: B, note: '=1+1, "x"' } });
  const downloads = [];
  const collect = (d) => downloads.push(d);
  page.on("download", collect);
  await page.click("#export-csv");
  for (let i = 0; i < 100 && downloads.length < 2; i++) await page.waitForTimeout(50);
  page.off("download", collect);
  const [hostsFile, flowsFile] = downloads;
  assert.equal(hostsFile.suggestedFilename(), `threatbridge-${A}-hosts.csv`);
  assert.equal(flowsFile.suggestedFilename(), `threatbridge-${A}-flows.csv`);
  assert.equal(await readFile(await hostsFile.path(), "utf8"),
               `ip,time,since,note,marked,count\r\n${B},,,"'=1+1, ""x""",direct,1\r\n`);
  const flowLines = (await readFile(await flowsFile.path(), "utf8")).trim().split("\r\n");
  assert.equal(flowLines[0], "start,end,src,sport,dst,dport,proto,protocols,packets,bytes,bytes_sent,bytes_received," +
               "community_id,accounts,status");
  const flowRows = flowLines.slice(1).map((l) => l.split(","));
  assert.deepEqual(flowRows.map((c) => [c[2], c[4], c[7], c[13], c[14]]).sort(), [
    [E, A, "ssl", "", "suspect"], [A, X, "smb", "", "suspect"], [X, B, "rdp", "", "suspect"],
    [B, F, "ssh", "", "suspect"]]);                                   // no Windows events for these hosts
  assert.ok(flowRows.every((c) => /^1:[A-Za-z0-9+/]{27}=$/.test(c[12])), "each flow's Community ID");
  await waitStatus(/^Exported 1 marked host\(s\) and 4 marked or suspect flow\(s\)$/);
  // The server gives only so many flows: the status says when they aren't all.
  const cutShort = async (route) => {
    const response = await route.fetch();
    return route.fulfill({ response, json: { ...await response.json(), truncated: true } });
  };
  await page.route("**/api/export*", cutShort);
  await page.click("#export-csv");
  await waitStatus(/^Exported 1 marked host\(s\) and 4 marked or suspect flow\(s\) \(the first ones only\)$/);
  assert.ok(await page.$eval("#status", (s) => s.classList.contains("warn")));

  // The report (D31): an HTML file, the same in Markdown, and the map as an image, with the
  // evidence files' SHA-256. What it shows from evidence and analysts stays text: a note with
  // markup is neither drawn nor run, and Markdown escapes it.
  const NOTE = '<img src=x onerror="window.pwned=1"> | *x* [y](z)';
  const noted = page.waitForResponse(async (r) => r.url().endsWith("/api/compromised") && r.ok() && (await r.text()).includes("onerror"));
  await page.request.post(`${BASE}/api/compromised`, { headers: { "X-ThreatBridge": "1" }, data: { ip: B, note: NOTE } });
  await noted;                                                 // this page has it, and is done with it
  await settled();
  // Hashing projected to take more than 5 minutes asks first, with the estimate (D37): Cancel
  // saves nothing.
  await page.route("**/api/evidence/estimate", (route) => route.fulfill({ json: { total: 48e9, seconds: 1500 } }));
  let reportAsked = null;
  answer((d) => { reportAsked = d.message(); return d.dismiss(); });
  await page.click("#report");
  await waitStatus(/^No report saved$/);
  assert.equal(reportAsked, "Hashing the evidence files (48.0 GB) for the report will take about 25 min. Continue?");
  await page.unroute("**/api/evidence/estimate");
  // As if chain.pcap had been changed since the case was built, and the flows cut short (above).
  await page.route("**/api/evidence", async (route) => {
    const response = await route.fetch(), evidence = await response.json();
    for (const f of evidence.files) if (f.path.endsWith("chain.pcap")) f.state = "changed";
    return route.fulfill({ response, json: evidence });
  });
  // It says what each result was worked out with (item 41): not what is typed since, nor what another
  // analyst has excluded since. The paths are those listed.
  await page.fill("#range-from", "2024-05-01T00:00:00Z");
  await page.fill("#window", "1m");
  const shareExclude = (method) => page.request[method](`${BASE}/api/excludes`, { headers: { "X-ThreatBridge": "1" }, data: { entry: "192.0.2.0/24" } });
  await shareExclude("post");
  const reportFiles = [];
  const take = (d) => reportFiles.push(d);
  page.on("download", take);
  await page.click("#report");
  await waitStatus(/^Saved the report: /);
  for (let i = 0; i < 100 && reportFiles.length < 3; i++) await page.waitForTimeout(50);
  page.off("download", take);
  await page.unroute("**/api/evidence");
  await page.unroute("**/api/export*");
  await page.fill("#range-from", "");
  await page.fill("#window", "1h");
  await shareExclude("delete");
  const report = Object.fromEntries(reportFiles.map((d) => [d.suggestedFilename().replace(`threatbridge-${A}-`, ""), d]));
  assert.deepEqual(Object.keys(report).sort(), ["map.png", "report.html", "report.md"]);
  assert.equal(await status(), `Saved the report: threatbridge-${A}-report.html, threatbridge-${A}-report.md and ` +
                               `threatbridge-${A}-map.png`);
  const png = await readFile(await report["map.png"].path());
  assert.equal(png.subarray(1, 4).toString(), "PNG");
  const html = await readFile(await report["report.html"].path(), "utf8");
  assert.ok(html.startsWith("<!doctype html>"));
  const view = await ctx.newPage();
  await view.setContent(html);
  const read = await view.evaluate(() => ({
    title: document.title,
    csp: document.querySelector('meta[http-equiv="Content-Security-Policy"]').content,
    styled: getComputedStyle(document.querySelector("th")).borderTopStyle,
    h1: [...document.querySelectorAll("h1")].map((h) => h.textContent),
    h2: [...document.querySelectorAll("h2")].map((h) => h.textContent),
    images: [...document.images].map((i) => i.src.slice(0, 22)),
    pwned: window.pwned === 1,
    text: document.body.innerText,
    tables: [...document.querySelectorAll("h2")].reduce((o, h) => {
      let t = h.nextElementSibling;
      while (t && t.tagName !== "TABLE" && t.tagName !== "H2") t = t.nextElementSibling;
      o[h.textContent] = t && t.tagName === "TABLE" ? [...t.rows].map((r) => [...r.cells].map((c) => c.textContent)) : null;
      return o;
    }, {}),
  }));
  await view.close();
  assert.equal(read.title, `ThreatBridge report: ${A}`);
  assert.equal(read.csp, "default-src 'none'; img-src data:; style-src 'unsafe-inline'");
  // The findings first, what they rest on in the appendix.
  assert.deepEqual(read.h1, [`ThreatBridge report: ${A}`, "Appendix"]);
  assert.deepEqual(read.h2, ["Marked hosts", "Attack paths", "Paths between two hosts", "Map", "Case", "Filters and excludes",
                             "Paths, hop by hop", "Marked and suspect flows", "Hosts on the map", "Queries the map was built from", "Evidence files", "Clocks", "Not read", "Settings"]);
  assert.ok(read.text.indexOf("\nAppendix\n") > read.text.indexOf("\nFilters and excludes\n") &&
            read.text.indexOf("\nAppendix\n") < read.text.indexOf("\nMarked and suspect flows\n"));
  assert.equal(read.styled, "solid", "its own style applies");
  assert.deepEqual(read.images, ["data:image/png;base64,"]);
  assert.ok(!read.pwned, "a note's markup doesn't run");
  assert.deepEqual(read.tables["Marked hosts"], [["Host", "Name", "In by", "Active from", "Note", "Marked itself", "Marked flows"],
                                                      [B, "—", "—", "—", NOTE, "yes", "0"]]);
  assert.deepEqual(read.tables["Paths between two hosts"], [["", "Path", "First hop", "Last hop", "Over"],
    ["B1", "10.9.1.1 → 10.9.1.2", "2024-05-01T12:08:20.000Z", "2024-05-01T12:08:20.000Z", "SMB 445"]]);
  assert.ok(read.text.includes("\nB1. Path 10.9.1.1 → 10.9.1.2\n"), "hop by hop in the appendix");
  const with1h = "Window 1h · at most 6 hops · ";
  assert.deepEqual(read.text.match(/Window \d.*/g), [`${with1h}excluded then: nothing`, `${with1h}excluded then: nothing`,
    `${with1h}excluded then: nothing`, `${with1h}without what the exclude list names`]);      // paths, paths, hidden; flows, just asked for
  assert.match(read.text, /\n2 connection\(s\) hidden: on no line in time to or from a marked host\. Window 1h/);
  assert.deepEqual(read.tables["Queries the map was built from"], [["Query", "Window", "Time searched", "Found"],
    [`${A}: outbound, future`, "1h", "2024-05-01T12:00:00.000Z → 2024-05-01T13:00:00.000Z", "2 of 2 peer(s), most connections first"],
    [`Threat line through ${A} → ${X}`, "1h", "2024-05-01T12:06:40.000Z → 2024-05-01T12:06:40.001Z", "6 host(s)"],
    ["Paths 10.9.1.1 → 10.9.1.2", "1h", "—", "1 path(s)"]]);
  assert.ok(!read.text.includes("Window 1m"), read.text);
  assert.deepEqual(read.tables["Filters and excludes"], [["Entry"], ["192.0.2.0/24"]]);
  const files = read.tables["Evidence files"];
  assert.deepEqual(files[0], ["File", "Bytes", "Modified (UTC)", "SHA-256", "Since the case was built"]);
  assert.deepEqual(files.slice(1).map((r) => r[0].split("/").pop()).sort(),
                   ["DhcpSrvLog-Wed.log", "Security.jsonl", "branch.pcap", "chain.pcap", "dhcpd.leases"]);
  assert.match(read.tables.Case.find((r) => r[0] === "DHCP logs whose local times were read as UTC")[1], /^\/.*DhcpSrvLog-Wed\.log$/);
  assert.ok(files.slice(1).every((r) => /^[0-9a-f]{64}$/.test(r[3])), JSON.stringify(files));
  assert.deepEqual(files.slice(1).map((r) => [r[0].split("/").pop(), r[4]]).sort(),
                   [["DhcpSrvLog-Wed.log", "unchanged"], ["Security.jsonl", "unchanged"], ["branch.pcap", "unchanged"], ["chain.pcap", "changed"],
                    ["dhcpd.leases", "unchanged"]]);
  assert.deepEqual(read.tables.Clocks.map((r) => [r[0].split("/").pop(), r[1]]), [["Source", "Clock"], ["chain.pcap", "the reference"],
                                                                                 ["branch.pcap", "30.0 s behind, corrected; 24 connection(s) in common"]]);
  assert.match(read.text, /Tolerance: 0\.001 s\./);
  assert.deepEqual(read.tables["Not read"].map((r) => [r[0].split("/").pop(), r[1]]), [["File", "What"],
    ["notes.txt", "not a pcap, pcapng, nfcapd, Zeek log, DHCP log or Windows event log file"],
    ["chain.pcap", "1 damaged part(s), 100 bytes, skipped"]]);
  assert.ok(read.text.includes("The first 4 only."), "a cut list of flows says so");
  assert.equal(read.tables["Marked and suspect flows"].length, 5);                 // the header and 4 flows
  assert.deepEqual(read.tables.Settings.filter((r) => r[0].startsWith("TB_DHCP") || r[0].startsWith("TB_LOGON")),
                   [["TB_DHCP_TIMEZONE", "UTC"], ["TB_LOGON_TOLERANCE", "2m"]]);
  const mdText = await readFile(await report["report.md"].path(), "utf8");
  assert.ok(mdText.startsWith(`# ThreatBridge report: ${A}\n`));
  assert.ok(mdText.includes(`\n## Marked hosts\n\n| Host | Name | In by | Active from | Note | Marked itself | Marked flows |\n|---|---|---|---|---|---|---|\n` +
                            `| ${B} | — | — | — | \\<img src=x onerror="window.pwned=1"\\> \\| \\*x\\* \\[y\\](z) | yes | 0 |\n`),
            mdText);
  assert.ok(mdText.includes(`![The map](threatbridge-${A}-map.png)`));
  assert.ok(mdText.includes("The first 4 only.") && /\| changed \|/.test(mdText));
  await page.request.post(`${BASE}/api/compromised`, { headers: { "X-ThreatBridge": "1" }, data: { ip: B, note: '=1+1, "x"' } });
  // Marking it again, at the same time: no question, and the note stays (D37).
  answer((d) => d.dismiss());
  await page.fill("#compromised-ip", B);
  await Promise.all([page.waitForResponse((r) => r.url().endsWith("/api/compromised") && r.request().method() === "POST"),
                     page.click("#compromised-form button")]);
  assert.equal(unused(), 1, "nothing to ask about");
  assert.deepEqual((await shared()).marked.map(({ by, at, ...mark }) => mark), [{ ip: B, time: null, since: null, note: '=1+1, "x"' }]);

  // Another analyst's marks appear within seconds, and what they hide (ATK-8).
  const other = await ctx.newPage();
  await other.goto(BASE);
  await other.waitForSelector(`#compromised-list li >> text=${B} @ time unknown`);
  await page.fill("#compromised-ip", C);
  await page.click("#compromised-form button");
  await other.waitForSelector(`#compromised-list li >> text=${C} @ time unknown`, { timeout: 8000 });
  assert.equal(await hiddenNote(), "1 connection(s) hidden by marks");          // X -> C is on C's line
  // Not only a new host: a changed time and a marked flow reach the other maps too.
  const mark = (path, data, method = "post") => page.request[method](`${BASE}/api/compromised${path}`, {
    headers: { "X-ThreatBridge": "1" }, data });
  await mark("", { ip: C, time: "2024-05-01T12:16:40Z" });
  await other.waitForSelector(`#compromised-list li >> text=${C} @ 2024-05-01T12:16:40Z`, { timeout: 8000 });
  const bf = { src: B, dst: F, start: "2024-05-01T12:21:40.000Z", sport: 50153, dport: 22, proto: "tcp" };
  await mark("/flows", bf);
  await other.waitForSelector(`#marked-flow-list li >> text=${B} → ${F}`, { timeout: 8000 });
  await mark("/flows", bf, "delete");
  await other.waitForSelector("#marked-flow-list li", { state: "detached", timeout: 8000 });
  await accepting(other, /^Unmark /, () => other.click(`#compromised-list li:has-text('${C}') button`));
  await page.waitForFunction(() => document.getElementById("hidden-note").textContent === "2 connection(s) hidden by marks",
                             null, { timeout: 8000 });
  assert.deepEqual(await listed("#compromised-list li"), [[`${B} @ time unknown`, '=1+1, "x"', "Remove", "Note"]]);
  // What the marks hide, answered out of order: with C marked, one connection was hidden, but
  // by the time that is answered C is unmarked again.
  let late = null;
  await page.route("**/api/suspect*", async (route) => {
    if (late) return route.continue();
    late = { route };
    late.response = await route.fetch();
  });
  await page.fill("#compromised-ip", C);
  await page.click("#compromised-form button");
  await page.waitForSelector(`#compromised-list li >> text=${C} @ time unknown`);
  while (!late?.response) await page.waitForTimeout(50);
  const answered = page.waitForResponse((r) => r.url().includes("/api/suspect"));
  await accepting(page, /^Unmark /, () => page.click(`#compromised-list li:has-text('${C}') button`));
  await answered;
  assert.equal((await late.response.json()).edges.filter((x) => x.status === "hidden").length, 1);
  await late.route.fulfill({ response: late.response });
  assert.equal(await hiddenNote(), "2 connection(s) hidden by marks");
  await page.unroute("**/api/suspect*");

  // Saved, the map keeps its filters, marks and queries. Opened, it shows its own marks: marking
  // changes only them, until shared; sharing asks first (D19, INT-9).
  await typeFilter("NOT DNS");
  await waitStatus(/^Re-ran 3 of 3 queries with 1 filter\(s\)/);
  await settled();
  await page.fill("#session-name", "story");
  await page.click("#session-form button");
  await waitStatus(/^Saved the map "story" for everyone$/);
  const saved = await (await page.request.get(`${BASE}/api/sessions?name=story`)).json();
  assert.equal(saved.map.version, 2);
  assert.deepEqual(saved.map.filters, ["NOT DNS"]);
  assert.deepEqual(saved.map.marks, { hosts: [{ ip: B, time: null, since: null, note: '=1+1, "x"' }], flows: [] });
  assert.deepEqual(saved.map.queries.map((q) => q.op), ["root", "threatline", "routes"]);
  await page.click("#filter-list li button");
  await waitStatus(/^Re-ran 3 of 3 queries with 0 filter\(s\)/);
  await settled();
  // Opening a saved map over a map worked on asks first (D32): Cancel keeps it.
  const workedOn = await nodeIds();
  let openAsked = null;
  answer((d) => { openAsked = d.message(); return d.dismiss(); });
  await page.click("#session-list .session >> text=story");
  assert.match(openAsked, /^Discard this map \(\d+ hosts?\) and open "story"\?$/);
  assert.deepEqual(await nodeIds(), workedOn);
  await accepting(page, /^Discard this map \(\d+ hosts?\) and open "story"\?$/,
                  () => page.click("#session-list .session >> text=story"));
  await waitStatus(/^Opened "story" \(saved .*\): /);
  await settled();
  assert.deepEqual(await listed("#filter-list li"), [["NOT DNS", "×"]]);
  assert.ok(await page.locator("#local-marks").isVisible());
  await page.fill("#compromised-ip", Y);
  await page.click("#compromised-form button");
  await page.waitForSelector(`#compromised-list li >> text=${Y} @ time unknown`);
  assert.deepEqual((await shared()).hosts.map((h) => h.ip), [B]);
  // Changing the time of a mark asks here too.
  let timeAsked = null;
  answer((d) => { timeAsked = d.message(); return d.dismiss(); });
  await page.fill("#compromised-ip", Y);
  await page.fill("#compromised-time", "2024-05-01T12:31:40Z");
  await page.click("#compromised-form button");
  assert.equal(timeAsked, `${Y} is marked compromised (time unknown) in this map. Change it to 2024-05-01T12:31:40Z?`);
  await page.fill("#compromised-ip", "");
  await page.fill("#compromised-time", "");
  // Another analyst marks C: the other maps show it, this one keeps its own marks. Nor do they see Y.
  await mark("", { ip: C });
  await other.waitForSelector(`#compromised-list li >> text=${C} @ time unknown`, { timeout: 8000 });
  await page.waitForTimeout(6000);
  assert.equal(await other.locator(`#compromised-list li >> text=${Y}`).count(), 0);
  const OWN = [[`${B} @ time unknown`, '=1+1, "x"', "Remove", "Note"], [`${Y} @ time unknown`, "Remove", "Note"]];
  assert.deepEqual((await listed("#compromised-list li")).sort(), OWN);
  // Sharing says how many marks it replaces, and which go: C's.
  let asked = null;
  answer((d) => { asked = d.message(); d.dismiss(); });
  await page.click("#share-marks");
  await page.waitForTimeout(300);
  assert.equal(asked, `Replace the 2 shared mark(s) with this map's 2, for every analyst? Unmarked: ${C}.`);
  assert.ok(await page.locator("#local-marks").isVisible());
  assert.deepEqual((await shared()).hosts.map((h) => h.ip), [B, C]);
  // They are still its own after a reload, and still not shared.
  await checkpoint(page, "marks-1");
  await page.reload();
  await waitStatus(/^Restored the map: /);
  await settled();
  assert.ok(await page.locator("#local-marks").isVisible());
  assert.match(await page.textContent("#local-marks-name"), /^"story" \(saved /);
  assert.deepEqual((await listed("#compromised-list li")).sort(), OWN);
  // Marks made while the question is open aren't lost (D55): it is asked again, naming them.
  await mark("", { ip: B, note: "EDR" });
  const made = { src: A, dst: X, start: "2024-05-01T12:06:40.000Z", sport: 50151, dport: 445, proto: "tcp" };
  const questions = [];
  answer(async (d) => { questions.push(d.message()); await mark("", { ip: F }); await mark("/flows", made); return d.accept(); });
  answer((d) => { questions.push(d.message()); return d.dismiss(); });
  await page.click("#share-marks");
  for (let i = 0; i < 100 && questions.length < 2; i++) await page.waitForTimeout(50);
  assert.deepEqual(questions, [
    `Replace the 2 shared mark(s) with this map's 2, for every analyst? Unmarked: ${C}. Times or notes replaced: ${B}.`,
    `The shared marks have changed meanwhile. Replace the 4 shared mark(s) with this map's 2, for every analyst? Unmarked: ${C}, ${F}, ` +
    `${A} → ${X} at ${told(made.start)}. Times or notes replaced: ${B}.`]);
  assert.deepEqual((await shared()).marked.map((h) => h.ip).sort(), [B, C, F]);
  assert.ok(await page.locator("#local-marks").isVisible());
  await accepting(page, /^Replace the 4 shared mark\(s\) with this map's 2, for every analyst\?/, () => page.click("#share-marks"));
  await waitStatus(/^Shared this map's 2 mark\(s\) with every analyst$/);
  assert.ok(await page.locator("#local-marks").isHidden());
  assert.deepEqual((await shared()).hosts.map((h) => h.ip).sort(), [B, Y]);
  await other.waitForSelector(`#compromised-list li >> text=${Y} @ time unknown`, { timeout: 8000 });
  // Opened again, then Map: back to the shared marks.
  await accepting(page, /^Discard this map \(\d+ hosts?\) and open "story"\?$/,
                  () => page.click("#session-list .session >> text=story"));
  await waitStatus(/^Opened "story"/);
  await settled();
  assert.ok(await page.locator("#local-marks").isVisible());
  await clickMap(page);
  await waitStatus(/^10\.9\.0\.2: showing/);
  assert.ok(await page.locator("#local-marks").isHidden());
  assert.deepEqual((await listed("#compromised-list li")).map((r) => r[0]).sort(),
                   [`${B} @ time unknown`, `${Y} @ time unknown`]);
  await other.close();

  // A map saved before filters (version 1) is re-queried connection by connection. Opened, its
  // marks (none) are its own: marked flows too, and they are saved with it.
  const T1 = "2024-05-01T12:06:40.000Z", T2 = "2024-05-01T12:31:40.000Z", T3 = "2024-05-01T12:32:40.000Z";
  await openFile(page, "v1.json", { version: 1,
    nodes: [{ id: A, root: true, anchor: "2024-05-01T12:00:00.000Z", position: { x: 0, y: 0 } },
            { id: X, anchor: T1, position: { x: 50, y: 50 } }, { id: Y, position: { x: -50, y: 50 } }],
    edges: [{ source: A, target: X, direction: "out", count: 1, ports: [445], protocols: ["smb"], first_seen: T1, last_seen: T1 },
            { source: A, target: Y, direction: "out", count: 2, ports: [53, 80], protocols: ["dns", "http"], first_seen: T2,
              last_seen: T3 }] }, { asks: false });                          // the map shown is as Map drew it
  await waitStatus(/^Opened v1\.json: 3 host\(s\), 2 connection\(s\)$/);
  await settled();
  assert.equal(await page.locator("#compromised-list li").count(), 0);
  await page.fill("#compromised-ip", Y);
  await page.click("#compromised-form button");
  await page.waitForSelector(`#compromised-list li >> text=${Y} @ time unknown`);
  await typeFilter("SMB");
  await waitStatus(/^Re-ran 5 of 5 queries with 1 filter\(s\): 3 host\(s\), 1 connection\(s\)$/);
  await settled();
  assert.deepEqual(await nodeIds(), [A, X, Y]);          // Y, marked, stays with no connection
  await accepting(page, /^Unmark /, () => page.click(`#compromised-list li:has-text('${Y}') button`));
  await page.waitForFunction(() => window.threatbridge.cy.nodes().length === 2);   // then it goes (C2)
  await menu(edge(A, X), "Mark compromised", "edge");
  await page.waitForSelector(`#marked-flow-list li >> text=${A} → ${X} @ ${told(T1)}`);
  assert.deepEqual((await shared()).flows, []);
  let flowAsked = null;
  answer((d) => { flowAsked = d.message(); return d.dismiss(); });
  await page.click("#marked-flow-list li button");
  assert.equal(flowAsked, `Unmark the flow ${A} → ${X} at ${told(T1)} in this map?`);
  assert.equal(await page.locator("#marked-flow-list li").count(), 1, "Cancel keeps it");
  await accepting(page, /^Unmark the flow 10\.9\.0\.2 → 10\.9\.0\.3 at .* in this map\?$/,
                  () => page.click("#marked-flow-list li button"));
  await page.waitForSelector("#marked-flow-list li", { state: "detached" });
  await menu(edge(A, X), "Mark compromised", "edge");
  await page.waitForSelector("#marked-flow-list li");
  await accepting(page, /^Unmark 10\.9\.0\.2 and its 1 marked flow in this map\?$/,
                  () => menu(node(A), "Unmark compromised"));             // takes its marked flow with it
  await page.waitForSelector("#marked-flow-list li", { state: "detached" });
  await menu(edge(A, X), "Mark compromised", "edge");
  await page.waitForSelector("#marked-flow-list li");
  // Remove on a marked host asks first, naming the marked flows that go with it (D32); Cancel
  // keeps both.
  let unmarkAsked = null;
  answer((d) => { unmarkAsked = d.message(); d.dismiss(); });
  await page.click(`#compromised-list li:has-text('${X}') button`);
  assert.equal(unmarkAsked, `Unmark ${X} and its 1 marked flow in this map?`);
  assert.equal(await page.locator("#marked-flow-list li").count(), 1);
  const [v2File] = await Promise.all([page.waitForEvent("download"), page.click("#session-download")]);
  const v2 = JSON.parse(await readFile(await v2File.path(), "utf8"));
  keepMap("marked-flow", v2);
  assert.deepEqual(v2.marks.flows, [{ src: A, dst: X, start: T1, sport: 50151, dport: 445, proto: "tcp", note: "" }]);
  assert.deepEqual(v2.queries.map((q) => q.op), ["node", "node", "node", "edge", "edge"]);
  // Expansions and removals are re-run too.
  await menu(node(X), "Expand outbound");
  await waitStatus(/^10\.9\.0\.3: showing top 1 of 1 distinct peer/);     // X -> C, SMB
  await accepting(page, /^Remove 10\.9\.0\.3 and its \d+ connections? /, () => menu(node(X), "Remove from map"));
  await page.click("#filter-list li button");
  await waitStatus(/^Re-ran 6 of 6 queries with 0 filter\(s\)/);
  await settled();
  // The expansion brought C back; removing X took its connections, and the attack path between the
  // marked A and X, found again, doesn't draw it (D51).
  assert.ok((await nodeIds()).includes(C) && (await nodeIds()).includes(Y));
  assert.equal(await page.locator("#path-list li.path").count(), 1);
  assert.deepEqual([(await nodeIds()).includes(X), await edgeIds()], [false, [`${A}->${Y}`]]);
  await openFile(page, "v2.json", Object.assign({}, v2, { queries: [...v2.queries, { op: "something new" }] }));
  await waitStatus(/^Opened v2\.json: /);
  await settled();
  assert.deepEqual(await listed("#marked-flow-list li"), [[`${A} → ${X} @ ${told(T1)}`, "tcp 50151 → 445", "Remove", "Note"]]);
  assert.deepEqual(await listed("#filter-list li"), [["SMB", "×"]]);
  await page.click("#filter-list li button");
  await waitStatus(/^Re-ran 6 of 6 queries/);             // a query it doesn't know does nothing
  await settled();
  await clickMap(page);
  await waitStatus(/^10\.9\.0\.2: showing/);

  // Calls back: the attacker was in on B by 12:05 and active on it from then, and X connected to
  // it at 12:11:40. They may control X through that: it stays, drawn as a call back, one step
  // only (X -> C goes). With C marked too, the path goes B, X, C.
  await clearMarks(page, BASE);
  await page.waitForSelector("#compromised-list li", { state: "detached" });      // seen within 5 s
  await page.fill("#ip", X);
  await clickMap(page);
  await waitStatus(/^10\.9\.0\.3: showing top 2 of 2 distinct peer/);
  const FIVE = "2024-05-01T12:05:00.000Z", CALLED = "2024-05-01T12:11:40.000Z";
  await page.fill("#compromised-ip", B);
  await page.fill("#compromised-time", "2024-05-01T12:05:00Z");
  await page.fill("#compromised-since", "2024-05-01T12:05:00Z");
  await page.click("#compromised-form button");
  await page.waitForSelector(`#compromised-list li >> text=${B} @ ${told(FIVE)}, active from ${told(FIVE)}`);
  assert.equal(await page.inputValue("#compromised-since"), "");
  assert.equal(await hiddenNote(), "1 connection(s) hidden by marks");
  assert.deepEqual(await hidden(), [`${X}->${C}`, C]);
  assert.ok((await classes(`${X}->${B}`)).includes("called-back"));
  assert.deepEqual([await style(`${X}->${B}`, "source-arrow-shape"), await style(`${X}->${B}`, "source-arrow-fill"),
                    await style(`${X}->${B}`, "line-style")], ["triangle", "hollow", "dashed"]);
  p = await at(edge(X, B), "edge");
  await page.mouse.click(p.x, p.y, { button: "right" });
  await page.keyboard.press("Escape");
  assert.ok((await page.textContent("#detail-body")).includes(`Suspect because${X} connected to ${B}, compromised by then`));
  await shot("called-back");
  // Leaving "active from" out of the form would take it away: it asks (D37).
  let sinceAsked = null;
  answer((d) => { sinceAsked = d.message(); return d.dismiss(); });
  await page.fill("#compromised-ip", B);
  await page.fill("#compromised-time", "2024-05-01T12:05:00Z");
  await page.click("#compromised-form button");
  assert.equal(sinceAsked, `${B} is marked compromised at ${told(FIVE)}, active from ${told(FIVE)} for everyone. Change it to 2024-05-01T12:05:00Z?`);
  await page.fill("#compromised-ip", C);
  await page.fill("#compromised-time", "2024-05-01T13:00:00Z");
  await page.click("#compromised-form button");
  await page.waitForSelector("#path-list li.path");
  assert.deepEqual(await listed("#path-list li.path"),
                   [[`${B} → ${X} → ${C}`, `${told(CALLED)} → 2024-05-01T12:16:40Z`, `${X} connected to ${B}`]]);
  await settled();
  assert.ok((await classes(`${X}->${B}`)).includes("attack-back") && !(await classes(`${X}->${C}`)).includes("attack-back"));
  assert.deepEqual(await hidden(), []);
  await page.click("#path-list li.path");
  assert.deepEqual(await page.$$eval("#detail-body ol.timeline li", (l) => l.map((x) => [x.querySelector("div").textContent,
    x.querySelector("small").textContent.split(" · ")[0]])), [[`${B} → ${X}`, `${X} connected to ${B}`], [`${X} → ${C}`, "SMB"]]);
  // The ends of the paths fill in the times they go by: from B once active on it, to C by its time.
  await menu(node(B), "Find paths from this host");
  await menu(node(C), "Find paths to this host");
  await waitStatus(/^1 path\(s\) from 10\.9\.0\.4 to 10\.9\.0\.5$/);
  assert.deepEqual([await page.inputValue("#route-src-time"), await page.inputValue("#route-dst-time")],
                   [told(FIVE), "2024-05-01T13:00:00Z"]);
  // An opened map keeps the times, its marks' too, and marks hosts the same way.
  const [timesFile] = await Promise.all([page.waitForEvent("download"), page.click("#session-download")]);
  const times = JSON.parse(await readFile(await timesFile.path(), "utf8"));
  keepMap("times", times);
  assert.deepEqual(times.marks.hosts.map((h) => [h.ip, h.time, h.since]), [[B, FIVE, FIVE], [C, "2024-05-01T13:00:00.000Z", null]]);
  assert.deepEqual(times.edges.filter((e) => e.target === B).map((e) => [e.open_from, e.open_to]), [[CALLED, "2024-05-01T12:11:40.001Z"]]);
  await clearMarks(page, BASE);
  await openFile(page, "times.json", times);
  await waitStatus(/^Opened times\.json: /);
  await settled();
  assert.deepEqual((await listed("#compromised-list li")).map((l) => l[0]),
                   [`${B} @ ${told(FIVE)}, active from ${told(FIVE)}`, `${C} @ 2024-05-01T13:00:00Z`]);
  await page.fill("#compromised-ip", F);
  await page.fill("#compromised-since", "2024-05-01T12:30:00Z");
  await page.click("#compromised-form button");
  await page.waitForSelector(`#compromised-list li >> text=${F} @ time unknown, active from 2024-05-01T12:30:00Z`);
  assert.deepEqual((await shared()).hosts, []);

  await clickMap(page);                                  // the shared marks again: none
  await page.waitForSelector("#compromised-list li", { state: "detached" });
  await settled();

  // Another analyst's mark that comes and goes between two of the page's checks: what was searched
  // meanwhile, with it, is searched again. Here it is there only while the server answers.
  const elsewhere = (method, ip) => page.request[method](`${BASE}/api/compromised`, { headers: { "X-ThreatBridge": "1" }, data: { ip } });
  for (const ip of [A, X]) await elsewhere("post", ip);
  await page.waitForFunction(() => document.querySelectorAll("#compromised-list li").length === 2);
  for (const what of ["paths", "suspect", "joining"]) {
    let brief = true, asked = 0;
    await page.route(`**/api/${what}*`, async (r) => {
      asked += 1;
      if (!brief) return r.continue();
      await elsewhere("post", GONE);
      const response = await r.fetch();
      await elsewhere("delete", GONE);
      await r.fulfill({ response }).catch(() => {});          // the page may have asked anew meanwhile
    });
    await clickMap(page);
    await waitStatus(/^10\.9\.0\.\d: /);
    await settled();
    if (what === "paths") assert.ok((await page.textContent("#path-list")).includes(`Not in the evidence: ${GONE}`));
    brief = false;
    const before = asked;
    assert.ok(before > 0, what);
    for (let i = 0; i < 160 && asked === before; i++) await page.waitForTimeout(50);
    assert.ok(asked > before, `${what}: searched again`);
    await settled();
    await page.unroute(`**/api/${what}*`);
  }
  assert.ok(!(await page.textContent("#path-list")).includes(GONE));
  await clearMarks(page, BASE);
  await page.waitForSelector("#compromised-list li", { state: "detached" });
  await settled();

  // Whose change moves the map (D51). Another analyst's marks bring B and F, on a path from A: nothing on the map
  // moves, nor does the view, wherever it is. What came out of sight is told, and one click away.
  {
    const places = () => cyEval(() => Object.fromEntries(window.threatbridge.cy.nodes().map((n) => [n.id(), n.position()])));
    const view = () => cyEval(() => ({ zoom: window.threatbridge.cy.zoom(), pan: window.threatbridge.cy.pan() }));
    const zoomTo = (ip) => cyEval((i) => { const { cy } = window.threatbridge; cy.zoom({ level: 1.6, position: cy.getElementById(i).position() }); cy.center(cy.getElementById(i)); }, ip);
    const outside = () => cyEval(() => { const { cy } = window.threatbridge; return cy.nodes().not(".mark-hidden").filter((n) => {
      const q = n.renderedPosition(); return q.x < 0 || q.y < 0 || q.x > cy.width() || q.y > cy.height(); }).map((n) => n.id()).sort(); });
    const fitted = () => cyEval(() => {                   // the shown map fills the view, as Fit leaves it
      const { cy } = window.threatbridge, zoom = cy.zoom();
      cy.fit(cy.elements().not(".mark-hidden"), 20);
      return Math.abs(cy.zoom() - zoom) < 0.01;
    });
    const note = async () => ((await page.locator("#unseen").isVisible()) ? page.textContent("#unseen-count") : null);
    const theirs = async (method, ...ips) => {
      for (const ip of ips) await elsewhere(method, ip);
      const { version } = await shared();
      await page.waitForFunction((n) => document.getElementById("compromised-section-count").textContent === n, String((await shared()).marked.length));
      await settled();
      return version;
    };
    await page.fill("#ip", A);
    await page.fill("#ts", "2024-05-01T12:00:00Z");
    await page.selectOption("#direction", "out");
    await page.fill("#window", "1h");
    await clickMap(page);
    await waitStatus(/^10\.9\.0\.2: /);
    await settled();
    assert.deepEqual(await nodeIds(), [A, X, Y]);
    await zoomTo(A);
    const [still, here] = [await places(), await view()];
    await theirs("post", A, F);
    assert.deepEqual(await nodeIds(), [A, X, B, F, Y].sort());
    const after = await places();
    assert.deepEqual([A, X, Y].map((ip) => after[ip]), [A, X, Y].map((ip) => still[ip]));
    assert.deepEqual(await view(), here);
    const gone = (await outside()).filter((ip) => ip === B || ip === F);
    assert.ok(gone.length > 0);
    assert.equal(await note(), `${gone.length} host(s) outside the view`);
    await shot("unseen");
    await page.focus("#unseen-fit");
    await page.keyboard.press("Enter");
    assert.equal(await page.evaluate(() => document.activeElement.id), "cy", "the button goes");
    assert.equal(await note(), null);
    assert.deepEqual(await outside(), []);
    const whole = await view();
    await theirs("delete", A);                             // Y is on no line to F: hidden, and the rest stays
    assert.deepEqual(await hidden(), [`${A}->${Y}`, Y].sort());
    assert.deepEqual([await places(), await view()], [after, whole]);
    await theirs("delete", F);
    assert.deepEqual([await hidden(), await view()], [[], whole]);

    // Nor when what the marks hide is found last, or the names of the hosts that came don't fit in the view.
    for (const when of ["first", "last"]) {
      await cyEval((gone) => {
        const { cy } = window.threatbridge;
        cy.fit(undefined, 5);
        cy.remove(cy.nodes().filter((n) => gone.includes(n.id())));
      }, [B, F]);
      await settled();
      const tight = await view();
      let letGo, found = false;
      const held = new Promise((r) => { letGo = r; });
      await page.route("**/api/suspect", async (route) => { await held; found = true; await route.continue(); });
      await page.route("**/api/machines", async (route) => {
        const r = await route.fetch(), body = await r.json();
        if (when === "first" || found) for (const h of body.hosts) h.names = [{ name: "w".repeat(40), source: "DNS" }];
        await route.fulfill({ response: r, json: body });
      });
      for (const ip of [X, F]) await elsewhere("post", ip);
      await page.waitForSelector("#path-list li.path");
      await page.waitForFunction((ip) => window.threatbridge.cy.getElementById(ip).nonempty(), F);
      letGo();
      await page.waitForFunction(() => window.threatbridge.cy.elements(".mark-hidden").length > 0);
      await settled();
      await page.waitForFunction((ip) => window.threatbridge.cy.getElementById(ip).data("label").startsWith("www"), F);
      assert.deepEqual([await hidden(), await view()], [[`${A}->${Y}`, Y].sort(), tight], when);
      await page.unroute("**/api/suspect");
      await page.unroute("**/api/machines");
      await theirs("delete", X, F);
    }
    // Nor when the searches for this analyst's own mark, before it, failed.
    await cyEval((gone) => {
      const { cy } = window.threatbridge;
      cy.fit(undefined, 5);
      cy.remove(cy.nodes().filter((n) => gone.includes(n.id())));
    }, [B, F]);
    await settled();
    const searches = /\/api\/(paths|suspect)\b/;
    await page.route(searches, (route) => route.fulfill({ status: 400, json: { error: "not now" } }));
    await page.fill("#compromised-ip", X);
    await page.click("#compromised-form button");
    await page.waitForSelector("#path-list >> text=The search stopped early.");
    await settled();
    await page.unroute(searches);
    const before = await view();
    await elsewhere("post", F);
    await page.waitForFunction(() => window.threatbridge.cy.elements(".mark-hidden").length > 0);
    await page.waitForSelector("#path-list li.path");
    await settled();
    assert.deepEqual([await hidden(), await view()], [[`${A}->${Y}`, Y].sort(), before]);
    await theirs("delete", X, F);
    await clickMap(page);
    await waitStatus(/^10\.9\.0\.2: /);
    await theirs("post", A, F);
    await theirs("delete", A, F);
    await cyEval(() => { window.threatbridge.cy.fit(undefined, 20); });

    // This analyst's own mark: a map all in view stays so, and what is left fills it. Zoomed in, the view stays.
    const markOwn = async (ip) => { await page.fill("#compromised-ip", ip); await page.click("#compromised-form button"); await page.waitForSelector(`#compromised-list li >> text=${ip}`); await settled(); };
    await markOwn(F);
    assert.deepEqual(await hidden(), [`${A}->${Y}`, Y].sort());
    assert.ok(await fitted());
    assert.ok((await view()).zoom >= whole.zoom);
    await zoomTo(F);
    const near = await view();
    await accepting(page, /^Unmark /, () => page.click(`#compromised-list li:has-text('${F}') button`));
    await page.waitForFunction(() => document.getElementById("compromised-section-count").textContent === "0");
    await settled();
    assert.deepEqual([await hidden(), await view()], [[], near]);
    assert.ok((await outside()).includes(Y));
    assert.equal(await note(), "1 host(s) outside the view", "Y, which came back; the others were there all along");
    await cyEval((i) => { window.threatbridge.cy.center(window.threatbridge.cy.getElementById(i)); }, Y);
    assert.equal(await note(), null, "in view by hand");

    // A host taken off the map doesn't come back with the attack paths, but does when paths over it are asked for.
    await cyEval(() => window.threatbridge.cy.fit());
    await accepting(page, /^Remove /, () => menu(node(B), "Remove from map"));
    await markOwn(A);
    await markOwn(F);
    await page.waitForSelector("#path-list li.path");
    assert.equal(await page.textContent("#paths-count"), "1");
    // Listed again for another analyst's mark, the entry with the focus keeps it (D33).
    await page.focus("#path-list li.path [role=button]");
    const entry = () => page.evaluate(() => document.activeElement.textContent), had = await entry();
    await theirs("post", Y);
    await page.waitForFunction(() => document.getElementById("paths-count").textContent !== "1");
    assert.equal(await entry(), had);
    await theirs("delete", Y);
    await page.waitForFunction(() => document.getElementById("paths-count").textContent === "1");
    assert.ok(!(await nodeIds()).includes(B));
    assert.deepEqual(await cyEval(() => window.threatbridge.cy.edges(".attack").map((e) => e.id())), [`${A}->${X}`]);
    await page.fill("#route-src", A);
    await page.fill("#route-dst", F);
    await page.click("#route-form button");
    await waitStatus(/^1 path/);
    await settled();
    assert.ok((await nodeIds()).includes(B));
    await page.press("#window", "Enter");
    await page.waitForFunction(() => window.threatbridge.cy.edges(".attack").length === 3);
    await settled();
    await clearMarks(page, BASE);
    await page.waitForSelector("#compromised-list li", { state: "detached" });
    await settled();
  }

  // Clean up for the next test on this server.
  answer((d) => d.accept());
  await page.click("#session-list li:has-text('story') button");
  await waitStatus(/^Deleted the saved map "story"$/);

  assert.deepEqual(errors, [], "browser console errors");
  console.log("Marks and filters UI test passed");
} finally {
  await finish(browser, page, "marks");
}
