// Headless browser test of the list of connections under the map, and of what hosts and connections
// look like (D47), in post-mortem mode: rows in time order, sorting, the host selected, a row and
// its connection on the map, bars and the time under the pointer, the keyboard, the list's size;
// names beside addresses, outside addresses, widths by bytes.
//   python tests/make_case.py DIR
//   TB_MAX_PATHS=11 python -m threatbridge --case DIR --port 5056
//   TB_URL=http://127.0.0.1:5056 node tests/ui_list.mjs [screenshot-dir]
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { accepting, checkpoint, clickMap, finish, keepMap, launch, openFile, inPage } from "./ui_helpers.mjs";

const BASE = process.env.TB_URL || "http://127.0.0.1:5056";
const SHOTS = process.argv[2];
const { browser, page, errors, at, settled } = await launch({ base: BASE, expected: /status of 502/ });

const cyEval = (fn, arg) => inPage(page, fn, arg);
const status = () => page.textContent("#status");
const waitStatus = (re) => page.waitForFunction(
  (src) => new RegExp(src).test(document.getElementById("status").textContent), re.source)
  .catch(async () => { throw new Error(`the status is ${JSON.stringify(await page.textContent("#status"))}, not ${re}`); });
// The map and its list have settled: nothing left to ask or draw.
const listed = async () => {
  await settled();
  await page.waitForFunction(() => !window.threatbridge.listing());
};
const map = async (ip, direction) => {
  await page.fill("#ip", ip);
  await page.selectOption("#direction", direction);
  await clickMap(page);
  await waitStatus(new RegExp(`^${ip.replace(/\./g, "\\.")}: showing`));
  await listed();
};
const edge = (id) => `edge[id = "${id}"]`;
const node = (id) => `node[id = "${id}"]`;
const click = async (selector, kind, how = "click") => {
  const p = await at(selector, kind);
  await page.mouse[how](p.x, p.y);
  await listed();
};
// The rows shown: each cell as read, bars as the stretches of time they are in.
const rows = () => page.$$eval("#strip-rows tr", (l) => l.map((tr) => [...tr.cells].map((td, i) => {
  if (i !== 3) return (td.querySelector(".pair") ? [...td.querySelectorAll(".pair > :not(.sw):not(.unseen)")] : [td])
    .map((x) => x.textContent).filter((t) => t).join(" ");
  const bars = td.querySelector(".bars");
  return bars ? [...bars.getAttribute("d").matchAll(/M([\d.]+) 12v-([\d.]+)/g)].map((m) => [Math.floor(+m[1]), +m[2]]) : td.textContent;
})));
const order = () => page.$$eval("#strip-rows tr", (l) => l.map((tr) => tr.dataset.edge));
const row = (id) => page.locator(`#strip-rows tr[data-edge="${id}"]`);
const note = () => page.textContent("#strip-note");
const selected = () => page.$$eval('#strip-rows tr[aria-selected="true"]', (l) => l.map((tr) => tr.dataset.edge));
const pointed = () => cyEval(() => window.threatbridge.cy.elements(".pointed").map((x) => x.id()).sort());
const focused = () => cyEval(() => document.activeElement.dataset.edge || document.activeElement.id);
const height = (id) => page.$eval(`#${id}`, (x) => x.offsetHeight);
const label = (ip) => cyEval((i) => window.threatbridge.cy.getElementById(i).style("label"), ip);
const allInView = () => cyEval(() => {
  const cy = window.threatbridge.cy, b = cy.elements().renderedBoundingBox();
  return b.x1 >= -1 && b.y1 >= -1 && b.x2 <= cy.width() + 1 && b.y2 <= cy.height() + 1;
});
const shot = (name) => SHOTS && page.screenshot({ path: `${SHOTS}/${name}.png` });

try {
  await page.goto(BASE);
  await page.selectOption("#direction", "in");
  await page.waitForFunction(() => window.threatbridge && document.getElementById("window").value !== "");
  assert.ok(await page.locator("#strip").isHidden(), "no list without a map");

  // 1. A map opens with its list, about five rows high, under it: the map is laid out in what is left.
  await map("10.0.0.9", "in");
  await click(node("10.0.0.5"), "node", "dblclick");
  await page.waitForFunction(() => window.threatbridge.cy.edges().length === 3);
  await cyEval(() => window.threatbridge.cy.$(":selected").unselect());
  await listed();
  assert.deepEqual([await height("strip"), await height("stage")], [150, await height("strip") + await height("cy")]);
  assert.ok(await allInView(), "the map beside its list is in view");
  const visible = await page.$eval("#strip-body", (b) => (b.clientHeight - document.querySelector("#strip-head th").offsetHeight) /
                                                         document.querySelector("#strip-rows tr").offsetHeight);
  assert.ok(visible > 4.5 && visible < 5.5, `${visible} rows high`);
  // By first contact; names beside addresses, or only the address of a host without one.
  const three = await rows();
  assert.deepEqual(three.map((r) => [...r.slice(0, 3), ...r.slice(4)]), [
    ["2024-05-01 12:00:00", "203.0.113.66 → ws-042 10.0.0.5", "TLS 443", "1", "80 B"],
    ["2024-05-01 12:10:00", "ws-042 10.0.0.5 → fs01 10.0.0.9", "SMB 445", "1", "80 B"],
    ["2024-05-01 12:30:00", "updates 10.0.0.77 → fs01 10.0.0.9", "HTTP 80", "1", "80 B"]]);
  // Half an hour in stretches of 30 s, each connection in its own.
  assert.deepEqual(three.map((r) => r[3]), [[[0, 12]], [[20, 12]], [[60, 12]]]);
  assert.deepEqual(await page.$$eval("#strip-axis span", (l) => l.map((x) => x.textContent).slice(0, 2)), ["12:00", "12:10"]);
  assert.deepEqual([await note(), await page.locator("#strip-every").isHidden(), await page.locator("#strip-more").isHidden()], ["3", true, true]);
  assert.equal(await page.locator("#strip-rows .sw.outside:visible").count(), 1);
  await shot("list");

  // 2. Sorted by any column, and back again; what is sorted by is said to a screen reader, too.
  const sort = (by) => page.click(`#strip-head th[data-sort="${by}"] button`);
  const sorts = () => page.$$eval("#strip-head th[aria-sort]", (l) => l.map((x) => [x.dataset.sort, x.getAttribute("aria-sort")]));
  const [first, second, third] = ["203.0.113.66->10.0.0.5", "10.0.0.5->10.0.0.9", "10.0.0.77->10.0.0.9"];
  assert.deepEqual([await order(), await sorts()], [[first, second, third], [["first", "ascending"]]]);
  await sort("first");
  assert.deepEqual([await order(), await sorts()], [[third, second, first], [["first", "descending"]]]);
  await sort("port");
  assert.deepEqual([await order(), await sorts()], [[third, second, first], [["port", "ascending"]]]);
  await sort("pair");
  assert.deepEqual([await order(), await sorts()], [[first, third, second], [["pair", "ascending"]]]);
  // By volume, the most first; one whose bytes nobody knows is last, and drawn thin.
  await cyEval(([a, b]) => {
    const cy = window.threatbridge.cy;
    for (const [id, bytes] of [[a, null], [b, 5309568348]]) cy.getElementById(id).data({ bytes, logBytes: Math.log10((bytes || 0) + 1) });
  }, [first, third]);
  await sort("bytes");
  await listed();
  assert.deepEqual([await order(), await sorts()], [[third, second, first], [["bytes", "descending"]]]);
  assert.deepEqual((await rows()).map((r) => r[5]), ["5.3 GB", "80 B", "—"]);
  const widths = await cyEval((ids) => ids.map((id) => parseFloat(window.threatbridge.cy.getElementById(id).style("width"))), [third, second, first]);
  assert.ok(widths[0] > 7 && widths[1] === 1 && widths[2] === 1, JSON.stringify(widths));
  await sort("flows");
  assert.deepEqual([await order(), await sorts()], [[first, second, third], [["flows", "descending"]]]);   // all alike: by time
  await sort("first");

  // 3. A row pointed at shows its connection and hosts; a click on it is a click on the connection:
  //    selected on the map, its flows listed. A click on the map chooses its row.
  await row(second).hover();
  assert.deepEqual(await pointed(), ["10.0.0.5", second, "10.0.0.9"]);
  await page.mouse.move(700, 10);
  assert.deepEqual(await pointed(), []);
  await row(second).click();
  await waitStatus(/^Threat line through 10\.0\.0\.5 → 10\.0\.0\.9/);
  await listed();
  assert.deepEqual([await selected(), await cyEval(() => window.threatbridge.cy.$(":selected").map((e) => e.id()))], [[second], [second]]);
  await page.waitForFunction(() => document.querySelectorAll("#flows ol.flows li").length === 1);
  assert.equal(await page.textContent("#detail-body dd"), "10.0.0.5");
  // The rows have their connections' colours: the one selected white, the earlier part violet.
  const look = (id) => row(id).evaluate((tr) => [tr.className, getComputedStyle(tr.querySelector(".bars")).fill,
                                                 [...tr.querySelectorAll(".unseen")].map((x) => x.textContent).join("")]);
  assert.deepEqual(await look(second), ["line-selected", "rgb(255, 255, 255)", ""]);
  assert.deepEqual(await look(first), ["up", "rgb(145, 82, 255)", " (outside), threat line: earlier"]);
  assert.deepEqual(await look(third), ["faded", "rgb(154, 167, 189)", ""]);
  await click(edge(third), "edge");
  assert.deepEqual(await selected(), [third]);

  // 4. A host selected on the map limits the list to its connections; one of those selected leaves it
  //    so, another doesn't, nor does the button.
  await click(node("10.0.0.5"));
  assert.deepEqual([await note(), await order()], ["ws-042: 2 of 3", [first, second]]);
  await row(first).click();
  await listed();
  assert.deepEqual([await note(), await selected()], ["ws-042: 2 of 3", [first]]);
  await click(edge(third), "edge");
  assert.deepEqual([await note(), await selected()], ["3", [third]]);
  await click(node("10.0.0.77"));
  assert.deepEqual([await note(), await order()], ["updates: 1 of 3", [third]]);
  await page.focus("#strip-every");
  await page.keyboard.press("Enter");                                         // the button goes: the focus is in the list
  assert.ok((await order()).includes(await focused()));
  assert.deepEqual([await note(), (await order()).length, await page.locator("#strip-every").isHidden()], ["3", 3, true]);
  // Its background: nothing selected, every connection.
  await click(node("10.0.0.77"));
  const box = await page.locator("#cy").boundingBox();
  await page.mouse.click(box.x + 5, box.y + 5);
  await listed();
  assert.deepEqual([await note(), await selected()], ["3", []]);

  // 5. The keyboard: Tab reaches one row, the arrows the others, Enter chooses; its menu key opens the
  //    connection's menu. What has the focus is shown on the map.
  await page.focus('#strip-head th[data-sort="bytes"] button');
  await page.keyboard.press("Tab");
  const start = await focused();
  assert.ok([first, second, third].includes(start), `Tab goes to a row: ${start}`);
  assert.equal(await page.$$eval("#strip-rows tr", (l) => l.filter((tr) => tr.tabIndex === 0).length), 1);
  await page.keyboard.press("Home");
  assert.deepEqual([await focused(), await pointed()], [first, ["10.0.0.5", "203.0.113.66", first].sort()]);
  await page.keyboard.press("ArrowUp");
  assert.equal(await focused(), first);
  await page.keyboard.press("ArrowDown");
  assert.equal(await focused(), second);
  await page.keyboard.press("End");
  assert.equal(await focused(), third);
  await page.keyboard.press("Enter");
  await waitStatus(/^Threat line through 10\.0\.0\.77 → 10\.0\.0\.9/);
  await listed();
  assert.deepEqual([await selected(), await focused()], [[third], third]);     // drawn again, it keeps the focus
  const said = () => page.textContent("#map-chosen");
  assert.equal(await said(), "10.0.0.77 to 10.0.0.9, HTTP, port 80, 1 flow(s), 5.3 GB");
  await page.keyboard.press("Shift+F10");
  assert.equal(await page.textContent("#menu li"), "10.0.0.77 ↔ 10.0.0.9");
  await cyEval(() => window.threatbridge.cy.edges().first().toggleClass("route"));   // the rows are drawn again under it
  await listed();
  await page.keyboard.press("Escape");
  assert.equal(await focused(), third);                                         // back to the row
  await cyEval(() => window.threatbridge.cy.edges().first().toggleClass("route"));
  await listed();
  await row(first).click({ button: "right" });
  assert.equal(await page.textContent("#menu li"), "203.0.113.66 ↔ 10.0.0.5");
  await page.keyboard.press("Escape");

  // 6. Names (D47): an inside host's first part, the address always under it; an outside host's end,
  //    whatever it starts with. Sources in the details; a host is found by its name.
  assert.deepEqual([await label("10.0.0.9"), await label("203.0.113.66")], ["fs01\n10.0.0.9", "203.0.113.66"]);
  const kind = (ip) => cyEval((i) => ["shape", "background-color"].map((p) => window.threatbridge.cy.getElementById(i).style(p)), ip);
  assert.deepEqual([await kind("203.0.113.66"), await kind("10.0.0.5")], [["round-rectangle", "rgb(255,212,71)"], ["ellipse", "rgb(154,167,189)"]]);
  await page.route("**/api/machines", async (route) => {
    const r = await (await route.fetch()).json();
    for (const h of r.hosts) {
      if (h.ip === "203.0.113.66") h.names = [{ name: "login.microsoft.com.evil.example", source: "DNS" }, { name: "x.example", source: "DNS" }];
      if (h.ip === "10.0.0.77") h.names = [{ name: "a-very-long-machine-name-01.corp.example", source: "hosts file" }];
    }
    await route.fulfill({ json: r });
  });
  await page.click("#tidy");
  await click(node("10.0.0.5"), "node", "dblclick");                     // the names are asked for again
  await page.waitForFunction(() => window.threatbridge.cy.getElementById("203.0.113.66").data("label").includes("evil"));
  await listed();
  assert.equal(await label("203.0.113.66"), "…soft.com.evil.example\n203.0.113.66");
  assert.equal(await label("10.0.0.77"), "a-very-long-machine-n…\n10.0.0.77");
  // Each label is drawn whole: as large as its two lines.
  const sizes = await cyEval(() => window.threatbridge.cy.nodes().map((n) => {
    const b = n.boundingBox({ includeNodes: false, includeEdges: false, includeOverlays: false }), lines = n.data("label").split("\n");
    return [n.id(), lines.length, Math.round(b.h), b.w / Math.max(...lines.map((t) => t.length))];
  }));
  for (const [ip, lines, high, wide] of sizes) assert.ok(high >= 12 * lines && wide > 4, `${ip}: ${lines} line(s) ${high} high, ${wide} per letter`);
  await page.fill("#find-host", "LOGIN.micro");
  await page.press("#find-host", "Enter");
  await listed();
  assert.equal(await status(), "Selected 203.0.113.66");
  assert.equal(await said(), "203.0.113.66, login.microsoft.com.evil.example, outside address, 1 connection(s)");
  const details = await page.$$eval("#detail-body dl > *", (l) => l.map((x) => x.textContent));
  assert.deepEqual(details.slice(0, 6), ["Host", "203.0.113.66", "Names", "login.microsoft.com.evil.example (DNS), x.example (DNS)", "Outside address", "yes"]);
  // In the list the end stays readable, too, however narrow its column.
  const end = await page.$eval("#strip-rows .name.end span", (s) => {
    const all = s.getBoundingClientRect(), seen = s.parentElement.getBoundingClientRect();
    return [all.right <= seen.right + 1, s.textContent];
  });
  assert.deepEqual(end, [true, "…soft.com.evil.example"]);
  await shot("list-names");
  await page.unroute("**/api/machines");

  // 7. The bars say how many flows were open, and when; the time under the pointer is told. The 120
  //    flows ten seconds apart, and their label says the same.
  await map("10.0.1.1", "out");
  const [busy] = await rows();
  assert.deepEqual([busy[0], busy[4], busy[5]], ["2024-05-01 12:50:00", "120", "9.6 kB"]);
  assert.equal(busy[3].length, 120);                                       // 20 minutes in stretches of 10 s
  const lane = await page.locator("#strip-rows svg").boundingBox();
  await page.mouse.move(lane.x + lane.width * 0.501, lane.y + 5);
  assert.equal(await page.textContent("#strip-tip"), "2024-05-01 13:00:00 → 13:00:10: 1 flow");
  await page.mouse.move(700, 10);
  assert.ok(await page.locator("#strip-tip").isHidden());
  // Its server fails: told, and asked again with the next change.
  await page.route("**/api/activity", (route) => route.fulfill({ status: 502, json: { error: "the search failed" } }));
  await page.fill("#ip", "10.8.0.5");
  await clickMap(page);
  await waitStatus(/^the search failed$/);
  assert.deepEqual((await rows()).map((r) => [r[1], r[3]]), [["10.8.0.5 → 198.51.100.9", ""]]);
  await page.unroute("**/api/activity");
  await click(edge("10.8.0.5->198.51.100.9"), "edge");
  await page.waitForFunction(() => document.querySelector("#strip-rows .bars"));   // now, or once the threat line is there
  assert.ok((await rows())[0][3].length > 25);

  // 8. Marks narrow a connection, and its bars with it: only its marked and suspect flows. A marked
  //    connection's row is red, and hidden ones have no row.
  await map("10.9.0.2", "out");
  assert.deepEqual((await order()).sort(), ["10.9.0.2->10.9.0.3", "10.9.0.2->10.9.0.7"]);
  assert.equal((await rows())[1][3].length, 2);                            // HTTP, then DNS a minute later
  const sent = [];
  page.on("request", (r) => { if (r.url().endsWith("/api/activity")) sent.push(r.postDataJSON()); });
  await page.route("**/api/suspect*", async (route) => {
    const T = (s) => `2024-05-01T12:${s}.000Z`;
    const real = await (await route.fetch()).json();
    await route.fulfill({ json: { ...real, edges: [
      { source: "10.9.0.2", target: "10.9.0.3", status: "hidden" },
      { source: "10.9.0.2", target: "10.9.0.7", status: "kept", count: 1, first_seen: T("31:40"), last_seen: T("31:40"), open_from: T("31:40"),
        open_to: T("31:40"), bytes: 80, ports: [80], protocols: ["http"], marked: 0, suspect: 1, called_back: false, within: [[T("31:40"), T("31:40")]] }] } });
  });
  await page.fill("#compromised-ip", "10.9.0.2");
  await page.press("#compromised-ip", "Enter");
  await page.waitForFunction(() => document.querySelectorAll("#strip-rows tr").length === 1);
  await listed();
  assert.deepEqual((await rows()).map((r) => [r[1], r[2], r[3].length, r[4], r[5]]), [["10.9.0.2 → 10.9.0.7", "HTTP 80", 1, "1", "80 B"]]);
  assert.deepEqual(sent.at(-1).edges[0].within, [["2024-05-01T12:31:40.000Z", "2024-05-01T12:31:40.000Z"]]);
  await page.unroute("**/api/suspect*");
  await accepting(page, /^Unmark 10\.9\.0\.2 for everyone\?$/, () => page.click("#compromised-list button"));
  await page.waitForFunction(() => document.querySelectorAll("#strip-rows tr").length === 2);

  // 9. More connections than are listed at first: the first 500, and the rest when asked for. Only what
  //    is listed is asked about.
  await page.route("**/api/neighbors?*", async (route) => {
    const r = await (await route.fetch()).json();
    const peers = [...Array(620).keys()].map((i) => {
      const t = `2024-05-01T12:${String(Math.floor(i / 60)).padStart(2, "0")}:${String(i % 60).padStart(2, "0")}.000Z`;
      return { peer: `10.70.${Math.floor(i / 250)}.${(i % 250) + 1}`, count: i + 1, bytes: 1000 * i, ports: [443], protocols: ["ssl"],
               first_seen: t, last_seen: t, open_from: t, open_to: t };
    });
    await route.fulfill({ json: Object.assign(r, { peers, distinct_peers: 620, truncated: false }) });
  });
  await map("10.0.0.9", "in");
  assert.deepEqual([(await order()).length, await note(), await page.textContent("#strip-more")], [500, "620", "Show all 620"]);
  assert.equal(sent.at(-1).edges.length, 500);
  await sort("flows");
  await listed();
  assert.equal((await order())[0], "10.70.2.120->10.0.0.9");
  assert.equal(sent.at(-1).edges[0].source, "10.70.2.120");
  await page.focus("#strip-more");
  await page.keyboard.press("Enter");
  assert.ok((await order()).includes(await focused()));
  await listed();
  assert.deepEqual([(await order()).length, sent.at(-1).edges.length, await page.locator("#strip-more").isHidden()], [620, 620, true]);
  // The connection clicked on the map has its row scrolled to.
  await sort("first");
  await cyEval(() => { const cy = window.threatbridge.cy, e = cy.getElementById("10.70.2.119->10.0.0.9"); e.select(); });
  await listed();
  const inSight = await row("10.70.2.119->10.0.0.9").evaluate((tr) => {
    const a = tr.getBoundingClientRect(), b = document.getElementById("strip-body").getBoundingClientRect();
    return a.top >= b.top && a.bottom <= b.bottom + 1;
  });
  assert.ok(inSight, "scrolled to the row of the connection selected");
  // The picture in the report of a map this large (item 41): at most 4,000 pixels a side, its hosts
  // drawn, and a legend of what is on it.
  await cyEval(() => window.threatbridge.cy.$(":selected").unselect());
  const files = [], take = (d) => files.push(d);
  page.on("download", take);
  await page.click("#report");
  await waitStatus(/^Saved the report: /);
  for (let i = 0; i < 100 && files.length < 3; i++) await page.waitForTimeout(50);
  page.off("download", take);
  const picture = await readFile(await files.find((d) => d.suggestedFilename().endsWith(".png")).path(), "base64");
  const drawn = await cyEval(async (base64) => {
    const map = await createImageBitmap(new Blob([Uint8Array.from(atob(base64), (c) => c.charCodeAt(0))], { type: "image/png" }));
    const canvas = Object.assign(document.createElement("canvas"), { width: map.width, height: map.height }), g = canvas.getContext("2d");
    g.drawImage(map, 0, 0);
    const pixels = g.getImageData(0, 0, map.width, map.height).data;
    // In each third of the picture's height: how many pixels are a host's grey, the IOC host's blue.
    const seen = [0, 1, 2].map(() => ({ host: 0, root: 0 }));
    for (let i = 0; i < pixels.length; i += 4) {
      const third = seen[Math.floor((3 * i) / pixels.length)], colour = `${pixels[i]},${pixels[i + 1]},${pixels[i + 2]}`;
      if (colour === "154,167,189") third.host += 1; else if (colour === "71,164,255") third.root += 1;
    }
    return { width: map.width, height: map.height, seen };
  }, picture);
  assert.ok(Math.max(drawn.width, drawn.height) <= 4000 && Math.max(drawn.width, drawn.height) > 3000, JSON.stringify(drawn));
  assert.ok(drawn.seen.every((t) => t.host > 2000), JSON.stringify(drawn));
  assert.ok(drawn.seen[0].root === 0 && drawn.seen[1].root > 50 && drawn.seen[2].root > 200, `the IOC host, and its legend: ${JSON.stringify(drawn)}`);
  await page.unroute("**/api/neighbors?*");

  // 10. Its size: dragged, by keys, closed; the map gets the rest and stays in view. All of it is
  //     remembered in this browser.
  await map("10.0.0.9", "in");
  const handle = async () => { const b = await page.locator("#strip-size").boundingBox(); return [b.x + 200, b.y + 4]; };
  let [hx, hy] = await handle();
  await page.mouse.move(hx, hy);
  await page.mouse.down();
  await page.mouse.move(hx, hy - 60, { steps: 4 });
  await page.mouse.up();
  await listed();
  assert.equal(await height("strip"), 210);
  assert.equal(await height("cy") + 210, await height("stage"));
  assert.ok(await allInView(), "the map in view after its list grew");
  assert.equal(await page.getAttribute("#strip-size", "aria-valuenow"), "210");
  await page.focus("#strip-size");
  await page.keyboard.press("ArrowDown");
  assert.equal(await height("strip"), 190);
  await page.keyboard.press("Home");
  assert.equal(await height("strip"), 74);
  await page.keyboard.press("End");
  assert.equal(await height("strip"), await height("stage") - 150);
  assert.ok(await allInView(), "and at its largest");
  await page.keyboard.press("Home");
  await page.keyboard.press("ArrowUp");
  // Zoomed in, what is in the middle of the map stays there.
  const middle = () => cyEval(async () => {
    const div = document.getElementById("cy");
    while (window.threatbridge.cy.height() !== div.clientHeight) await new Promise(requestAnimationFrame);
    const e = window.threatbridge.cy.extent(); return [(e.x1 + e.x2) / 2, (e.y1 + e.y2) / 2]; });
  await cyEval(() => { const cy = window.threatbridge.cy; cy.resize(); cy.zoom(cy.maxZoom()); cy.center(cy.getElementById("10.0.0.5")); cy.zoom(1.5); cy.panBy({ x: 40, y: 300 }); });
  const was = await middle();
  await page.click("#strip-toggle");
  const is = await middle();
  assert.ok(Math.hypot(is[0] - was[0], is[1] - was[1]) < 2, `${was} -> ${is}`);
  assert.deepEqual([await page.getAttribute("#strip-toggle", "aria-expanded"), await page.locator("#strip-body").isHidden()], ["false", true]);
  assert.ok(await height("strip") < 30);
  await shot("list-closed");
  // Closed, it asks for nothing.
  const before = sent.length;
  await map("10.0.1.1", "out");
  assert.deepEqual([await note(), sent.length], ["1", before]);
  await map("10.0.0.9", "in");
  await checkpoint(page, "list-first-page");
  await page.goto(`${BASE}/?ip=10.0.0.9&dir=in`);
  await waitStatus(/^10\.0\.0\.9: showing/);
  await listed();
  assert.ok(await page.locator("#strip").isVisible() && await page.locator("#strip-body").isHidden(), "closed, as it was left");
  await page.click("#strip-toggle");
  await listed();
  assert.equal(await height("strip"), 94);
  assert.equal((await rows())[0][3].length, 1);                              // asked for once it is open
  assert.ok(await allInView(), "in view once open again");

  // 11. A connection of a threat line that fits it at two times: only the flows then are counted, listed and drawn, also
  //     once the map is saved and opened. (The line's answer is made up, the flows are the case's: every ten seconds.)
  {
    const at2 = ["2024-05-01T12:50:00.000Z", "2024-05-01T13:09:00.000Z"], twice = "10.0.1.1->10.0.1.2";
    await page.route("**/api/threatline?*", async (route) => {
      const response = await route.fetch(), r = await response.json();
      r.nodes.push(...["10.0.1.1", "10.0.1.2"].map((id) => ({ id, role: "down", time: at2[0], hops: 1 })));
      r.edges.push({ source: "10.0.1.1", target: "10.0.1.2", role: "down", count: 2, bytes: 160, first_seen: at2[0], last_seen: at2[1], open_from: at2[0],
                     open_to: "2024-05-01T13:09:00.001Z", ports: [8443], protocols: [], sensors: [], within: at2.map((t) => [t, t.replace("0Z", "1Z")]) });
      await route.fulfill({ response, json: r });
    });
    await click(edge("10.0.0.5->10.0.0.9"), "edge");
    await waitStatus(/^Threat line through 10\.0\.0\.5 → 10\.0\.0\.9/);
    await page.click("button.add-line");
    await page.waitForFunction((id) => window.threatbridge.cy.getElementById(id).nonempty(), twice);
    await page.unroute("**/api/threatline?*");
    const only = async () => {
      await listed();
      await row(twice).click();
      await listed();
      await page.waitForFunction(() => document.querySelectorAll("#flows ol.flows li").length === 2);
      const cells = (await rows())[(await order()).indexOf(twice)];
      return [cells[4], cells[3].length, await page.$$eval("#flows ol.flows li", (l) => l.map((x) => x.textContent.slice(11, 19)))];
    };
    const drawn = await only();
    assert.deepEqual(drawn, ["2", 2, ["12:50:00", "13:09:00"]]);
    const [kept] = await Promise.all([page.waitForEvent("download"), page.click("#session-download")]);
    const doc = JSON.parse(await readFile(await kept.path(), "utf8"));
    keepMap("list-line", doc);
    assert.deepEqual(doc.edges.filter((e) => e.within).map((e) => [e.source, e.partial, e.within.length]), [["10.0.1.1", true, 2]]);
    await openFile(page, "line.json", doc);
    await waitStatus(/^Opened line\.json/);
    assert.deepEqual(await only(), drawn);
  }

  assert.deepEqual(errors, [], "browser console errors");
  console.log("Connection list UI test passed");
} finally {
  await finish(browser, page, "list");
}
