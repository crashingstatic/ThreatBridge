// Headless browser test of the map's actions in post-mortem mode, beyond ui_case.mjs:
// opening without parameters, errors, slow writes kept in order, left-click expansion, the
// details panel, the layout, the host menu and how menus close, connections without a menu,
// the compromised form, attack paths answered out of order, CIDRs, "Show all" paths, paging a
// connection's flows, time-chained hops, the time range from the URL, a slow request cancelled,
// threat lines, saved maps (shared and as a file), clicks after a resize or scroll, Fit, Clear,
// hosts in rings that can be read, keeping their places as the map grows, and Tidy.
//   python tests/make_case.py DIR
//   TB_MAX_PATHS=11 python -m threatbridge --case DIR --port 5056
//   TB_URL=http://127.0.0.1:5056 node tests/ui_actions.mjs [screenshot-dir]
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { accepting, checkpoint, clearMarks, clickMap, exclude, finish, keepMap, launch, openFile, unexclude, inPage } from "./ui_helpers.mjs";

const BASE = process.env.TB_URL || "http://127.0.0.1:5056";
const SHOTS = process.argv[2];
// The errors this test provokes on purpose (HTTP 400, 409 and 502, an aborted request) are expected.
const { browser, ctx, page, errors, at, answer, unused, settled } = await launch({ base: BASE, expected: /status of (400|409|502)|ERR_FAILED/ });

const cyEval = (fn, arg) => inPage(page, fn, arg);
const ids = () => cyEval(() => window.threatbridge.cy.nodes().map((n) => n.id()).sort());
const node = (ip) => `node[id = "${ip}"]`;
const edge = (a, b) => `edge[id = "${a}->${b}"]`;
const menu = async (selector, item) => {
  const p = await at(selector);
  await page.mouse.click(p.x, p.y, { button: "right" });
  await page.locator("#menu li", { hasText: item }).first().click();
};
const menuItems = () => page.$$eval("#menu li", (l) => l.map((x) => x.textContent));
const menuHidden = () => page.locator("#menu").isHidden();
const status = () => page.textContent("#status");
const statusIs = (cls) => page.$eval("#status", (s, c) => s.classList.contains(c), cls);
const waitStatus = (re) => page.waitForFunction(
  (src) => new RegExp(src).test(document.getElementById("status").textContent), re.source)
  .catch(async () => { throw new Error(`the status is ${JSON.stringify(await page.textContent("#status"))}, not ${re}`); });
const esc = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
const sleep = (ms) => new Promise((done) => setTimeout(done, ms));
const map = async (ip, direction = "in") => {
  await page.fill("#ip", ip);
  await page.selectOption("#direction", direction);
  await clickMap(page);
  await waitStatus(new RegExp(`^${esc(ip)}: showing`));
};
const rows = () => page.$$eval("#detail-body dl > *", (l) => l.map((x) => x.textContent));
const setStatusText = (text) => page.evaluate((t) => { document.getElementById("status").textContent = t; }, text);
const contacts = (ip) => cyEval((i) => ["anchor", "last"].map((k) => window.threatbridge.cy.getElementById(i).data(k)), ip);
const pager = () => page.textContent("#flows .pager span");
const shot = (name) => SHOTS && page.screenshot({ path: `${SHOTS}/${name}.png` });
// What another analyst sees in a list on opening the map: the shared lists are the server's.
const othersSee = async (selector) => {
  const other = await ctx.newPage();
  await other.goto(BASE);
  await other.waitForSelector(selector);
  const seen = await other.$$eval(selector, (l) => l.map((x) => x.firstChild.textContent));
  await other.close();
  return seen;
};
const ROUTE_FIELDS = ["route-src", "route-src-time", "route-dst", "route-dst-time"];
const clearRouteFields = async () => { for (const id of ROUTE_FIELDS) await page.fill(`#${id}`, ""); };

try {
  // Start clean: no hosts marked compromised, entries excluded or maps saved by an earlier
  // test on this server.
  await page.goto(BASE);
  await page.selectOption("#direction", "in");
  await page.evaluate(async () => {
    const headers = { "Content-Type": "application/json", "X-ThreatBridge": "1" };
    const { hosts } = await (await fetch("/api/compromised")).json();
    for (const h of hosts) {
      await fetch("/api/compromised", { method: "DELETE", body: JSON.stringify({ ip: h.ip }), headers });
    }
    const { entries } = await (await fetch("/api/excludes")).json();
    for (const entry of entries) {
      await fetch("/api/excludes", { method: "DELETE", body: JSON.stringify({ entry }), headers });
    }
    const { sessions } = await (await fetch("/api/sessions")).json();
    for (const s of sessions) {
      await fetch("/api/sessions", { method: "DELETE", body: JSON.stringify({ name: s.name }), headers });
    }
  });

  // 1. Opened without parameters: the case summary, an empty map, the paths hint, and the
  //    placeholders of a case (the default anchor and range are those of the data).
  await page.goto(BASE);
  await page.selectOption("#direction", "in");
  await waitStatus(/^Case: \d+ flows between \d+ hosts, 2024-/);
  assert.deepEqual(await ids(), []);
  await page.waitForFunction(() => document.getElementById("sessions-count").textContent === "0");
  assert.deepEqual([await page.innerHTML("#path-list"), await page.innerHTML("#session-list")], ["", ""]);
  assert.equal(await page.getAttribute("#ts", "placeholder"), "blank = end of data");
  await page.selectOption("#direction", "out");
  assert.equal(await page.getAttribute("#ts", "placeholder"), "blank = start of data");
  await page.selectOption("#direction", "in");
  assert.equal(await page.getAttribute("#range-from", "placeholder"), "blank = start of data");
  assert.equal(await page.getAttribute("#range-to", "placeholder"), "blank = end of data");

  // 2. Errors reach the status line, marked as errors.
  await page.fill("#ip", "not-an-ip");
  await clickMap(page);
  await waitStatus(/invalid IP address/);
  assert.equal(await status(), "invalid IP address: 'not-an-ip'");
  assert.ok(await statusIs("error"));
  await exclude(page, "not valid!");
  await waitStatus(/invalid IP, CIDR or domain name/);
  // Adding to the shared list asks first (D37): Cancel adds nothing and keeps what was typed.
  let excludeAsked = null;
  answer((d) => { excludeAsked = d.message(); return d.dismiss(); });
  await page.fill("#exclude-input", "192.0.2.29");
  await page.press("#exclude-input", "Enter");
  assert.equal(excludeAsked, "Add 192.0.2.29 to the shared exclude list? It goes from every analyst's map, and threat " +
                             "lines and paths won't cross it.");
  assert.equal(await page.inputValue("#exclude-input"), "192.0.2.29");
  assert.equal(await page.locator("#exclude-list li").count(), 0);
  await page.fill("#exclude-input", "");

  // 2b. Writes to a shared list go one at a time, and what the analyst types while one is
  // on its way is kept. Another analyst sees the list.
  const sent = [];
  await page.route("**/api/excludes", async (route) => {
    if (route.request().method() !== "POST") return route.continue();
    const { entry } = JSON.parse(route.request().postData());
    sent.push(`> ${entry}`);
    if (entry === "192.0.2.30") await sleep(1000);
    const response = await route.fetch();
    sent.push(`< ${entry}`);
    return route.fulfill({ response });
  });
  await exclude(page, "192.0.2.30");
  await exclude(page, "192.0.2.31");                         // while the first is on its way
  await page.fill("#exclude-input", "192.0.2.32");           // typed, not added yet
  await page.waitForSelector("#exclude-list li >> text=192.0.2.31");
  assert.deepEqual(sent, ["> 192.0.2.30", "< 192.0.2.30", "> 192.0.2.31", "< 192.0.2.31"]);
  assert.deepEqual(await page.$$eval("#exclude-list li span", (s) => s.map((x) => x.textContent)),
                   ["192.0.2.30", "192.0.2.31"]);
  assert.equal(await page.inputValue("#exclude-input"), "192.0.2.32");
  await page.unroute("**/api/excludes");
  assert.deepEqual(await othersSee("#exclude-list li span"), ["192.0.2.30", "192.0.2.31"]);
  for (const entry of ["192.0.2.30", "192.0.2.31"]) await unexclude(page, entry);
  await page.waitForSelector("#exclude-list li", { state: "detached" });
  await page.fill("#exclude-input", "");

  // 3. A click on a host selects it, and changes nothing on the map; a double click expands it in
  //    the selected direction (D46).
  await map("10.0.0.9", "in");
  assert.deepEqual(await ids(), ["10.0.0.5", "10.0.0.77", "10.0.0.9"]);
  const p5 = await at(node("10.0.0.5"));
  const asPlaced = () => cyEval(() => window.threatbridge.cy.nodes().map((n) => [n.id(), n.renderedPosition()]));
  const placed = await asPlaced();
  await page.mouse.click(p5.x, p5.y);
  await page.waitForFunction(() => document.querySelector("#detail-body dd")?.textContent === "10.0.0.5");
  await sleep(400);
  assert.deepEqual(await asPlaced(), placed);
  assert.deepEqual(await cyEval(() => window.threatbridge.cy.$(":selected").map((n) => n.id())), ["10.0.0.5"]);
  await page.mouse.dblclick(p5.x, p5.y);
  await page.waitForFunction(() => window.threatbridge.cy.getElementById("203.0.113.66").nonempty());
  assert.equal(await page.textContent("#detail-body dd"), "10.0.0.5");
  assert.ok(await cyEval(() => window.threatbridge.cy.getElementById("10.0.0.5").data("expandedIn")));
  const border = (ip) => cyEval((id) => {
    const n = window.threatbridge.cy.getElementById(id);
    return `${n.style("border-width")} ${n.style("border-color")}`;
  }, ip);
  assert.equal(await border("10.0.0.5"), "2px rgb(216,222,233)");   // expanded one way
  // Each connection is labelled with its count and destination ports.
  assert.deepEqual(await cyEval(() => window.threatbridge.cy.edges().map((e) => `${e.id()} ${e.data("label")}`).sort()), [
    "10.0.0.5->10.0.0.9 1 · 445", "10.0.0.77->10.0.0.9 1 · 80", "203.0.113.66->10.0.0.5 1 · 443"]);
  // The IOC host between the two that connected to it, and each hop further out.
  const x = (ip) => cyEval((i) => window.threatbridge.cy.getElementById(i).position("x"), ip);
  const across = await Promise.all(["10.0.0.77", "10.0.0.9", "10.0.0.5", "203.0.113.66"].map(x));
  assert.ok(across.every((v, i) => !i || v < across[i - 1]) || across.every((v, i) => !i || v > across[i - 1]), JSON.stringify(across));
  // The details panel: right-click shows a host's without expanding it.
  await page.waitForFunction(() => window.threatbridge.cy.getElementById("10.0.0.5").data("machine"));
  let q = await at(node("10.0.0.5"));
  await page.mouse.click(q.x, q.y, { button: "right" });
  // Up to its machine: an address that changed hands lists its holders after it (ui_case.mjs).
  assert.deepEqual((await rows()).slice(0, 20), ["Host", "10.0.0.5", "Name", "ws-042 (DHCP)", "First contact", "2024-05-01T12:10:00.000Z", "IOC root", "no",
    "Compromised", "no", "Hops from IOC", "1", "Inbound expanded", "yes", "Outbound expanded", "no", "Degree", "2",
    "Machine", "ws-042 (00:11:22:33:44:55)"]);
  await page.keyboard.press("Escape");
  q = await at(node("10.0.0.9"));
  await page.mouse.click(q.x, q.y, { button: "right" });
  assert.deepEqual(await rows(), ["Host", "10.0.0.9", "Name", "fs01.corp.example (DNS)", "Anchor time", "2024-05-01T15:40:00.000Z", "IOC root", "yes",
    "Compromised", "no", "Hops from IOC", "0", "Inbound expanded", "yes", "Outbound expanded", "no", "Degree", "2",
    "Machine", "unknown", "Lease times", "the DHCP server's local time, read as UTC"]);
  await page.keyboard.press("Escape");

  // 3b. Right-clicking a connection of a case shows its details and flows, and no menu (no SOC
  //     pivots for case files) but, when it holds a single flow, marking it compromised. The
  //     flows shown are those of the connection clicked last.
  await page.route("**/api/flows?*", async (route) => {
    if (route.request().url().includes("src=10.0.0.5")) await sleep(1000);
    await route.continue().catch(() => {});
  });
  for (const id of ["10.0.0.5->10.0.0.9", "10.0.0.77->10.0.0.9"]) {
    const e = await at(`edge[id = "${id}"]`, "edge");
    await page.keyboard.press("Escape");                    // the last menu might cover it
    await page.mouse.click(e.x, e.y, { button: "right" });
  }
  assert.deepEqual(await menuItems(), ["10.0.0.77 ↔ 10.0.0.9", "Mark compromised"]);
  await page.keyboard.press("Escape");
  assert.deepEqual(await rows(), ["Source", "10.0.0.77", "Destination", "10.0.0.9",
    "Connections", "1", "Bytes", "80", "Top dst ports", "80", "Protocols", "HTTP", "First seen", "2024-05-01T12:30:00.000Z",
    "Last seen", "2024-05-01T12:30:00.000Z"]);
  await sleep(1300);                                        // the first connection's flows arrive late
  assert.deepEqual(await page.$$eval("#flows ol.flows li", (l) => l.map((x) => x.firstChild.textContent)),
                   ["2024-05-01T12:30:00.000Z"]);
  await page.unroute("**/api/flows?*");

  // 3c. The host menu of a case: no SOC pivot, paths instead. It opens at the pointer, closes
  //     on Escape, on a click elsewhere and on the map's background, stays inside the window,
  //     and the browser's own menu never opens over the map.
  const openMenu = async (ip) => {
    const p = await at(node(ip));
    await page.mouse.click(p.x, p.y, { button: "right" });
    return p;
  };
  await cyEval(() => {                                       // the host near the top, where its menu fits
    const cy = window.threatbridge.cy, p = cy.getElementById("10.0.0.5").renderedPosition();
    cy.panBy({ x: cy.width() / 2 - p.x, y: 40 - p.y });
  });
  const m5 = await openMenu("10.0.0.5");
  assert.deepEqual(await menuItems(), ["10.0.0.5 @ 2024-05-01T12:10:00.000Z",
    "Expand inbound: who connected to it (past)", "Expand outbound: who it connected to (future)",
    "Expand outbound: who it connected to (past)", "Expand inbound: who connected to it (future)", "",
    "Mark compromised at 2024-05-01T12:10:00.000Z", "Mark compromised (time unknown)",
    "Inside hosts that talked to it", "Find paths from this host…", "Find paths to this host…", "Remove from map",
    "Add to shared exclude list"]);
  const box = await page.locator("#menu").boundingBox();
  assert.ok(Math.abs(box.x - m5.x) < 1 && Math.abs(box.y - m5.y) < 1, JSON.stringify([box, m5]));
  await page.keyboard.press("Escape");
  assert.ok(await menuHidden());
  await openMenu("10.0.0.5");
  await page.click("#details h2");                          // elsewhere on the page
  assert.ok(await menuHidden());
  const cyBox = await page.locator("#cy").boundingBox();
  await openMenu("10.0.0.5");
  await page.mouse.click(cyBox.x + 5, cyBox.y + 5);          // the map's background
  assert.ok(await menuHidden());
  await openMenu("10.0.0.5");
  await page.mouse.click(cyBox.x + 5, cyBox.y + 5, { button: "right" });   // the map's own menu instead
  assert.deepEqual(await menuItems(), ["Tidy", "Fit"]);
  await page.keyboard.press("Escape");
  assert.ok(await menuHidden());
  await cyEval(() => {                                       // the host near the bottom-right corner
    const cy = window.threatbridge.cy, p = cy.getElementById("10.0.0.5").renderedPosition();
    cy.panBy({ x: cy.width() - 4 - p.x, y: cy.height() - 8 - p.y });   // the list's edge is over the last 4
  });
  await openMenu("10.0.0.5");
  const corner = await page.locator("#menu").boundingBox();
  const viewport = page.viewportSize();
  assert.ok(corner.x + corner.width <= viewport.width && corner.y + corner.height <= viewport.height,
            JSON.stringify(corner));
  await page.keyboard.press("Escape");
  await cyEval(() => window.threatbridge.cy.fit(undefined, 40));       // back as Fit left it
  assert.equal(await page.evaluate(() => document.getElementById("cy").dispatchEvent(
    new MouseEvent("contextmenu", { bubbles: true, cancelable: true }))), false);

  // 4. The host menu: expand both ways, remove, exclude, mark and unmark.
  await menu(node("10.0.0.9"), "Expand outbound");
  await waitStatus(/^10\.0\.0\.9: it connected to nobody, 2024-05-01T15:40:00\.000Z → 2024-05-02T15:40:00\.000Z; its connections: 2024-05-01T11:40:00\.000Z → 2024-05-01T12:20:00\.001Z$/);
  assert.equal(await border("10.0.0.9"), "3px rgb(255,255,255)");   // both ways
  await menu(node("10.0.0.9"), "Expand inbound");
  await waitStatus(/^10\.0\.0\.9: showing top 2 of 2 distinct peer/);
  // Remove from map asks first, naming the connections that go with the host; Cancel keeps it.
  let removeAsked = null;
  answer((d) => { removeAsked = d.message(); d.dismiss(); });
  await menu(node("10.0.0.77"), "Remove from map");
  assert.equal(removeAsked, "Remove 10.0.0.77 and its 1 connection from the map?");
  assert.ok((await ids()).includes("10.0.0.77"));
  await accepting(page, /^Remove 10\.0\.0\.77 and its \d+ connections? /, () => menu(node("10.0.0.77"), "Remove from map"));
  assert.ok(!(await ids()).includes("10.0.0.77"));
  await menu(node("10.0.0.9"), "Remove from map");                  // the IOC host stays
  assert.ok((await ids()).includes("10.0.0.9"));
  answer((d) => { excludeAsked = d.message(); return d.dismiss(); });
  await menu(node("203.0.113.66"), "Add to shared exclude list");
  assert.ok(excludeAsked.startsWith("Add 203.0.113.66 to the shared exclude list?"), excludeAsked);
  assert.ok((await ids()).includes("203.0.113.66"), "Cancel keeps it on the map");
  await accepting(page, /^Add 203\.0\.113\.66 to the shared exclude list\?/,
                  () => menu(node("203.0.113.66"), "Add to shared exclude list"));
  await page.waitForSelector("#exclude-list li >> text=203.0.113.66");
  await waitStatus(/^Excluded 203\.0\.113\.66 for everyone: 203\.0\.113\.66 left the map$/);
  assert.ok(!(await ids()).includes("203.0.113.66"));
  answer((d) => { excludeAsked = d.message(); return d.dismiss(); });
  await page.click("#exclude-list li:has-text('203.0.113.66') button");
  assert.equal(excludeAsked, "Remove 203.0.113.66 from the shared exclude list, for every analyst?");
  assert.equal(await page.locator("#exclude-list li").count(), 1, "Cancel keeps it");
  await unexclude(page, "203.0.113.66");
  await waitStatus(/^Removed 203\.0\.113\.66 from exclude list$/);
  await page.waitForSelector("#exclude-list li", { state: "detached" });
  await accepting(page, /^Add 10\.0\.0\.9 to the shared exclude list\?/,
                  () => menu(node("10.0.0.9"), "Add to shared exclude list"));       // the IOC host stays on the map
  await page.waitForSelector("#exclude-list li >> text=10.0.0.9");
  assert.ok((await ids()).includes("10.0.0.9"));
  await unexclude(page, "10.0.0.9");
  await page.waitForSelector("#exclude-list li", { state: "detached" });
  await menu(node("10.0.0.5"), "Mark compromised (time unknown)");
  await page.waitForSelector("#compromised-list li >> text=10.0.0.5 @ time unknown");
  let unmarkAsked = null;
  answer((d) => { unmarkAsked = d.message(); return d.dismiss(); });
  await menu(node("10.0.0.5"), "Unmark compromised");
  assert.equal(unmarkAsked, "Unmark 10.0.0.5 for everyone?");
  assert.equal(await page.locator("#compromised-list li").count(), 1, "Cancel keeps the mark");
  await accepting(page, /^Unmark 10\.0\.0\.5 for everyone\?$/, () => menu(node("10.0.0.5"), "Unmark compromised"));
  await page.waitForSelector("#compromised-list li", { state: "detached" });
  await waitStatus(/^0 attack path\(s\) between 0 compromised host\(s\)$/);

  // 5. "Find paths from this host" with no destination yet: asks for one. A compromised
  //    host's time becomes its IOC time.
  await clearRouteFields();
  await menu(node("10.0.0.9"), "Find paths from this host");
  assert.equal(await page.inputValue("#route-src"), "10.0.0.9");
  assert.equal(await status(), "Now enter the host to find paths to (side panel)");
  assert.equal(await page.evaluate(() => document.activeElement.id), "route-dst");
  await menu(node("10.0.0.5"), "Mark compromised at");
  await waitStatus(/^0 attack path\(s\) between 1 compromised host\(s\)$/);
  await clearRouteFields();
  await menu(node("10.0.0.5"), "Find paths to this host");
  assert.equal(await page.inputValue("#route-dst"), "10.0.0.5");
  assert.equal(await page.inputValue("#route-dst-time"), "2024-05-01T12:10:00.000Z");
  assert.equal(await status(), "Now enter the host to find paths from (side panel)");
  await accepting(page, /^Unmark 10\.0\.0\.5 for everyone\?$/, () => menu(node("10.0.0.5"), "Unmark compromised"));
  await page.waitForSelector("#compromised-list li", { state: "detached" });
  await waitStatus(/^0 attack path\(s\) between 0 compromised host\(s\)$/);
  await clearRouteFields();

  // 6. The compromised form, with a time; more paths than the preview; "Show all" to the cap.
  await page.fill("#compromised-ip", "nope");
  await page.click("#compromised-form button");
  await waitStatus(/invalid IP address: 'nope'/);
  await page.fill("#compromised-ip", "10.0.2.1");
  await page.click("#compromised-form button");
  await page.waitForSelector("#compromised-list li >> text=10.0.2.1 @ time unknown");
  await page.fill("#compromised-ip", "10.0.2.2");
  await page.fill("#compromised-time", "2024-05-01T12:00:00Z");      // before any path reaches it
  await page.click("#compromised-form button");
  await page.waitForSelector("#path-list li.hint >> text=No time-consistent path between the marked hosts.");
  await waitStatus(/^0 attack path\(s\) between 2 compromised host\(s\)$/);
  // Marking it again at another time asks first (D37): Cancel keeps the time and the form.
  await page.fill("#compromised-ip", "10.0.2.2");
  await page.fill("#compromised-time", "2024-05-01T13:00:00Z");
  let timeAsked = null;
  answer((d) => { timeAsked = d.message(); return d.dismiss(); });
  await page.click("#compromised-form button");
  assert.equal(timeAsked, "10.0.2.2 is marked compromised at 2024-05-01T12:00:00.000Z for everyone. " +
                          "Change it to 2024-05-01T13:00:00Z?");
  await sleep(200);
  assert.equal(await page.locator("#compromised-list li >> text=10.0.2.2 @ 2024-05-01T12:00:00.000Z").count(), 1);
  assert.equal(await page.inputValue("#compromised-time"), "2024-05-01T13:00:00Z");
  await accepting(page, /^10\.0\.2\.2 is marked compromised at .* Change it to 2024-05-01T13:00:00Z\?$/,
                  () => page.click("#compromised-form button"));
  await page.waitForSelector("#compromised-list li >> text=10.0.2.2 @ 2024-05-01T13:00:00.000Z");
  {
    // The same time typed in other ways is no change, wherever the analyst is: without a zone it is UTC.
    const zone = await page.context().newCDPSession(page);
    await zone.send("Emulation.setTimezoneOverride", { timezoneId: "America/New_York" });
    for (const same of ["2024-05-01T13:00", "2024-05-01 13:00:00", "1714568400", "1714568400000", "2024-05-01T15:00+02:00"]) {
      await page.fill("#compromised-ip", "10.0.2.2");
      await page.fill("#compromised-time", same);
      await page.click("#compromised-form button");
      await waitStatus(new RegExp(`^Marked 10\\.0\\.2\\.2 compromised at ${same.replace("+", "\\+")}$`));
    }
    await zone.send("Emulation.setTimezoneOverride", { timezoneId: "" });
    await zone.detach();
    assert.equal(await page.locator("#compromised-list li >> text=10.0.2.2 @ 2024-05-01T13:00:00.000Z").count(), 1);
  }
  assert.equal(await page.inputValue("#compromised-ip"), "");
  assert.equal(await page.inputValue("#compromised-time"), "");
  await page.waitForSelector("#path-list li.pair button");
  await waitStatus(/^10\+ attack path\(s\) between 2 compromised host\(s\)$/);
  assert.equal(await page.textContent("#path-list li.pair span"), "10.0.2.1 → 10.0.2.2: first 10 paths");
  // Three of each pair at first (D49), the rest on request, and they stay.
  assert.equal(await page.locator("#path-list li.path").count(), 3);
  assert.equal(await page.textContent("#paths-count"), "10+");
  await page.click("#path-list li.more button");
  assert.equal(await page.locator("#path-list li.path").count(), 10);
  assert.equal(await page.locator("#path-list li.more").count(), 0);
  assert.ok(await page.$eval("#path-list li.path:nth-child(5)", (li) => li.firstChild === document.activeElement), "the first of them has the focus");
  assert.ok((await ids()).includes("10.0.2.2") && (await ids()).includes("10.0.2.10"), "paths add their hosts");
  assert.deepEqual(await othersSee("#compromised-list li"),
                   ["10.0.2.1 @ time unknown", "10.0.2.2 @ 2024-05-01T13:00:00.000Z"]);
  // Attack paths answered out of order: an earlier answer that arrives last is ignored.
  const attackDrawn = () => cyEval(() => window.threatbridge.cy.edges(".attack").nonempty());
  let held = null;
  const holding = new Promise((seen) => page.route("**/api/paths?*", (route) => {
    if (held) return route.continue();
    held = route;                                            // answered below, after the next one
    return seen();
  }));
  await page.fill("#ip", "10.0.2.1");
  await page.selectOption("#direction", "out");
  await clickMap(page);                                   // its paths are held back
  await holding;
  await clickMap(page);                                   // its paths are answered
  await page.waitForFunction(() => window.threatbridge.cy.edges(".attack").nonempty());
  await held.fulfill({ json: { pairs: [] } });
  await page.waitForTimeout(300);
  await page.unroute("**/api/paths?*");
  assert.equal(await page.textContent("#path-list li.pair span"), "10.0.2.1 → 10.0.2.2: first 10 paths");
  assert.ok(await attackDrawn());
  // A CIDR applies to the attack paths and to the map at once; the IOC host stays.
  await exclude(page, "10.0.2.0/24");
  await waitStatus(/^Excluded 10\.0\.2\.0\/24 for everyone: (10\.0\.2\.\d+(, | and )){5}8 more left the map$/);
  await page.waitForSelector("#path-list li.hint >> text=No time-consistent path between the marked hosts.");
  assert.deepEqual(await ids(), ["10.0.2.1"]);
  await clickMap(page);
  await waitStatus(/^10\.0\.2\.1: the filters or the exclude list hide the 12 host\(s\) it connected to, 2024-05-01T11:40:00\.000Z → 2024-05-02T11:40:00\.000Z$/);
  assert.deepEqual(await ids(), ["10.0.2.1"], "gone still");
  await unexclude(page, "10.0.2.0/24");
  await page.waitForSelector("#path-list li.pair button");
  await page.click("#path-list li.pair button");
  await page.waitForFunction(() => document.querySelectorAll("#route-list li.path").length === 11);
  assert.equal(await page.inputValue("#route-dst-time"), "2024-05-01T13:00:00.000Z");
  assert.match(await page.textContent("#route-summary"),
    /^First 11 paths from 10\.0\.2\.1 to 10\.0\.2\.2, shortest first\. There are more/);
  assert.ok(await statusIs("warn"));
  await shot("show-all");
  for (const ip of ["10.0.2.1", "10.0.2.2"]) {
    await accepting(page, /^Unmark /, () => page.click(`#compromised-list li:has-text('${ip}') button`));
  }
  await page.waitForSelector("#compromised-list li", { state: "detached" });
  await clearRouteFields();

  // 7. Page through a connection's 120 flows, 12:50 to 13:09:50. A host keeps its first and its
  //    last contact: expanding it looks from the Window before the one to the Window after the
  //    other, and it can be marked at either.
  const [FIRST, LAST] = ["2024-05-01T12:50:00.000Z", "2024-05-01T13:09:50.001Z"];
  await map("10.0.1.2", "in");
  assert.equal(await page.textContent("#route-summary") + await page.textContent("#route-list"), "", "the old map's paths");
  assert.deepEqual(await contacts("10.0.1.1"), [FIRST, LAST]);
  await openMenu("10.0.1.1");
  assert.deepEqual((await menuItems()).filter((x) => x.includes("Z")),
                   [`10.0.1.1 @ ${FIRST} → ${LAST}`, `Mark compromised at ${FIRST}`, `Mark compromised at ${LAST}`]);
  assert.deepEqual((await rows()).slice(2, 6), ["First contact", FIRST, "Last contact", LAST]);
  await page.keyboard.press("Escape");
  await menu(node("10.0.1.1"), "Expand outbound: who it connected to (future)");
  await waitStatus(/^10\.0\.1\.1: showing top 1 of 1 distinct peer\(s\), 2024-05-01T12:50:00\.000Z → 2024-05-02T13:09:50\.001Z$/);
  await menu(node("10.0.1.1"), "Expand inbound: who connected to it (past)");
  await waitStatus(/^10\.0\.1\.1: nobody connected to it, 2024-04-30T12:50:00\.000Z → 2024-05-01T13:09:50\.001Z; it connected to 1 host\(s\)$/);
  await map("10.0.1.2", "in");
  let p = await at(edge("10.0.1.1", "10.0.1.2"), "edge");
  await page.mouse.click(p.x, p.y);
  await page.waitForFunction(() => document.querySelector("#flows .pager span"));
  const buttons = () => page.$$eval("#flows .pager button", (b) => b.map((x) => `${x.textContent}:${x.disabled ? "off" : "on"}`));
  assert.equal(await pager(), "1–50 of 120");
  assert.deepEqual(await buttons(), ["First:off", "Older:off", "Newer:on", "Last:on"]);
  assert.equal(await page.$eval("#flows li", (li) => li.firstChild.textContent), "2024-05-01T12:50:00.000Z");
  const turn = async (label, expect) => {
    await page.click(`#flows .pager button:text("${label}")`);
    await page.waitForFunction((t) => document.querySelector("#flows .pager span").textContent === t, expect);
  };
  await turn("Newer", "51–100 of 120");
  await turn("Last", "101–120 of 120");
  assert.deepEqual(await buttons(), ["First:on", "Older:on", "Newer:off", "Last:off"]);
  assert.equal(await page.$eval("#flows ol", (o) => o.start), 101);
  assert.equal(await page.$$eval("#flows li", (l) => l.at(-1).firstChild.textContent), "2024-05-01T13:09:50.000Z");
  await turn("Older", "51–100 of 120");
  await turn("First", "1–50 of 120");
  await shot("flow-pages");
  // A flow marked, and unmarked, in the middle of the list: the list stays where it was.
  const thirtieth = page.locator("#flows li:nth-child(30) button.mark"), listTop = () => page.$eval("#flows ol", (o) => o.scrollTop);
  await thirtieth.scrollIntoViewIfNeeded();
  const scrolled = await listTop();
  assert.ok(scrolled > 100, `${scrolled}`);
  await thirtieth.click();
  await page.waitForFunction(() => document.querySelector("#flows li:nth-child(30) button.mark").textContent === "Unmark");
  assert.equal(await listTop(), scrolled);
  await accepting(page, /^Unmark the flow /, () => thirtieth.click());
  await page.waitForFunction(() => document.querySelector("#flows li:nth-child(30) button.mark").textContent === "Mark compromised");
  assert.equal(await listTop(), scrolled);
  await settled();
  await turn("Newer", "51–100 of 120");
  assert.equal(await listTop(), 0, "another page from its start");
  await map("10.0.1.1", "out");
  assert.deepEqual(await contacts("10.0.1.2"), [FIRST, LAST]);
  p = await at(edge("10.0.1.1", "10.0.1.2"), "edge");
  await page.mouse.click(p.x, p.y, { button: "right" });
  assert.deepEqual((await rows()).slice(0, 8), ["Source", "10.0.1.1", "Destination", "10.0.1.2", "Connections", "120", "Bytes", "9,600 (9.6 kB)"]);

  // 8. Narrow the range after mapping: the old connection now has no flows in it.
  await page.fill("#range-to", "2024-05-01T12:00:00Z");
  p = await at(edge("10.0.1.1", "10.0.1.2"), "edge");
  await page.mouse.click(p.x, p.y);
  await page.waitForFunction(() => document.querySelector("#flows .pager span")?.textContent === "none in the time range");
  await page.fill("#range-to", "");

  // 8b. A flow's line leaves out what is unknown, and large numbers are grouped.
  await page.route("**/api/flows?*", (route) => route.fulfill({ json: {
    src: "10.0.1.1", dst: "10.0.1.2", start: "2024-05-01T12:50:00.000Z", end: "2024-05-01T13:09:50.000Z",
    offset: 0, total: 100071, flows: [
      { start: "2024-05-01T12:50:00.000Z", proto: "icmp", sport: null, dport: null, duration: null,
        packets: 1234, bytes: 3410, protocols: ["icmp"] },
      { start: "2024-05-01T12:51:00.000Z", proto: null, sport: null, dport: null, duration: 0.5,
        packets: null, bytes: null, protocols: ["smb", "ntlm"] },
      { start: "2024-05-01T12:52:00.000Z", proto: "tcp", sport: 5, dport: 6, duration: 0.000412,
        packets: null, bytes: null, protocols: ["smb"] }] } }));
  p = await at(edge("10.0.1.1", "10.0.1.2"), "edge");
  await page.mouse.click(p.x, p.y, { button: "right" });
  await page.waitForFunction(() => document.querySelector("#flows .pager span")?.textContent === "1–3 of 100,071");
  assert.deepEqual(await page.$$eval("#flows ol.flows li small", (l) => l.map((x) => x.textContent)),
                   ["ICMP · icmp · 1,234 pkts · 3,410 B", "SMB/NTLM · ? · 0.500 s", "SMB · tcp 5 → 6 · 0.000412 s"]);
  await page.unroute("**/api/flows?*");

  // 8c. Hops are time-chained. Going forward, 10.0.0.9's DNS query at 11:40 came before it
  //     was reached at 12:10; going back, 10.0.0.77's connection at 12:30 came after 10.0.0.9
  //     left at 12:20. Neither is shown.
  const expandByDoubleClick = async (ip, re) => {
    const n = await at(node(ip));
    await page.mouse.dblclick(n.x, n.y);
    await waitStatus(re);
  };
  await map("203.0.113.66", "out");
  await expandByDoubleClick("10.0.0.5", /^10\.0\.0\.5: showing top 2 of 2 distinct peer/);
  await expandByDoubleClick("10.0.0.9", /^10\.0\.0\.9: showing/);
  assert.equal(await status(), "10.0.0.9: showing top 1 of 1 distinct peer(s), 2024-05-01T12:10:00.000Z → 2024-05-02T12:10:00.001Z");
  assert.ok(!(await ids()).includes("10.0.0.53"));
  await map("10.0.0.20", "in");
  await expandByDoubleClick("10.0.0.9", /^10\.0\.0\.9: showing/);
  assert.equal(await status(), "10.0.0.9: showing top 1 of 1 distinct peer(s), 2024-04-30T12:20:00.000Z → 2024-05-01T12:20:00.001Z");
  assert.ok(!(await ids()).includes("10.0.0.77"));
  // A window outside the time range says so. The map's settings go into its URL.
  await page.fill("#range-from", "2024-05-01T12:00:00Z");
  await page.fill("#ts", "2024-05-01T11:00:00Z");
  await page.fill("#ip", "10.0.0.9");
  await clickMap(page);
  await waitStatus(/^10\.0\.0\.9: the window is outside the time range$/);
  assert.deepEqual(Object.fromEntries(new URL(page.url()).searchParams), {
    ip: "10.0.0.9", ts: "2024-05-01T11:00:00.000Z", dir: "in", window: "24h", order: "top",
    range_from: "2024-05-01T12:00:00Z"});
  await page.fill("#range-from", "");
  await page.fill("#ts", "");

  // A host another query already reached: 10.0.0.9 connected to 10.0.0.20 at 12:20, then
  // 10.0.0.5's connection shows at 12:15. The earlier one is now its first contact, so expanding
  // it forward leaves nothing out.
  const twenty = (time) => [time, "2024-05-01T12:20:00.001Z"];
  await page.fill("#ts", "2024-05-01T12:17:00Z");
  await map("10.0.0.9", "out");
  await waitStatus(/^10\.0\.0\.9: showing top 1 of 1 distinct peer\(s\), 2024-05-01T12:17:00\.000Z → /);
  assert.deepEqual(await contacts("10.0.0.20"), twenty("2024-05-01T12:20:00.000Z"));
  await menu(node("10.0.0.9"), "Expand inbound: who connected to it (past)");
  await waitStatus(/^10\.0\.0\.9: showing top 1 of 1/);
  await menu(node("10.0.0.5"), "Expand outbound: who it connected to (future)");
  await waitStatus(/^10\.0\.0\.5: showing top 2 of 2/);
  assert.deepEqual(await contacts("10.0.0.20"), twenty("2024-05-01T12:15:00.000Z"));
  await menu(node("10.0.0.20"), "Expand outbound: who it connected to (future)");
  await waitStatus(/^10\.0\.0\.20: it connected to nobody, 2024-05-01T12:15:00\.000Z → 2024-05-02T12:20:00\.001Z; 2 host\(s\) connected to it; its connections: 2024-05-01T11:50:00\.000Z → 2024-05-01T11:50:00\.001Z$/);
  await page.fill("#ts", "");

  // 9. A map link that carries a time range.
  await checkpoint(page, "actions-1");
  await page.goto(`${BASE}/?ip=10.0.1.2&dir=in&range_from=2024-05-01T13:00:00Z`);
  await waitStatus(/^10\.0\.1\.2: showing/);
  assert.equal(await page.inputValue("#range-from"), "2024-05-01T13:00:00Z");
  assert.equal(await cyEval(() => window.threatbridge.cy.getElementById("10.0.1.1->10.0.1.2").data("count")), 60);

  // 10. A server failure while working is shown, not swallowed.
  await page.route("**/api/flows?*", (r) => r.fulfill({ status: 502, contentType: "application/json",
                                                       body: JSON.stringify({ error: "Elasticsearch returned HTTP 503" }) }));
  await page.route("**/api/threatline?*", (r) => r.abort());
  p = await at(edge("10.0.1.1", "10.0.1.2"), "edge");
  await page.mouse.click(p.x, p.y);
  await waitStatus(/Elasticsearch returned HTTP 503|Failed to fetch/);
  assert.ok(await statusIs("error"));
  await page.unroute("**/api/flows?*");
  await page.unroute("**/api/threatline?*");

  // 11. A slow request shows how long it has taken, and Cancel stops it without an error.
  await page.route("**/api/paths?*", async (route) => {
    await sleep(5000);
    route.continue().catch(() => {});                       // cancelled meanwhile
  });
  await page.fill("#route-src", "10.0.2.1");
  await page.fill("#route-dst", "10.0.2.2");
  await page.click("#route-form button");
  await page.waitForFunction(() => !document.getElementById("busy").hidden &&
    /^Working… [1-4] s$/.test(document.getElementById("busy-text").textContent));
  await page.click("#cancel");
  await waitStatus(/^Cancelled$/);
  assert.ok(!(await statusIs("error")));
  await page.waitForFunction(() => document.getElementById("busy").hidden);
  assert.equal(await page.textContent("#route-summary"), "10.0.2.1 to 10.0.2.2: the search stopped early.");
  assert.equal(await page.locator("#route-list li").count(), 0, "not that there is no path");
  await page.unroute("**/api/paths?*");
  await clearRouteFields();

  // 11a. The attack paths (D43). Marks made in quick succession are searched once.
  await page.fill("#range-from", "");                          // set from the URL in step 9
  const searches = [];
  const search = (r) => { if (/\/api\/paths\?/.test(r.url())) searches.push(r); };
  page.on("request", search);
  await cyEval(() => {                                         // by the page itself: quicker than this test's own clicks
    for (const ip of ["10.0.2.1", "10.0.2.2"]) {
      document.getElementById("compromised-ip").value = ip;
      document.getElementById("compromised-form").requestSubmit();
    }
  });
  await page.waitForFunction(() => document.querySelectorAll("#compromised-list li").length === 2);
  await settled();
  assert.equal(searches.length, 1, "two marks, one search");
  await waitStatus(/^10\+ attack path\(s\) between 2 compromised host\(s\)$/);
  const pathsBefore = await page.$$eval("#path-list li", (l) => l.length);
  const says = (text) => page.waitForFunction((t) => document.getElementById("path-list").textContent === t, text);
  // A slow one takes the old list and the red lines away; a newer one takes its place, and ends it.
  await page.route("**/api/paths?*", () => {}, { times: 1 });
  await page.press("#window", "Enter");
  await says("Searching…");
  assert.ok(!(await attackDrawn()), "no paths of a search before");
  const ended = page.waitForEvent("requestfailed", (r) => r === searches[1]);
  await page.press("#window", "Enter");
  await ended;
  await settled();
  assert.equal(await page.$$eval("#path-list li", (l) => l.length), pathsBefore);
  assert.ok(await attackDrawn() && !(await statusIs("error")));
  // Cancelled, it says so, not that there is no path.
  await page.route("**/api/paths?*", () => {}, { times: 1 });
  await page.press("#window", "Enter");
  await page.waitForFunction(() => !document.getElementById("busy").hidden);
  await page.click("#cancel");
  await says("The search stopped early. Search again");
  assert.equal(await page.textContent("#paths-count"), "", "no count of what wasn't searched");
  await waitStatus(/^Cancelled$/);
  await page.click("#path-list button");
  await settled();
  assert.equal(await page.$$eval("#path-list li", (l) => l.length), pathsBefore);
  // One that would take very long says how long first (D37), and goes on only when asked to.
  await page.route("**/api/paths?*", (r) => r.fulfill({ status: 409, json: { error: "too long", seconds: 1500 } }), { times: 1 });
  await page.press("#window", "Enter");
  await says("The search would take about 25 min. Search anyway");
  await waitStatus(/^Attack paths not searched: that would take about 25 min$/);
  await page.locator("#paths").scrollIntoViewIfNeeded();
  await shot("long-search");
  assert.ok(!searches.at(-1).url().includes("go_on") && !(await statusIs("error")));
  await page.click("#path-list button");
  await settled();
  assert.ok(searches.at(-1).url().includes("go_on=true"));
  assert.equal(await page.$$eval("#path-list li", (l) => l.length), pathsBefore);
  page.off("request", search);
  // Ten paths are listed and drawn; the connections of the others are between the two marked hosts
  // just the same, and dark red (D45).
  await page.fill("#ip", "10.0.2.1");
  await page.selectOption("#direction", "out");
  await clickMap(page);
  await settled();
  await menu(node("10.0.2.2"), "Expand inbound: who connected to it (future)");
  await page.waitForFunction(() => window.threatbridge.cy.edges().length === 24);
  await settled();
  const look = (id) => cyEval((i) => {
    const e = window.threatbridge.cy.getElementById(i);
    return [e.hasClass("attack"), e.hasClass("joining"), e.style("line-color"), e.style("line-style")];
  }, id);
  assert.deepEqual(await look("10.0.2.1->10.0.2.10"), [true, true, "rgb(255,127,87)", "dashed"]);
  assert.deepEqual(await look("10.0.2.1->10.0.2.20"), [false, true, "rgb(212,42,42)", "dashed"]);
  assert.deepEqual(await look("10.0.2.20->10.0.2.2"), [false, true, "rgb(212,42,42)", "dashed"]);
  await shot("between-marked");
  const between = await at(edge("10.0.2.1", "10.0.2.21"), "edge");
  await page.mouse.click(between.x, between.y);
  await page.waitForFunction(() => document.getElementById("detail-body").textContent
    .includes("Suspect becauseon a path between compromised hosts"));
  // That search cancelled, none is red, and the status line says why.
  await page.route("**/api/joining*", () => {}, { times: 1 });
  await page.press("#window", "Enter");
  await page.waitForFunction(() => window.threatbridge.cy.edges(".joining").empty());
  await page.click("#cancel");
  await page.waitForFunction(() => document.getElementById("hidden-note").textContent
    .endsWith("The search for paths between compromised hosts stopped early: none is red."));
  await page.press("#window", "Enter");
  await settled();
  assert.ok((await look("10.0.2.20->10.0.2.2"))[1]);
  for (const ip of ["10.0.2.1", "10.0.2.2"]) {
    await accepting(page, new RegExp(`^Unmark ${esc(ip)}`), () => page.click(`#compromised-list li:has-text('${ip} ') button`));
    await page.waitForSelector(`#compromised-list li:has-text('${ip} ')`, { state: "detached" });
  }
  await settled();

  // 11c. A connection drawn never shrinks (D46). 10.0.1.1 -> 10.0.1.2 made 120 flows from 12:50 to
  //      13:09:50, one every 10 s. Asked for again in a narrower time, it stays as it was; in a time
  //      that overlaps, it is asked for over both.
  const flowsDrawn = () => cyEval(() => {
    const e = window.threatbridge.cy.getElementById("10.0.1.1->10.0.1.2");
    return [e.data("count"), e.data("first_seen"), e.data("last_seen")];
  });
  const ALL_120 = [120, "2024-05-01T12:50:00.000Z", "2024-05-01T13:09:50.000Z"];
  await map("10.0.1.2", "in");
  assert.deepEqual(await flowsDrawn(), ALL_120);
  await page.fill("#range-from", "2024-05-01T13:05:00Z");
  await menu(node("10.0.1.1"), "Expand outbound: who it connected to (past)");
  await waitStatus(/^10\.0\.1\.1: showing top 1 of 1 distinct peer/);
  await settled();
  assert.deepEqual(await flowsDrawn(), ALL_120);
  await page.fill("#range-from", "");
  await page.fill("#range-to", "2024-05-01T12:59:59Z");
  await map("10.0.1.2", "in");
  assert.deepEqual(await flowsDrawn(), [60, "2024-05-01T12:50:00.000Z", "2024-05-01T12:59:50.000Z"]);
  await page.fill("#range-to", "");
  await page.fill("#range-from", "2024-05-01T12:55:00Z");
  await menu(node("10.0.1.1"), "Expand outbound: who it connected to (future)");
  await page.waitForFunction(() => window.threatbridge.cy.getElementById("10.0.1.1->10.0.1.2").data("count") === 120);
  assert.deepEqual(await flowsDrawn(), ALL_120);
  await page.fill("#range-from", "");

  // 11d. A map gives way to another only once every answer for that one is there (D46): an error or
  //      Cancel leaves the map and the filters as they were.
  await map("10.0.0.9", "in");
  const shape = () => cyEval(() => window.threatbridge.cy.elements().map((x) => [x.id(), x.isNode() ? x.position() : x.data("count")]));
  const listedFilters = () => page.$$eval("#filter-list li span", (l) => l.map((x) => x.textContent));
  const was = await shape();
  const heldBack = [];                                            // the answers held back
  const holdBack = (url, times) => page.route(url, (route) => new Promise((go) => { heldBack.push(go); })
    .then(() => route.continue()).catch(() => {}), { times });
  for (const [name, change] of [["a filter", async () => { await page.fill("#filter", "SMB"); await page.press("#filter", "Enter"); }],
                                ["a new map", async () => { await page.fill("#ip", "10.0.1.2"); await clickMap(page); }]]) {
    await page.route("**/api/neighbors?*", (route) => route.fulfill({ status: 502, json: { error: "out of memory" } }), { times: 1 });
    await change();
    await waitStatus(/^out of memory$/);
    assert.ok(await statusIs("error"), name);
    assert.deepEqual(await shape(), was, name);
    assert.deepEqual(await listedFilters(), [], name);
    await holdBack("**/api/neighbors?*", 1);
    await change();
    await page.waitForSelector("#cancel", { state: "visible" });
    assert.deepEqual(await shape(), was, name);
    await page.click("#cancel");
    await waitStatus(/^Cancelled$/);
    heldBack.splice(0).forEach((go) => go());
    assert.deepEqual(await shape(), was, name);
    assert.deepEqual(await listedFilters(), [], name);
  }
  assert.equal(await page.inputValue("#filter"), "SMB");      // still there to try again
  // An expansion that failed isn't one of the map's queries.
  await page.route("**/api/neighbors?*", (route) => route.fulfill({ status: 502, json: { error: "out of memory" } }), { times: 1 });
  await menu(node("10.0.0.5"), "Expand inbound: who connected to it (past)");
  await waitStatus(/^out of memory$/);
  await page.press("#filter", "Enter");
  await waitStatus(/^Re-ran 1 of 1 query with 1 filter\(s\)/);
  await page.click("#filter-list li button");
  await waitStatus(/^Re-ran 1 of 1 query with 0 filter\(s\)/);
  await page.fill("#filter", "SMB");

  // 11e. An answer that comes once another map is shown isn't drawn on it, and doesn't say so.
  await holdBack("**/api/neighbors?*", 1);
  await menu(node("10.0.0.5"), "Expand inbound: who connected to it (past)");
  while (!heldBack.length) await sleep(20);
  const givenUp = page.waitForEvent("requestfailed", { predicate: (r) => r.url().includes("ip=10.0.0.5"), timeout: 5000 });
  await map("10.0.1.2", "in");
  await givenUp;                                  // so the server stops working on it, too
  heldBack.splice(0).forEach((go) => go());
  await sleep(300);
  assert.deepEqual(await ids(), ["10.0.1.1", "10.0.1.2"]);
  assert.match(await status(), /^10\.0\.1\.2: showing/);
  // One asked for while the map is made again with a filter is on the map that comes.
  await map("10.0.0.9", "in");
  const five = await at(node("10.0.0.5"));
  await holdBack("**/api/neighbors?*", 1);
  await page.press("#filter", "Enter");
  while (!heldBack.length) await sleep(20);
  await page.mouse.dblclick(five.x, five.y);
  await waitStatus(/^10\.0\.0\.5: showing/);
  // So are two filters added one right after the other.
  await page.fill("#filter", "sport 50001");
  await page.press("#filter", "Enter");
  await waitStatus(/^Re-ran 2 of 2 queries with 2 filter\(s\): 2 host\(s\), 1 connection\(s\)$/);
  heldBack.splice(0).forEach((go) => go());
  assert.deepEqual(await listedFilters(), ["SMB", "sport == 50001"]);
  assert.equal(await page.inputValue("#filter"), "");
  assert.deepEqual(await ids(), ["10.0.0.5", "10.0.0.9"]);
  // A new map asked for before a filter is through has both.
  await holdBack("**/api/resolve?*", 1);
  await page.fill("#ip", "10.0.0.5");
  await page.selectOption("#direction", "out");
  await clickMap(page);
  while (!heldBack.length) await sleep(20);
  await page.click("#filter-list li:has-text('sport ==') button");
  await waitStatus(/^10\.0\.0\.5: showing top 1 of 1 distinct peer/);
  heldBack.splice(0).forEach((go) => go());
  assert.deepEqual(await listedFilters(), ["SMB"]);
  assert.deepEqual(await cyEval(() => window.threatbridge.cy.nodes("[?root]").map((n) => n.id())), ["10.0.0.5"]);
  await page.click("#filter-list li button");
  await waitStatus(/^Re-ran 1 of 1 query with 0 filter\(s\)/);

  // 11b. A threat line follows the Window and the time range, and says when it was cut short.
  await map("10.0.0.9", "in");
  const lineSays = async (text) => {
    const e = await at(edge("10.0.0.5", "10.0.0.9"), "edge");
    await page.mouse.click(e.x, e.y);
    await waitStatus(new RegExp(`^${esc(text)}$`));
  };
  await page.fill("#window", "5m");
  await lineSays("Threat line through 10.0.0.5 → 10.0.0.9: 0 earlier host(s) (violet), 0 later host(s) (teal); " +
                 "≤ 6 hops, ≤ 5m at a host nobody marked.");
  await page.fill("#window", "24h");
  await page.fill("#range-from", "2024-05-01T12:05:00Z");
  await lineSays("Threat line through 10.0.0.5 → 10.0.0.9: 0 earlier host(s) (violet), 1 later host(s) (teal), " +
                 "1 of them not on the map; ≤ 6 hops, ≤ 24h at a host nobody marked.");
  await page.fill("#range-from", "");
  const T5 = "2024-05-01T12:10:00.000Z";
  await page.route("**/api/threatline?*", (route) => route.fulfill({ json: { a: "10.0.0.5", b: "10.0.0.9", truncated: true,
    nodes: [{ id: "10.0.0.5", role: "selected", time: T5, hops: 0 }, { id: "10.0.0.9", role: "selected", time: T5, hops: 0 },
            { id: "192.0.2.50", role: "both", time: T5, hops: 1 }],
    edges: [{ source: "192.0.2.50", target: "10.0.0.5", role: "up", count: 1, first_seen: T5, last_seen: T5, ports: [22],
              protocols: ["ssh"] },
            { source: "10.0.0.9", target: "192.0.2.50", role: "down", count: 1, first_seen: T5, last_seen: T5, ports: [22],
              protocols: ["ssh"] }] } }));
  await lineSays("Threat line through 10.0.0.5 → 10.0.0.9: 1 earlier host(s) (violet), 1 later host(s) (teal), " +
                 "1 of them not on the map; ≤ 6 hops, ≤ 24h at a host nobody marked. " +
                 "WARNING: stopped at the host limit; the line is incomplete.");
  assert.ok(await statusIs("warn"));
  assert.equal(await page.textContent("#line-timeline button.add-line"), "Add 1 host and 2 connections to the map");
  await map("10.0.0.9", "in");                     // offered only while the map it was drawn on is shown
  assert.equal(await page.locator("button.add-line").count(), 0);
  p = await at(edge("10.0.0.5", "10.0.0.9"), "edge");
  await page.mouse.click(p.x, p.y);
  await page.click("#line-timeline button.add-line");
  assert.deepEqual((await cyEval(() => window.threatbridge.cy.getElementById("192.0.2.50").classes())).sort(), ["down", "up"]);
  await page.unroute("**/api/threatline?*");

  // 12. Save the map for everyone, change it, and open it again as it was: hosts and their
  //     positions, connections, highlights, the view and the toolbar.
  await map("10.0.0.9", "in");
  p = await at(edge("10.0.0.5", "10.0.0.9"), "edge");
  await page.mouse.click(p.x, p.y);
  await waitStatus(/^Threat line/);
  await page.click("#line-timeline button.add-line");
  await settled();
  const elements = () => cyEval(() => window.threatbridge.cy.elements().map((e) => [
    e.id(), e.isNode() ? e.position() : [e.data("count"), e.data("ports"), e.data("first_seen"), e.data("protocols")],
    e.data("anchor") ?? null, e.data("root") ?? null, e.classes().sort()]).sort());
  const settings = () => page.evaluate(() => ["ip", "ts", "direction", "window", "range-from", "range-to", "order",
    "limit", "route-src", "route-src-time", "route-dst", "route-dst-time"].map((id) => document.getElementById(id).value));
  const view = () => cyEval(() => [window.threatbridge.cy.zoom(), window.threatbridge.cy.pan()]);
  await page.selectOption("#order", "bottom");
  await page.fill("#limit", "7");
  await page.fill("#range-to", "2030-01-01T00:00:00Z");
  await page.fill("#route-src", "203.0.113.66");
  await page.fill("#route-dst", "10.0.0.20");
  await cyEval(() => { window.threatbridge.cy.zoom(1.25); window.threatbridge.cy.pan({ x: 30, y: 40 }); });
  const before = await elements(), savedSettings = await settings(), savedView = await view();
  assert.ok(before.some(([, , , , classes]) => classes.includes("faded")), "the threat line is highlighted");
  await page.fill("#session-name", "incident 42");
  await page.click("#session-form button");
  await waitStatus(/^Saved the map "incident 42" for everyone$/);
  await page.waitForSelector("#session-list .session >> text=incident 42");
  assert.match(await page.textContent("#session-list li small"), /^saved \d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$/);
  // The same name again asks first: Cancel keeps the saved one, OK replaces it.
  let replaceAsked = null;
  answer((d) => { replaceAsked = d.message(); return d.dismiss(); });
  await page.click("#session-form button");
  await waitStatus(/^a map called 'incident 42' is already saved$/);
  assert.match(replaceAsked, /^Replace the saved map "incident 42", saved 20\d\d-[\d:.T-]+Z\?$/);
  assert.ok(await statusIs("error"));
  await accepting(page, /^Replace the saved map "incident 42", saved [\d:.TZ-]+\?$/, () => page.click("#session-form button"));
  await waitStatus(/^Replaced the map "incident 42" for everyone$/);
  assert.equal(await page.locator("#session-list li").count(), 1);
  assert.deepEqual(await othersSee("#session-list .session"), ["incident 42"]);
  // Clear resets the protocol preview, and only that: the map and its protocols stay (D18).
  const options = await page.$$eval("#protocol option", (l) => l.length);
  await page.selectOption("#protocol", await page.$eval("#protocol option:nth-child(2)", (o) => o.value));
  await page.click("#clear");
  assert.equal(await page.inputValue("#protocol"), "");
  assert.equal(await page.$$eval("#protocol option", (l) => l.length), options);
  assert.equal(await cyEval(() => window.threatbridge.cy.$(".proto-hit, .proto-dim").length), 0);
  assert.deepEqual(await elements(), before);
  await page.fill("#window", "1h");
  await page.selectOption("#order", "top");
  await page.fill("#limit", "50");
  await page.fill("#range-to", "");
  await clearRouteFields();
  await page.focus("#session-list .session >> text=incident 42");      // from the keyboard (D33)
  await accepting(page, /^Discard this map \(\d+ hosts?\) and open "incident 42"\?$/,
                  () => page.keyboard.press("Enter"));
  await waitStatus(/^Opened "incident 42" \(saved .*\): \d+ host\(s\), \d+ connection\(s\)$/);
  await settled();
  assert.deepEqual(await elements(), before);
  assert.deepEqual(await settings(), savedSettings);
  assert.deepEqual(await view(), savedView);
  assert.match(page.url(), /ip=10\.0\.0\.9/);
  await shot("saved-map");

  // ... and as a file, to keep or pass on.
  const [mapFile] = await Promise.all([page.waitForEvent("download"), page.click("#session-download")]);
  assert.equal(mapFile.suggestedFilename(), "threatbridge-incident_42.json");
  const doc = JSON.parse(await readFile(await mapFile.path(), "utf8"));
  keepMap("incident-42", doc);
  assert.equal(doc.version, 2);
  assert.deepEqual([doc.filters, doc.marks], [[], { hosts: [], flows: [] }]);
  assert.deepEqual(doc.queries.map((q) => q.op), ["root", "threatline"]);
  // Connections a threat line added may have had more flows in that time than the line's (D46).
  assert.deepEqual(doc.edges.filter((e) => e.partial).map((e) => [e.source, e.target]).sort(),
                   [["10.0.0.9", "10.0.0.20"], ["203.0.113.66", "10.0.0.5"]]);
  await openFile(page, "incident.json", doc);
  await waitStatus(/^Opened incident\.json: /);
  await settled();
  assert.deepEqual(await elements(), before);
  await openFile(page, "notes.json", "not a map");
  await waitStatus(/^notes\.json is not a ThreatBridge map$/);
  await openFile(page, "v3.json", Object.assign({}, doc, { version: 3 }));
  await waitStatus(/^v3\.json is not a ThreatBridge map$/);
  assert.deepEqual(await elements(), before, "a refused file leaves the map alone");
  const noView = Object.assign({}, doc);
  delete noView.view;                                          // no view saved: fit the map
  await openFile(page, "no-view.json", noView);
  await waitStatus(/^Opened no-view\.json: /);
  await settled();
  // Only what a map holds is taken from a file: hosts need a name, connections two known ends.
  // A host saved without a place goes next to the host it is connected to (D29): below it.
  await openFile(page, "odd.json", { version: 1,
    nodes: [{ id: "10.0.0.1", position: { x: 1, y: 2 } }, { id: "10.0.0.1" }, { id: "" }, { id: 5 }, { position: "x" },
            { id: "10.0.0.2", position: "here" }],
    edges: [{ source: "10.0.0.1", target: "10.0.0.2", count: "many", ports: ["x", 80], direction: "sideways",
              protocols: ["quic", 7, "x".repeat(41), ""] },
            { source: "10.0.0.1", target: "nowhere" }, { source: 1, target: 2 }] });
  await waitStatus(/^Opened odd\.json: 2 host\(s\), 1 connection\(s\)$/);
  await settled();
  assert.deepEqual(await cyEval(() => {
    const cy = window.threatbridge.cy, e = cy.edges()[0];
    return [e.id(), e.data("count"), e.data("ports"), e.data("direction"), e.data("label"), e.data("protocols"),
            cy.getElementById("10.0.0.1").position(), cy.getElementById("10.0.0.2").position()];
  }), ["10.0.0.1->10.0.0.2", 0, [80], "out", "0 · 80", ["quic"], { x: 1, y: 2 }, { x: 1, y: 112 }]);
  // A place or a view further out than any map reaches is none: finding room beside such a host froze the page.
  const distant = { version: 1, view: { zoom: 1, pan: { x: 0, y: -1000001 } }, edges: [{ source: "10.0.0.1", target: "10.0.0.2", count: 1 },
                                                                                  { source: "10.0.0.3", target: "10.0.0.4", count: 1 }],
                nodes: [{ id: "10.0.0.1", position: { x: 1e300, y: 0 } }, { id: "10.0.0.2" }, { id: "10.0.0.3", position: { x: 1000, y: -1000000 } },
                        { id: "10.0.0.4", position: { x: 0, y: 1000000.5 } }] };
  await openFile(page, "far.json", distant);
  await waitStatus(/^Opened far\.json: 4 host\(s\), 2 connection\(s\)$/);
  await settled();
  assert.deepEqual(await cyEval(() => {
    const cy = window.threatbridge.cy, at = (i) => cy.getElementById(`10.0.0.${i}`).position(), near = (a, b) => Math.hypot(a.x - b.x, a.y - b.y) < 1000;
    return [at(3), near(at(1), at(2)), near(at(3), at(4)), cy.nodes().every((n) => Math.abs(n.position("x")) < 2e6), cy.pan("y") !== -1000001];
  }), [{ x: 1000, y: -1000000 }, true, true, true, true]);
  await openFile(page, "odd.json", { version: 1, nodes: [{ id: "10.0.0.1" }, { id: "10.0.0.2" }],
                                     edges: [{ source: "10.0.0.1", target: "10.0.0.2", protocols: ["quic"] }] });
  await waitStatus(/^Opened odd\.json: 2 host/);
  await settled();
  // A protocol ThreatBridge has no name for is shown as it came, in capitals.
  await page.waitForFunction(() => document.querySelector("#protocol option:nth-child(2)")?.value === "quic");
  assert.equal(await page.textContent("#protocol option:nth-child(2)"), "QUIC");
  // Without a name, the file is named after the IOC host, or "map" for an empty map.
  await openFile(page, "incident.json", doc);
  await waitStatus(/^Opened incident\.json: /);
  await settled();
  await page.fill("#session-name", "");
  let [named] = await Promise.all([page.waitForEvent("download"), page.click("#session-download")]);
  assert.equal(named.suggestedFilename(), "threatbridge-10.0.0.9.json");
  await checkpoint(page, "actions-2");
  await page.goto(BASE);                                     // a page with no map yet
  await page.selectOption("#direction", "in");
  await page.waitForFunction(() => document.querySelector("#session-list li"));
  [named] = await Promise.all([page.waitForEvent("download"), page.click("#session-download")]);
  assert.equal(named.suggestedFilename(), "threatbridge-map.json");
  // An opened map shows its own marks, and marking changes only them (D19): the shared list
  // stays as it was, and the attack paths come from the map's marks.
  await openFile(page, "incident.json", doc, { asks: false });              // no map to discard
  await waitStatus(/^Opened incident\.json: /);
  await settled();
  assert.equal(await page.textContent("#local-marks-name"), "incident.json");
  assert.ok(await page.locator("#local-marks").isVisible());
  await page.fill("#compromised-ip", "203.0.113.66");
  await page.click("#compromised-form button");
  await page.fill("#compromised-ip", "10.0.0.20");
  await page.fill("#compromised-time", "2024-05-01T12:20:00Z");
  await page.click("#compromised-form button");
  await page.waitForFunction(() => window.threatbridge.cy.edges(".attack").nonempty());
  assert.deepEqual((await (await page.request.get(`${BASE}/api/compromised`)).json()).hosts, []);
  const [withPaths] = await Promise.all([page.waitForEvent("download"), page.click("#session-download")]);
  const pathsDoc = JSON.parse(await readFile(await withPaths.path(), "utf8"));
  keepMap("with-paths", pathsDoc);
  assert.ok(pathsDoc.edges.some((e) => e.classes.includes("attack")));
  assert.deepEqual(pathsDoc.marks.hosts.map((h) => [h.ip, h.time]),
                   [["203.0.113.66", null], ["10.0.0.20", "2024-05-01T12:20:00.000Z"]]);
  await accepting(page, /^Unmark /, () => page.click("#compromised-list li:has-text('203.0.113.66') button"));
  await page.waitForFunction(() => !document.getElementById("path-list").firstChild);
  assert.ok(!(await attackDrawn()));
  await openFile(page, "with-paths.json", pathsDoc);              // its marks, so its paths, come back
  await waitStatus(/^Opened with-paths\.json: /);
  await settled();
  await page.waitForFunction(() => window.threatbridge.cy.edges(".attack").nonempty());
  assert.equal(await page.locator("#compromised-list li").count(), 2);
  await accepting(page, /^Unmark /, () => page.click("#compromised-list li:has-text('10.0.0.20') button"));
  await accepting(page, /^Unmark /, () => page.click("#compromised-list li:has-text('203.0.113.66') button"));
  await page.waitForSelector("#compromised-list li", { state: "detached" });
  await settled();                                             // the paths' status is told before the next
  // Names and hosts from saved maps and files are shown as text, never run as HTML.
  const markup = '<img src=x onerror="window.injected=1">';
  await page.fill("#session-name", markup);
  await page.click("#session-form button");
  await waitStatus(new RegExp(`^Saved the map "${esc(markup)}" for everyone$`));
  const names = await page.$$eval("#session-list .session", (l) => l.map((x) => x.firstChild.textContent));
  assert.ok(names.includes(markup), names);
  let asked = null;
  answer((d) => { asked = d.message(); d.accept(); });
  await page.locator("#session-list li").nth(names.indexOf(markup)).locator("button").click();
  assert.equal(asked.replace(/ 20\d\d-[\d:.T-]+Z,/, " …,"), `Delete the saved map "${markup}", saved …, for everyone?`);
  await waitStatus(new RegExp(`^Deleted the saved map "${esc(markup)}"$`));
  await openFile(page, "markup.json", { version: 1, nodes: [{ id: markup, position: { x: 0, y: 0 } }], edges: [] });
  await waitStatus(/^Opened markup\.json: 1 host\(s\), 0 connection\(s\)$/);
  await settled();
  const mp = await cyEval((id) => {
    const p = window.threatbridge.cy.getElementById(id).renderedPosition(), b = document.getElementById("cy").getBoundingClientRect();
    return { x: p.x + b.left, y: p.y + b.top };
  }, markup);
  await page.mouse.click(mp.x, mp.y, { button: "right" });
  assert.deepEqual(await menuItems(), [`${markup} @ now`, "Expand inbound: who connected to it (past)",
    "Expand outbound: who it connected to (future)", "Expand outbound: who it connected to (past)",
    "Expand inbound: who connected to it (future)", "", "Mark compromised (time unknown)",
    "Inside hosts that talked to it", "Find paths from this host…", "Find paths to this host…", "Remove from map",
    "Add to shared exclude list"]);
  assert.equal(await page.textContent("#detail-body dd"), markup);
  await page.keyboard.press("Escape");
  assert.equal(await page.evaluate(() => window.injected), undefined);
  assert.equal(await page.locator("img").count(), 0);
  // The name must fit; deleting asks first.
  await page.fill("#session-name", "x".repeat(101));
  await page.click("#session-form button");
  await waitStatus(/^a map's name is 1 to 100 printable characters$/);
  assert.ok(await statusIs("error"));
  answer((d) => d.dismiss());
  await page.click("#session-list li:has-text('incident 42') button");
  await page.waitForTimeout(300);
  assert.equal(await page.locator("#session-list .session").count(), 1, "Cancel keeps it");
  answer((d) => d.accept());
  await page.click("#session-list li:has-text('incident 42') button");
  await waitStatus(/^Deleted the saved map "incident 42"$/);
  await page.waitForFunction(() => document.getElementById("sessions-count").textContent === "0");
  await page.selectOption("#order", "top");
  await page.fill("#limit", "50");
  await page.fill("#range-to", "");
  await clearRouteFields();

  // 12b. After the window is resized, or the page scrolled, a click still lands on the host
  //      under the pointer.
  await page.setViewportSize({ width: 1100, height: 380 });     // short enough for the page to scroll
  await map("10.0.0.9", "in");
  assert.ok(await page.evaluate(() => document.documentElement.scrollHeight > innerHeight), "the page scrolls");
  await page.evaluate(() => window.scrollTo(0, 100));
  await page.waitForTimeout(200);
  const onScreen = async () => {
    for (const ip of await ids()) {
      const n = await at(node(ip));
      if (n.y > 10 && n.y < page.viewportSize().height - 10) return n;
    }
    throw new Error("no host on screen");
  };
  let target = await onScreen();
  await page.mouse.click(target.x, target.y, { button: "right" });
  assert.equal(await page.textContent("#detail-body dd"), target.id);
  await page.keyboard.press("Escape");
  await page.evaluate(() => window.scrollTo(0, 0));
  await page.setViewportSize({ width: 1400, height: 850 });
  await page.waitForTimeout(300);
  for (const ip of ["10.0.0.5", "10.0.0.77"]) {
    target = await at(node(ip));
    await page.mouse.click(target.x, target.y, { button: "right" });
    assert.equal(await page.textContent("#detail-body dd"), ip);
    await page.keyboard.press("Escape");
  }

  // 13. Fit, from the map's menu, brings every host back into view after panning away by hand;
  // Clear leaves the map as it is.
  await cyEval(() => window.threatbridge.cy.pan({ x: -5000, y: -5000 }));
  const blank = await page.locator("#cy").boundingBox();
  await page.mouse.click(blank.x + 5, blank.y + 5, { button: "right" });
  await page.locator("#menu li", { hasText: "Fit" }).click();
  assert.ok(await cyEval(() => {
    const cy = window.threatbridge.cy;
    return cy.nodes().every((n) => {
      const r = n.renderedPosition();
      return r.x >= 0 && r.y >= 0 && r.x <= cy.width() && r.y <= cy.height();
    });
  }), "all hosts in view after Fit");
  const shownBefore = await ids();
  await page.click("#clear");
  assert.deepEqual(await ids(), shownBefore);

  // 13b. Fit is automatic (D29): when the map grows, the new host goes next to the host it came
  // from, on the side away from that host's own connection; then the hosts even out, every
  // two of them about the same distance apart, and the view takes in the whole map. A host the
  // analyst dragged stays where it was put. Tidy, asked for, lays the map out again as if new,
  // and asks first when hosts were placed by hand.
  await setStatusText("");                     // the same map as before: wait for the new one
  await map("10.0.0.9", "in");
  await page.waitForFunction(() => window.threatbridge.cy.nodes().length === 3);
  const SPACING = 110;
  const place = (ip) => cyEval((i) => window.threatbridge.cy.getElementById(i).position(), ip);
  const dist = (a, b) => Math.hypot(a.x - b.x, a.y - b.y);
  const places = () => cyEval(() => Object.fromEntries(window.threatbridge.cy.nodes().map((n) => [n.id(), n.position()])));
  const nearest = (all) => {
    const pts = Object.values(all);
    let least = Infinity;
    pts.forEach((a, i) => pts.slice(i + 1).forEach((b) => { least = Math.min(least, dist(a, b)); }));
    return least;
  };
  const allInView = () => cyEval(() => {
    const cy = window.threatbridge.cy;
    return cy.nodes().every((n) => {
      const r = n.renderedPosition();
      return r.x >= 0 && r.y >= 0 && r.x <= cy.width() && r.y <= cy.height();
    });
  });
  const fresh = await places();
  assert.ok(nearest(fresh) > SPACING - 0.5, "a new map: the nearest hosts SPACING apart");
  const tidy77 = await place("10.0.0.77");
  const grab = await at(node("10.0.0.77"));
  await page.mouse.move(grab.x, grab.y);
  await page.mouse.down();
  await page.mouse.move(grab.x + 120, grab.y + 60, { steps: 6 });
  await page.mouse.up();
  const dragged = await place("10.0.0.77");
  assert.ok(dist(dragged, tidy77) > 20, "dragged aside");
  assert.ok(!(await cyEval(() => window.threatbridge.cy.getElementById("10.0.0.77").data("expandedIn"))), "a drag doesn't expand");
  await menu(node("10.0.0.5"), "Expand inbound: who connected to it (past)");
  await waitStatus(/^10\.0\.0\.5: showing/);
  const grown = await places();
  assert.deepEqual(grown["10.0.0.77"], dragged, "the dragged host stays where it was put");
  const p66 = grown["203.0.113.66"], by5 = grown["10.0.0.5"];
  assert.ok(nearest(grown) > 0.9 * SPACING, `evened out: ${JSON.stringify(grown)}`);
  assert.ok(dist(p66, by5) < 1.5 * SPACING + 1, `next to 10.0.0.5: ${JSON.stringify(p66)}`);
  assert.ok(dist(p66, grown["10.0.0.9"]) > dist(by5, grown["10.0.0.9"]) + 50, "on the side of 10.0.0.5 away from 10.0.0.9");
  assert.ok(await allInView(), "the view takes in the whole map");
  await shot("placed");
  // Tidy asks first, as 10.0.0.77 was placed by hand: Cancel leaves the map as it is.
  let tidyAsked = null;
  answer((d) => { tidyAsked = d.message(); return d.dismiss(); });
  await page.click("#tidy");
  assert.equal(tidyAsked, "Lay out the whole map again? The 1 host you placed by hand will move too.");
  assert.deepEqual(await places(), grown);
  // From the map's menu, and OK: laid out again, in view.
  const blankAt = await page.locator("#cy").boundingBox();
  await page.mouse.click(blankAt.x + 5, blankAt.y + 5, { button: "right" });
  assert.deepEqual(await menuItems(), ["Tidy", "Fit"]);
  await accepting(page, /^Lay out the whole map again\? The 1 host you placed by hand will move too\.$/,
                  () => page.locator("#menu li", { hasText: "Tidy" }).click());
  const laidOut = await places();
  assert.ok(dist(laidOut["10.0.0.77"], dragged) > 20, "the host placed by hand moved too");
  assert.ok(dist(laidOut["10.0.0.5"], laidOut["10.0.0.77"]) > 1.9 * SPACING, `on either side of 10.0.0.9: ${JSON.stringify(laidOut)}`);
  assert.ok(nearest(laidOut) > 0.98 * SPACING, `the nearest hosts SPACING apart: ${JSON.stringify(laidOut)}`);
  assert.ok(await allInView(), "in view after Tidy");
  // Nothing placed by hand now: Tidy doesn't ask.
  answer((d) => d.dismiss());
  await page.click("#tidy");
  assert.equal(unused(), 1, "nothing to ask about");
  assert.deepEqual(await places(), laidOut);

  // Fifty peers, then forty of one of them (D29, D34): rings around the IOC host, every address
  // readable (9 pixels or more), no two on top of each other, and a map about as wide as the view.
  const size = page.viewportSize();
  await page.setViewportSize({ width: 1400, height: 850 });
  const crowd = (net, n) => [...Array(n).keys()].map((i) => ({ peer: `10.${net}.0.${i + 1}`, count: 1 + (i % 7), ports: [443],
    protocols: ["ssl"], first_seen: `2024-05-01T12:${String(i).padStart(2, "0")}:00.000Z`,
    last_seen: `2024-05-01T12:${String(i).padStart(2, "0")}:30.000Z`, open_from: `2024-05-01T12:${String(i).padStart(2, "0")}:00.000Z`,
    open_to: `2024-05-01T12:${String(i).padStart(2, "0")}:30.000Z` }));
  await page.route("**/api/neighbors?*", async (route) => {
    const r = await (await route.fetch()).json(), hub = new URL(route.request().url()).searchParams.get("ip") === "10.0.0.9";
    const peers = hub ? crowd(60, 50) : crowd(61, 40);
    await route.fulfill({ json: Object.assign(r, { peers, distinct_peers: peers.length, truncated: false }) });
  });
  const looks = () => cyEval(() => {
    const cy = window.threatbridge.cy, box = cy.elements().boundingBox();
    const labels = cy.nodes().map((n) => n.boundingBox({ includeNodes: false, includeEdges: false, includeOverlays: false }));
    const over = (a, b) => a.x1 < b.x2 && b.x1 < a.x2 && a.y1 < b.y2 && b.y1 < a.y2;
    // Connections drawn over a host that isn't one of their ends.
    const over9 = cy.edges().filter((e) => {
      const a = e.source().position(), b = e.target().position(), dx = b.x - a.x, dy = b.y - a.y;
      return cy.nodes().not(e.connectedNodes()).some((n) => {
        const p = n.position(), u = Math.max(0, Math.min(1, ((p.x - a.x) * dx + (p.y - a.y) * dy) / (dx * dx + dy * dy)));
        return Math.hypot(p.x - a.x - u * dx, p.y - a.y - u * dy) < 9;
      });
    }).length;
    return { over9, px: parseFloat(cy.nodes()[0].style("font-size")) * cy.zoom(), shape: box.w / box.h, view: cy.width() / cy.height(),
             overlapping: labels.filter((a, i) => labels.some((b, j) => j > i && over(a, b))).length };
  });
  await map("10.0.0.9", "in");
  await waitStatus(/^10\.0\.0\.9: showing top 50 of 50 /);
  await settled();
  let seen = await looks();
  assert.ok(seen.px >= 9, `labels of ${seen.px} pixels`);
  assert.equal(seen.overlapping, 0);
  assert.ok(seen.over9 <= 8, `${seen.over9} connections drawn over other hosts`);
  assert.ok(seen.shape > 0.6 * seen.view && seen.shape < 1.5 * seen.view, JSON.stringify(seen));
  assert.ok(nearest(await places()) > 80, "hosts apart");
  const rings = await places(), hub = rings["10.0.0.9"];
  const beside = (test) => Object.values(rings).filter((q) => test(q)).length;
  for (const n of [beside((q) => q.x < hub.x - 1), beside((q) => q.x > hub.x + 1), beside((q) => q.y < hub.y - 1), beside((q) => q.y > hub.y + 1)]) {
    assert.ok(n >= 15, `the IOC host in the middle: ${n} on one side`);
  }
  await shot("fifty-peers");
  await page.click("#tidy");
  assert.deepEqual(await places(), rings, "the same map, the same places");
  await menu(node("10.60.0.8"), "Expand inbound: who connected to it (past)");
  await page.waitForFunction(() => window.threatbridge.cy.nodes().length === 91);
  await settled();
  for (const when of ["grown", "tidied"]) {
    seen = await looks();
    assert.ok(seen.shape > 0.5 * seen.view && seen.shape < 2 * seen.view, `${when}: ${JSON.stringify(seen)}`);
    assert.ok(nearest(await places()) > 70, `${when}: hosts apart`);
    await shot(`ninety-hosts-${when}`);
    if (when === "grown") await page.click("#tidy");
  }
  await page.unroute("**/api/neighbors?*");
  // Hosts connected to nothing on the map go around it, not in a row to its right.
  await map("10.0.0.9", "in");
  await cyEval(() => { for (let i = 0; i < 12; i++) window.threatbridge.cy.add({ data: { id: `10.62.0.${i}` } }); });
  await menu(node("10.0.0.5"), "Expand inbound: who connected to it (past)");
  await waitStatus(/^10\.0\.0\.5: showing/);
  seen = await looks();
  assert.ok(seen.shape < 2 * seen.view && seen.shape > 0.4 * seen.view && seen.px > 9, JSON.stringify(seen));
  await cyEval(() => { window.threatbridge.cy.nodes("[id ^= '10.62.']").remove(); });
  await page.setViewportSize(size);

  // 13c. Enter in the Window changes only what is asked next: the map stays. Map asks before
  // discarding a map worked on, and Cancel keeps it. A reload restores the working map as it
  // was, hosts in their places (D32).
  const worked = await ids();
  await page.fill("#window", "2h");
  await page.press("#window", "Enter");
  await sleep(300);
  assert.deepEqual(await ids(), worked);
  await page.fill("#window", "24h");
  let discardAsked = null;
  answer((d) => { discardAsked = d.message(); d.dismiss(); });
  await page.click("#go");
  assert.equal(discardAsked, "Discard this map (4 hosts) and start a new one from 10.0.0.9?");
  assert.deepEqual(await ids(), worked);
  // A browser told to show no more questions answers no at once, for the analyst.
  assert.doesNotMatch(await page.textContent("#status"), /no longer shows/);
  await page.evaluate(() => { window.confirm = () => false; });
  await page.click("#go");
  await waitStatus(/^Not done: the browser no longer shows this page's questions until it is reloaded\. This one was: Discard this map \(4 hosts\) /);
  await page.evaluate(() => { delete window.confirm; });
  assert.deepEqual(await ids(), worked);
  const placesNow = () => cyEval(() => Object.fromEntries(window.threatbridge.cy.nodes().map((n) => [n.id(), n.position()])));
  const pinnedNow = () => cyEval(() => window.threatbridge.cy.nodes().filter((n) => n.scratch("_pinned")).map((n) => n.id()));
  const hold = await at(node("10.0.0.5"));                     // dragged: it stays where it was put (D29)
  await page.mouse.move(hold.x, hold.y);
  await page.mouse.down();
  await page.mouse.move(hold.x - 40, hold.y + 30, { steps: 4 });
  await page.mouse.up();
  assert.deepEqual(await pinnedNow(), ["10.0.0.5"]);
  const beforeReload = await placesNow();
  await sleep(400);                                // the working map is kept 300 ms after the last change
  await page.reload();
  await waitStatus(/^Restored the map: 4 host\(s\), 3 connection\(s\)$/);
  await settled();
  assert.deepEqual(await placesNow(), beforeReload);
  assert.deepEqual(await pinnedNow(), ["10.0.0.5"], "still the one dragged");
  // The same address over other evidence (D50): the map isn't shown as if it were from it, but can be opened.
  const evidence = async (tag) => {
    await page.unroute("**/api/config");
    if (tag) await page.route("**/api/config", async (r) => { const response = await r.fetch(); await r.fulfill({ response, json: { ...await response.json(), evidence: tag } }); });
  };
  await evidence("another case");
  await sleep(400);
  await page.reload();
  await waitStatus(/^Case: .*\. The map open here before is from other evidence\. Open it$/);
  await sleep(400);
  assert.deepEqual(await ids(), []);
  assert.equal(new URL(page.url()).search, "");
  assert.equal(await page.inputValue("#ip"), "");
  await page.reload();                                      // still there
  await waitStatus(/The map open here before is from other evidence\. Open it$/);
  await page.click("#status button");
  await waitStatus(/^Restored the map: 4 host\(s\), 3 connection\(s\), from other evidence$/);
  await settled();
  assert.deepEqual(await placesNow(), beforeReload);
  await sleep(400);
  await page.reload();                                      // opened knowingly: no need to ask again
  await waitStatus(/^Restored the map: 4 host\(s\), 3 connection\(s\), from other evidence$/);
  await settled();
  // It is saved, and reported, as what it is, until every query was asked of this evidence.
  const mapSaved = async () => {
    const [d] = await Promise.all([page.waitForEvent("download"), page.click("#session-download")]);
    return JSON.parse(await readFile(await d.path(), "utf8"));
  };
  const reportText = async () => {
    const files = [], take = (d) => files.push(d);
    page.on("download", take);
    await page.click("#report");
    await waitStatus(/^Saved the report: /);
    for (let i = 0; i < 100 && files.length < 3; i++) await sleep(50);
    page.off("download", take);
    assert.equal(files.length, 3, `${await status()}: ${files.map((d) => d.suggestedFilename())}`);
    return readFile(await files.find((d) => d.suggestedFilename().endsWith(".md")).path(), "utf8");
  };
  const ofOther = await mapSaved();
  keepMap("other-evidence", ofOther);
  assert.ok(ofOther.evidence && ofOther.evidence !== "another case");
  assert.match(await reportText(), /This map was made from other evidence than this report's\./);
  await page.fill("#filter", "NOT DNS");
  await page.press("#filter", "Enter");
  await waitStatus(/^Re-ran /);
  await settled();
  assert.equal((await mapSaved()).evidence, "another case");
  assert.ok(!(await reportText()).includes("other evidence"));
  await openFile(page, "other.json", ofOther);
  await waitStatus(/^Opened other\.json: 4 host\(s\), 3 connection\(s\), from other evidence$/);
  await evidence(null);
  await page.goto(BASE);
  await openFile(page, "other.json", ofOther, { asks: false });
  await waitStatus(/^Opened other\.json: 4 host\(s\), 3 connection\(s\)$/);
  await openFile(page, "old.json", { ...ofOther, evidence: undefined });       // saved before maps knew
  await waitStatus(/^Opened old\.json: 4 host\(s\), 3 connection\(s\)$/);
  // The bare address starts afresh.
  await page.goto(BASE);
  await page.selectOption("#direction", "in");
  await page.waitForFunction(() => window.threatbridge && window.threatbridge.cy);
  await sleep(300);
  assert.deepEqual(await ids(), []);

  // 13d. The keyboard (D33). Every box has a name; Open file is a button; Find host selects a
  // host and gives the map the focus; Shift+F10 or the context-menu key opens its menu, which
  // the arrow keys, Home and End move through, Enter chooses from and Escape closes; Enter on
  // the map acts as a left click.
  const unnamed = await page.$$eval("input, select", (l) => l.filter((x) => !x.labels?.length && !x.getAttribute("aria-label"))
    .map((x) => x.id));
  assert.deepEqual(unnamed, []);
  await page.evaluate(() => {
    window.fileAsked = 0;
    document.getElementById("session-file").addEventListener("click", (e) => { e.preventDefault(); window.fileAsked += 1; });
  });
  await page.focus("#session-open");
  await page.keyboard.press("Enter");
  assert.equal(await page.evaluate(() => window.fileAsked), 1, "Open file from the keyboard");
  await map("10.0.0.9", "in");
  const selected = () => cyEval(() => window.threatbridge.cy.$(":selected").map((x) => x.id()));
  const focused = () => page.evaluate(() => document.activeElement.id || document.activeElement.textContent);
  await page.fill("#find-host", "10.0.0.7");                                  // the start of an address
  await page.press("#find-host", "Enter");
  assert.deepEqual(await selected(), ["10.0.0.77"]);
  await page.fill("#find-host", "10.9.9.9");
  await page.press("#find-host", "Enter");
  assert.equal(await status(), "10.9.9.9 is not on the map");
  await page.fill("#find-host", "10.0.0.5");
  await page.press("#find-host", "Enter");
  assert.deepEqual([await selected(), await status(), await focused()], [["10.0.0.5"], "Selected 10.0.0.5", "cy"]);
  assert.equal(await page.textContent("#detail-body dd"), "10.0.0.5");
  await page.keyboard.press("Shift+F10");
  assert.ok(!(await menuHidden()));
  assert.equal(await focused(), "Expand inbound: who connected to it (past)");
  await page.keyboard.press("ArrowDown");
  assert.equal(await focused(), "Expand outbound: who it connected to (future)");
  await page.keyboard.press("ArrowUp");
  await page.keyboard.press("ArrowUp");                                         // round to the last
  assert.equal(await focused(), "Add to shared exclude list");
  await page.keyboard.press("Home");
  assert.equal(await focused(), "Expand inbound: who connected to it (past)");
  await page.keyboard.press("Escape");
  assert.ok(await menuHidden());
  assert.equal(await focused(), "cy");
  await page.keyboard.press("ContextMenu");
  await page.keyboard.press("ArrowDown");
  await page.keyboard.press("Enter");                                           // expand outbound (future)
  await waitStatus(/^Querying outbound \(future\) for 10\.0\.0\.5|^10\.0\.0\.5: showing/);
  await waitStatus(/^10\.0\.0\.5: showing/);
  assert.ok(await menuHidden());
  assert.ok(await cyEval(() => window.threatbridge.cy.getElementById("10.0.0.5").data("expandedOut")));
  await page.focus("#cy");
  await page.keyboard.press("Enter");                                           // a double click: expand inbound
  await page.waitForFunction(() => window.threatbridge.cy.getElementById("10.0.0.5").data("expandedIn"));
  // Nothing selected, the context-menu key on the map opens the map's own menu; Fit brings
  // every host into view (D29: the map moves only when asked).
  await cyEval(() => { window.threatbridge.cy.$(":selected").unselect(); window.threatbridge.cy.pan({ x: -3000, y: -3000 }); });
  await page.focus("#cy");
  await page.keyboard.press("ContextMenu");
  assert.deepEqual([await menuItems(), await focused()], [["Tidy", "Fit"], "Tidy"]);
  await page.keyboard.press("ArrowDown");
  await page.keyboard.press("Enter");
  assert.ok(await cyEval(() => window.threatbridge.cy.nodes().every((n) => {
    const r = n.renderedPosition(), cy = window.threatbridge.cy;
    return r.x >= 0 && r.y >= 0 && r.x <= cy.width() && r.y <= cy.height();
  })), "Fit from the map's menu");

  // The report says in which order the peers were taken, kept with the map as saved (D52).
  for (const [order, text] of [["bytes", "most bytes first"], ["bottom", "rarest first"], ["top", "most connections first"]]) {
    await page.selectOption("#order", order);
    await map("10.0.0.9", "in");
    assert.match(await status(), { bytes: /showing top \d+ by volume of/, bottom: /showing rarest \d+ of/, top: /showing top \d+ of/ }[order]);
    const saved = await mapSaved();
    assert.deepEqual([saved.settings.order, saved.queries[0].order], [order, order]);
    if (order === "bytes") keepMap("by-volume", saved);
    assert.ok((await reportText()).includes(text), order);
    await sleep(1000);                                      // Chromium drops more than some 10 downloads a second
  }

  // 13e. The map from the keyboard, and to a screen reader (D33): the arrows select the nearest host that
  // way, what is selected is told, and Escape is a click beside it. Hidden hosts are passed over.
  const told = () => page.evaluate(() => ["map-size", "map-chosen"].map((id) => document.getElementById(id).textContent));
  await map("10.0.0.9", "in");
  await settled();
  assert.deepEqual(await page.$eval("#cy", (x) => ["role", "aria-label", "aria-describedby"].map((a) => x.getAttribute(a))),
                   ["application", "Map", "map-size map-chosen"]);
  assert.equal(await page.locator("h1").count(), 1);
  const hosts = (await ids()).filter((id) => !id.includes("->") && id !== "10.0.0.9");
  assert.ok(hosts.length >= 2, `${hosts}`);
  const [near, far] = hosts;
  // near is to the right and a little down; far further right, and more down than right of the middle.
  await cyEval(([a, b]) => {
    const { cy } = window.threatbridge, put = (id, x, y) => cy.getElementById(id).position({ x, y });
    put("10.0.0.9", 0, 0); put(a, 150, 60); put(b, 250, 260);
    for (const n of cy.nodes()) if (![a, b, "10.0.0.9"].includes(n.id())) n.remove();
    cy.$(":selected").unselect();
    cy.fit(undefined, 60);
  }, [near, far]);
  await settled();
  await page.waitForFunction(() => !window.threatbridge.listing());
  assert.deepEqual(await told(), ["3 host(s), 2 connection(s)", ""]);
  await page.focus("#cy");
  const press = async (key) => { await page.keyboard.press(key); return selected(); };
  assert.deepEqual(await press("ArrowUp"), ["10.0.0.9"], "nothing selected: the IOC host");
  assert.equal((await told())[1], "10.0.0.9, fs01.corp.example, IOC host, 2 connection(s)");
  assert.equal(await page.textContent("#detail-body dd"), "10.0.0.9");
  assert.deepEqual(await press("ArrowUp"), ["10.0.0.9"], "none that way");
  assert.deepEqual(await press("ArrowRight"), [near]);
  assert.equal(await page.textContent("#detail-body dd"), near);
  assert.deepEqual(await press("ArrowDown"), [far]);
  assert.deepEqual(await press("ArrowUp"), [near], "not the one further up");
  assert.deepEqual(await press("ArrowLeft"), ["10.0.0.9"]);
  assert.deepEqual(await press("ArrowDown"), [far], "near is more to the side than down");
  await press("ArrowUp");
  await press("ArrowLeft");
  await cyEval((id) => window.threatbridge.cy.getElementById(id).addClass("mark-hidden"), near);
  assert.deepEqual(await press("ArrowRight"), ["10.0.0.9"], "far is more down than right, near is hidden");
  await cyEval((id) => window.threatbridge.cy.getElementById(id).removeClass("mark-hidden"), near);
  // One out of view comes to its middle.
  await cyEval(() => { const { cy } = window.threatbridge; cy.zoom(1.5); cy.pan({ x: 20, y: 20 }); cy.panBy({ x: cy.width() - 60, y: 0 }); });
  assert.deepEqual(await press("ArrowRight"), [near]);
  assert.ok(await cyEval((id) => {
    const { cy } = window.threatbridge, p = cy.getElementById(id).renderedPosition();
    return Math.hypot(p.x - cy.width() / 2, p.y - cy.height() / 2) < 40;     // with its label, in the middle
  }, near));
  // From a connection, from its middle.
  await cyEval((id) => { const { cy } = window.threatbridge; cy.$(":selected").unselect(); cy.getElementById(`${id}->10.0.0.9`).select(); }, near);
  assert.deepEqual(await press("ArrowLeft"), ["10.0.0.9"]);
  // Escape closes the menu a right click opened, and only that; then it clears what is selected and lit up.
  await cyEval(() => { window.threatbridge.cy.fit(undefined, 60); });
  const spot = await at("node[?root]", "node");
  await page.mouse.click(spot.x, spot.y, { button: "right" });
  await cyEval((id) => window.threatbridge.cy.getElementById(id).addClass("faded"), far);
  assert.deepEqual([await menuHidden(), await press("Escape"), await menuHidden()], [false, ["10.0.0.9"], true]);
  await page.mouse.click(spot.x, spot.y, { button: "right" });                 // the arrows go into it
  for (const [key, item] of [["ArrowUp", "Add to shared exclude list"], ["ArrowDown", "Expand inbound: who connected to it (past)"]]) {
    await page.keyboard.press(key);
    assert.equal(await focused(), item);
  }
  await page.keyboard.press("Escape");
  assert.deepEqual([await menuHidden(), await focused(), await selected()], [true, "cy", ["10.0.0.9"]]);
  assert.deepEqual([await press("Escape"), await told()], [[], ["3 host(s), 2 connection(s)", ""]]);
  assert.equal(await cyEval(() => window.threatbridge.cy.elements(".faded").length), 0);
  await page.mouse.click(spot.x, spot.y);                                        // a click, then the keyboard
  assert.deepEqual([await focused(), await press("ArrowRight")], ["cy", [near]]);

  // 13f. A list drawn again keeps the keyboard's place: on the same button of the same entry, else on the
  // entry now in its place, else on the field its entries come from.
  const active = () => page.evaluate(() => { const a = document.activeElement; return a.getAttribute("aria-label") || a.textContent || a.id; });
  await map("10.0.1.1", "out");
  const busy = await at("edge", "edge");
  await page.mouse.click(busy.x, busy.y);
  await page.waitForSelector("#flows ol.flows li:nth-child(3) button.mark");
  await settled();
  const third = page.locator("#flows ol.flows li:nth-child(3) button.mark");
  await third.focus();
  assert.equal(await active(), "Mark compromised, flow of 2024-05-01T12:50:20.000Z");
  await page.keyboard.press("Enter");
  await page.waitForFunction(() => document.querySelectorAll("#marked-flow-list li").length === 1);
  await settled();
  assert.equal(await active(), "Unmark, flow of 2024-05-01T12:50:20.000Z");
  await page.locator("#flows .pager button >> text=Newer").focus();
  await page.keyboard.press("Enter");
  await page.waitForFunction(() => document.querySelector("#flows ol.flows").start > 1);
  assert.equal(await active(), "Newer");
  await page.locator("#flows .pager button >> text=Last").focus();
  await page.keyboard.press("Enter");
  await page.waitForFunction(() => [...document.querySelectorAll("#flows .pager button")].pop().disabled);
  assert.equal(await active(), "Older", "there is nothing newer");
  // Marks: another analyst's change doesn't move it to another entry.
  await page.click("#flows ol.flows li button.mark");
  await page.waitForFunction(() => document.querySelectorAll("#marked-flow-list li").length === 2);
  await page.focus("#marked-flow-list li button");
  const kept = await page.getAttribute("#marked-flow-list li:nth-child(2) button", "aria-label");
  for (const [n, then] of [[1, kept], [0, "Host to mark compromised"]]) {
    await accepting(page, /^Unmark the flow /, () => page.keyboard.press("Enter"));
    await page.waitForFunction((k) => document.querySelectorAll("#marked-flow-list li").length === k, n);
    assert.equal(await active(), then);
  }
  const mark = (method, ip) => page.request[method](`${BASE}/api/compromised`, { headers: { "X-ThreatBridge": "1" }, data: { ip } });
  for (const ip of ["10.0.1.1", "10.0.1.7"]) await mark("post", ip);
  await page.waitForFunction(() => document.querySelectorAll("#compromised-list li").length === 2);
  await page.locator("#compromised-list li:has-text('10.0.1.7') button >> text=Remove").focus();
  await mark("post", "10.0.1.2");
  await page.waitForFunction(() => document.querySelectorAll("#compromised-list li").length === 3);
  assert.equal(await active(), "Remove 10.0.1.7 @ time unknown");
  const left = async (n) => { await page.waitForFunction((k) => document.querySelectorAll("#compromised-list li").length === k, n); return active(); };
  await accepting(page, /^Unmark 10\.0\.1\.7 /, () => page.keyboard.press("Enter"));
  assert.match(await left(2), /^Remove 10\.0\.1\.[12] @/);
  await accepting(page, /^Unmark /, () => page.keyboard.press("Enter"));
  assert.match(await left(1), /^Remove 10\.0\.1\.[12] @/);
  await accepting(page, /^Unmark /, () => page.keyboard.press("Enter"));
  assert.equal(await left(0), "Host to mark compromised");

  // 13g. Notes on marks: written with the mark or in its entry, of hosts and of flows. Another note goes only
  // after a question, what is being typed outlives another analyst's change, and an opened map keeps its own.
  {
    const entry = (ip) => page.locator(`#compromised-list li:has-text('${ip} ')`), box = page.locator("#compromised-section .note-form input");
    const noted = async () => Object.fromEntries((await (await page.request.get(`${BASE}/api/compromised`)).json()).marked.map((h) => [h.ip, [h.time, h.note]]));
    const asked = [], no = (d) => { asked.push(d.message()); return d.dismiss(); }, yes = (d) => { asked.push(d.message()); return d.accept(); };
    const at9 = "2024-05-01T09:00:00.000Z";
    const byForm = async (ip, time, note) => {
      for (const [id, v] of [["ip", ip], ["time", time], ["since", ""], ["note", note]]) await page.fill(`#compromised-${id}`, v);
      await page.click("#compromised-form button");
    };
    await byForm("10.0.1.1", at9, "EDR alert 42");
    await waitStatus(/^Marked 10\.0\.1\.1 compromised at /);
    assert.deepEqual([await entry("10.0.1.1").locator(".note").textContent(), await page.inputValue("#compromised-note")], ["EDR alert 42", ""]);
    assert.deepEqual(await noted(), { "10.0.1.1": [at9, "EDR alert 42"] });
    // Escape leaves it as it was. The place it was opened from has the keyboard again.
    await entry("10.0.1.1").locator("button >> text=Note").focus();
    await page.keyboard.press("Enter");
    assert.deepEqual([await active(), await box.inputValue(), await box.getAttribute("maxlength"), await page.getAttribute("#compromised-note", "maxlength")],
                     ["Note on 10.0.1.1", "EDR alert 42", "500", "500"]);
    await box.fill("lost");
    await page.keyboard.press("Escape");
    assert.deepEqual([await active(), await box.count(), await entry("10.0.1.1").locator(".note").textContent()], ["Note on 10.0.1.1", 0, "EDR alert 42"]);
    // Another analyst marks a host meanwhile: what is typed stays, and so does the caret.
    await page.keyboard.press("Enter");
    await page.keyboard.press("End");
    await page.keyboard.type(", isolated");
    for (let i = 0; i < 3; i += 1) await page.keyboard.press("ArrowLeft");
    await mark("post", "10.0.1.2");
    await page.waitForFunction(() => document.querySelectorAll("#compromised-list li").length === 2);
    await page.keyboard.type("*");
    assert.deepEqual([await box.inputValue(), await active()], ["EDR alert 42, isola*ted", "Note on 10.0.1.1"]);
    answer(no);
    await page.keyboard.press("Enter");
    await page.waitForTimeout(200);
    assert.deepEqual([await box.inputValue(), (await noted())["10.0.1.1"]], ["EDR alert 42, isola*ted", [at9, "EDR alert 42"]]);
    answer(yes);
    await page.keyboard.press("Enter");
    await waitStatus(/^Saved the note on 10\.0\.1\.1$/);
    assert.deepEqual([asked, await active(), (await noted())["10.0.1.1"]], [Array(2).fill("Replace the note on 10.0.1.1 for everyone: “EDR alert 42”?"),
                     "Note on 10.0.1.1", [at9, "EDR alert 42, isola*ted"]]);
    // The first note of a mark takes nobody's away; the same note again changes nothing.
    await entry("10.0.1.2").locator("button >> text=Note").click();
    await box.fill("seen by the firewall");
    await page.click(".note-form button");
    await waitStatus(/^Saved the note on 10\.0\.1\.2$/);
    await entry("10.0.1.2").locator("button >> text=Note").click();
    await page.keyboard.press("Enter");
    await box.waitFor({ state: "detached" });
    // Marked again from the form with another note, or without one.
    asked.length = 0;
    answer(no);
    await byForm("10.0.1.2", "", "DNS tunnel");
    await page.waitForTimeout(200);
    answer(yes);
    await byForm("10.0.1.2", at9, "DNS tunnel");
    await waitStatus(/^Marked 10\.0\.1\.2 compromised at /);
    answer(yes);
    await byForm("10.0.1.2", "", "");
    await waitStatus(/^Marked 10\.0\.1\.2 compromised \(time unknown\)/);
    const was = "10.0.1.2 is marked compromised (time unknown) for everyone, with the note “seen by the firewall”. Change ";
    assert.deepEqual(asked, [`${was}its note to “DNS tunnel”?`, `${was}it to ${at9} and its note to “DNS tunnel”?`,
                             `10.0.1.2 is marked compromised at ${at9} for everyone. Change it to time unknown?`]);
    assert.deepEqual((await noted())["10.0.1.2"], [null, "DNS tunnel"]);
    // In the host's details; and taken away.
    const host = await at("node#10\\.0\\.1\\.2", "node");
    await page.mouse.click(host.x, host.y);
    const inDetails = () => page.$$eval("#detail-body dt", (l) => l.filter((x) => x.textContent === "Note").map((x) => x.nextElementSibling.textContent));
    await page.waitForFunction(() => document.querySelector("#detail-body dd")?.textContent === "10.0.1.2");
    assert.deepEqual(await inDetails(), ["DNS tunnel"]);
    asked.length = 0;
    await entry("10.0.1.2").locator("button >> text=Note").click();
    await box.fill("  ");
    answer(yes);
    await page.keyboard.press("Enter");
    await waitStatus(/^Removed the note on 10\.0\.1\.2$/);
    assert.deepEqual([asked, await entry("10.0.1.2").locator(".note").count(), await inDetails()], [["Remove the note on 10.0.1.2 for everyone: “DNS tunnel”?"], 0, []]);
    // Its mark goes while it is written: so does the box, for good.
    await entry("10.0.1.2").locator("button >> text=Note").click();
    await mark("delete", "10.0.1.2");
    await box.waitFor({ state: "detached" });
    await mark("post", "10.0.1.2");
    await entry("10.0.1.2").waitFor();
    assert.equal(await box.count(), 0);
    await mark("delete", "10.0.1.2");
    // A flow's note: in the list and beside the flow. A host marked only through its flows has none of its own.
    await mark("delete", "10.0.1.1");
    const line = await at("edge", "edge");
    await page.mouse.click(line.x, line.y);
    await page.waitForSelector("#flows ol.flows li:nth-child(3) button.mark");
    await settled();
    await page.locator("#flows ol.flows li:nth-child(3) button.mark").click();
    await page.waitForSelector("#marked-flow-list li");
    assert.equal(await page.locator("#compromised-list button >> text=Note").count(), 0);
    await page.click("#marked-flow-list button >> text=Note");
    await box.fill("first <b>beacon</b>");
    await page.keyboard.press("Enter");
    await waitStatus(/^Saved the note on the flow 10\.0\.1\.1 → 10\.0\.1\.2 at 2024-05-01T12:50:20\.000Z$/);
    await page.waitForSelector("#flows ol.flows li:nth-child(3) .note");
    assert.deepEqual(await page.$$eval("#flows .note, #marked-flow-list .note", (l) => l.map((x) => x.textContent)).then((l) => l.sort()), Array(2).fill("first <b>beacon</b>"));
    await shot("notes");
    // An opened map's own marks: the shared ones stay as they are.
    const [file] = await Promise.all([page.waitForEvent("download"), page.click("#session-download")]);
    const doc = JSON.parse(await readFile(await file.path(), "utf8"));
    await openFile(page, "noted.json", doc, { asks: false });             // just saved
    await waitStatus(/^Opened noted\.json/);
    await page.click("#marked-flow-list button >> text=Note");
    await box.fill("mine");
    asked.length = 0;
    answer(yes);
    await page.keyboard.press("Enter");
    await waitStatus(/^Saved the note on the flow /);
    assert.deepEqual([asked, await page.textContent("#marked-flow-list .note")],
                     [["Replace the note on the flow 10.0.1.1 → 10.0.1.2 at 2024-05-01T12:50:20.000Z in this map: “first <b>beacon</b>”?"], "mine"]);
    await byForm("10.0.1.4", "", "only here");
    await waitStatus(/^Marked 10\.0\.1\.4 compromised/);
    assert.equal(await entry("10.0.1.4").locator(".note").textContent(), "only here");
    assert.deepEqual((await (await page.request.get(`${BASE}/api/compromised`)).json()).flows.map((f) => f.note), ["first <b>beacon</b>"]);
    assert.deepEqual(await noted(), {});
    await clearMarks(page, BASE);
    await map("10.0.1.1", "out");
    await page.waitForSelector("#marked-flow-list li", { state: "detached" });
  }
  // The other lists: the shared exclude list, filters, saved maps.
  for (const entry of ["192.0.2.1", "192.0.2.2"]) {
    await page.fill("#exclude-input", entry);
    await accepting(page, /^Add /, () => page.press("#exclude-input", "Enter"));
    await page.waitForSelector(`#exclude-list li >> text=${entry}`);
  }
  await page.focus("#exclude-list li button");
  for (const [n, then] of [[1, "Remove 192.0.2.2"], [0, "Entry for the shared exclude list"]]) {
    await accepting(page, /^Remove /, () => page.keyboard.press("Enter"));
    await page.waitForFunction((k) => document.querySelectorAll("#exclude-list li").length === k, n);
    assert.equal(await active(), then);
  }
  const saves = await page.locator("#session-list li").count();
  for (const name of ["keyboard 1", "keyboard 2"]) {
    await page.fill("#session-name", name);
    await page.press("#session-name", "Enter");
    await page.waitForSelector(`#session-list li >> text=${name}`);
  }
  for (const [n, name] of [[1, "keyboard 1"], [0, "keyboard 2"]]) {
    const next = await page.$eval(`#session-list li:has-text("${name}")`, (li) => (li.nextElementSibling || li.previousElementSibling)?.querySelector("button").getAttribute("aria-label") || "Map name");
    await page.focus(`#session-list li:has-text('${name}') button`);
    await accepting(page, /^Delete /, () => page.keyboard.press("Enter"));
    await page.waitForFunction((k) => document.querySelectorAll("#session-list li").length === k, saves + n);
    assert.equal(await active(), next);
  }
  for (const f of ["QUIC", "dport == 8443"]) {
    await page.fill("#filter", f);
    await page.press("#filter", "Enter");
    await page.waitForSelector(`#filter-list li >> text=${f}`);
  }
  await page.focus("#filter-list li:first-child button");
  await page.keyboard.press("Enter");
  await page.waitForFunction(() => document.querySelectorAll("#filter-list li").length === 1);
  assert.equal(await active(), "Remove the filter dport == 8443");
  await page.keyboard.press("Enter");
  await page.waitForFunction(() => document.querySelectorAll("#filter-list li").length === 0);
  assert.equal(await page.evaluate(() => document.activeElement.id), "filter");
  await settled();

  const post = (path, method, data) => page.request[method](`${BASE}/api/${path}`, { headers: { "X-ThreatBridge": "1" }, data });
  {
    // An exclude reaches every analyst's map, whoever made it (D55): the host goes, with the hosts that were there only
    // for it, and nothing else moves. A filter changed later doesn't bring it back.
    await map("10.0.0.9", "in");
    await expandByDoubleClick("10.0.0.5", /^10\.0\.0\.5: showing /);
    await menu(node("10.0.0.5"), "Expand outbound");
    await waitStatus(/^10\.0\.0\.5: showing /);
    await settled();
    const there = await ids(), beside = there.filter((ip) => !["10.0.0.5", "10.0.0.9"].includes(ip));
    assert.ok(there.includes("203.0.113.66") && there.includes("10.0.0.20"), String(there));
    const seat = () => cyEval(() => { const cy = window.threatbridge.cy; return [cy.getElementById("10.0.0.9").position(), cy.zoom(), cy.pan()]; });
    const stood = await seat(), alone = beside.filter((ip) => ip !== "10.0.0.77" && ip !== "10.0.0.20");
    await post("excludes", "post", { entry: "10.0.0.4/31" });
    await waitStatus(/^The exclude list changed: 10\.0\.0\.5 left the map$/);
    assert.deepEqual(await seat(), stood);
    await page.waitForSelector("#exclude-list li >> text=10.0.0.4/31");
    const without = await ids();
    assert.ok(!without.includes("10.0.0.5") && without.includes("10.0.0.9"), String(without));
    for (const ip of alone) assert.ok(!without.includes(ip), `${ip} was there only for 10.0.0.5`);
    await page.fill("#filter", "NOT DNS");
    await page.press("#filter", "Enter");
    await waitStatus(/^Re-ran \d of \d queries with 1 filter\(s\): .*\. Left out: 10\.0\.0\.5 is on the exclude list(, and \d more)?$/);
    assert.ok(!(await ids()).includes("10.0.0.5"));
    // Nor does a saved map, or the working map after a reload.
    const [asFile] = await Promise.all([page.waitForEvent("download"), page.click("#session-download")]);
    const saved = JSON.parse(await readFile(await asFile.path(), "utf8"));
    saved.nodes.push({ id: "10.0.0.5", position: { x: 30, y: 30 } });
    await openFile(page, "before.json", saved);
    await waitStatus(/^Opened before\.json: .*\. On the exclude list, and left out: 10\.0\.0\.5$/);
    assert.ok(!(await ids()).includes("10.0.0.5"));
    // Nor does an answer that was on its way when the list changed.
    await post("excludes", "delete", { entry: "10.0.0.4/31" });
    await page.waitForSelector("#exclude-list li", { state: "detached" });
    let release = null;
    const answered = new Promise((there) => page.route("**/api/neighbors?*", async (route) => {
      const r = await route.fetch();
      await new Promise((go) => { release = go; there(); });
      await route.fulfill({ response: r });
    }, { times: 1 }));
    await page.fill("#ip", "10.0.0.9");
    await clickMap(page);
    await answered;
    await post("excludes", "post", { entry: "10.0.0.4/31" });
    await page.waitForSelector("#exclude-list li >> text=10.0.0.4/31");
    release();
    await waitStatus(/^On the exclude list, and left out: 10\.0\.0\.5$/);
    assert.ok((await ids()).includes("10.0.0.9") && !(await ids()).includes("10.0.0.5"));
    // Off the list again, by someone else: the list says so, and the next query has it.
    await post("excludes", "delete", { entry: "10.0.0.4/31" });
    await page.waitForSelector("#exclude-list li", { state: "detached" });
    await map("10.0.0.9", "in");
    assert.ok((await ids()).includes("10.0.0.5"));
  }

  {
    // A server that stops answering, or a login that has expired, is said over the map until it is well again.
    const away = await ctx.newPage();
    await away.addInitScript(() => {
      const timeout = AbortSignal.timeout.bind(AbortSignal);
      AbortSignal.timeout = (ms) => { window.patience = ms; return timeout(ms / 20); };
    });
    await away.route("**/api/config", async (route) => {
      const r = await route.fetch();
      await route.fulfill({ response: r, json: Object.assign(await r.json(), { marks_poll: 0.3 }) });
    });
    await away.goto(BASE);
    await away.waitForFunction(() => window.patience === 10000);
    const lost = away.locator("#lost");
    assert.ok(await lost.isHidden());
    let now = null, polls = 0;
    await away.route("**/api/compromised", (route) => { polls += 1; return now(route); });
    const LOST = /^No answer from the server\. Marks and excludes are as of \d\d:\d\d:\d\d UTC\.$/;
    const says = (re) => away.waitForFunction((t) => { const b = document.getElementById("lost"); return !b.hidden && new RegExp(t).test(b.textContent); }, re.source);
    const well = () => lost.waitFor({ state: "hidden" });
    now = (route) => route.abort();
    await says(LOST);
    now = (route) => route.continue();
    await well();
    now = (route) => route.fulfill({ status: 401, json: { error: "login needed" } });
    polls = 0;
    await says(/^Login expired\. Marks and excludes are as of /);
    assert.ok(polls <= 2, `told at once, not after ${polls} checks`);
    now = (route) => route.continue();
    await well();
    now = (route) => route.fulfill({ status: 500, json: { error: "x" } });
    await says(/^The server answers with an error \(HTTP 500\)\. Marks /);
    now = (route) => route.continue();
    await well();
    // A check asked before this analyst's own change, and answered after it, doesn't undo the change on the map.
    let late = null;
    const asked = new Promise((there) => {
      now = async (route) => {
        const r = await route.fetch();
        await new Promise((go) => { late = go; there(); });
        now = () => {};                               // and no later one puts it right
        await route.fulfill({ response: r });
      };
    });
    await asked;
    await away.fill("#exclude-input", "192.0.2.44");
    await accepting(away, /^Add 192\.0\.2\.44 to the shared exclude list\?/, () => away.press("#exclude-input", "Enter"));
    await away.waitForSelector("#exclude-list li >> text=192.0.2.44");
    await away.fill("#compromised-ip", "10.0.1.8");
    const marked = away.waitForResponse((r) => r.url().endsWith("/api/compromised") && r.request().method() === "POST");
    const before = now;
    now = (route) => (route.request().method() === "GET" ? before(route) : route.continue());
    await away.click("#compromised-form button");
    await marked;
    await away.waitForSelector("#compromised-list li >> text=10.0.1.8");
    late();
    await away.waitForTimeout(200);
    assert.equal(await away.locator("#compromised-list li >> text=10.0.1.8").count(), 1);
    now = (route) => route.continue();
    await post("excludes", "delete", { entry: "192.0.2.44" });
    await post("compromised", "delete", { ip: "10.0.1.8" });
    await away.waitForSelector("#compromised-list li", { state: "detached" });
    const well2 = new Date(Date.now() - 1500).toISOString().slice(11, 19);
    now = () => {};                                   // no answer at all: one request waits, not one more every time
    polls = 0;
    await away.waitForTimeout(450);
    assert.equal(polls, 1);
    await says(LOST);
    const since = (await lost.textContent()).match(/\d\d:\d\d:\d\d/)[0];
    assert.ok(since >= well2 || since < "00:01", `${since}: the last answer, not before ${well2}`);
    // What changed meanwhile is there once it answers.
    await post("compromised", "post", { ip: "10.0.1.9" });
    now = (route) => route.continue();
    await well();
    await away.waitForSelector("#compromised-list li >> text=10.0.1.9");
    await post("compromised", "delete", { ip: "10.0.1.9" });
    await away.close();
  }

  // A map a teammate saves while the question is open is neither replaced nor deleted unseen (D56).
  {
    const save = (map, replaces) => post("sessions", "post", Object.assign({ name: "shared case", map }, replaces ? { replaces } : {}));
    const there = async () => (await (await page.request.get(`${BASE}/api/sessions?name=shared%20case`)).json());
    await save({ version: 1, by: "one" });
    const said = [];
    await page.fill("#session-name", "shared case");
    answer(async (d) => { said.push(d.message()); await save({ version: 1, by: "two" }, (await there()).saved); return d.accept(); });
    answer((d) => { said.push(d.message()); return d.dismiss(); });
    await page.click("#session-form button");
    await waitStatus(/^the map 'shared case' has been saved again since$/);
    assert.equal(said.length, 2);
    assert.match(said[0], /^Replace the saved map "shared case", saved [\d:.TZ-]+\?$/);
    assert.notEqual(said[0], said[1]);
    assert.ok(said[1].includes((await there()).saved), said[1]);
    assert.equal((await there()).map.by, "two");
    await accepting(page, /^Replace the saved map "shared case"/, () => page.click("#session-form button"));
    await waitStatus(/^Replaced the map "shared case" for everyone$/);
    said.length = 0;
    answer(async (d) => { said.push(d.message()); await save({ version: 1, by: "three" }, (await there()).saved); return d.accept(); });
    answer((d) => { said.push(d.message()); return d.dismiss(); });
    await page.click("#session-list li:has-text('shared case') button");
    for (let i = 0; i < 100 && said.length < 2; i++) await sleep(50);
    assert.match(said[1], /^It has been saved again meanwhile\. Delete the saved map "shared case", saved [\d:.TZ-]+, for everyone\?$/);
    assert.equal((await there()).map.by, "three");
    await page.reload();
    await waitStatus(/^Restored the map: /);
    await accepting(page, /^Delete the saved map "shared case"/, () => page.click("#session-list li:has-text('shared case') button"));
    await waitStatus(/^Deleted the saved map "shared case"$/);
  }

  // Who made each mark, exclude and saved map, and the list of changes (D56). These servers have no certificates:
  // the names are put into their answers.
  {
    await post("compromised", "post", { ip: "10.0.1.9" });
    await post("compromised/flows", "post", { src: "10.0.1.1", dst: "10.0.1.2", start: "2024-05-01T12:50:00Z", sport: 1, dport: 2, proto: "tcp" });
    await post("excludes", "post", { entry: "192.0.2.50" });
    await post("excludes", "post", { entry: "updates.example.com" });
    await post("sessions", "post", { name: "named", map: { version: 1 } });
    const team = await ctx.newPage();
    const naming = (path, change) => team.route(path, async (route) => {
      const r = await route.fetch(), body = await r.json();
      change(body);
      await route.fulfill({ response: r, json: body });
    });
    await naming("**/api/compromised", (b) => { b.marked.forEach((m) => { m.by = "alice"; }); b.flows.forEach((f) => { f.by = "bob"; }); });
    await naming("**/api/excludes", (b) => { Object.values(b.added).forEach((x) => { x.by = "carol"; }); });
    await naming("**/api/sessions", (b) => { b.sessions.forEach((s) => { s.by = "dave"; }); });
    await naming("**/api/changes", (b) => { b.changes[0].by = "dave"; b.changes[1].by = "<b>eve</b>"; b.total += 1000; });
    await team.goto(BASE);
    const texts = (selector) => team.$$eval(selector, (l) => l.map((x) => x.textContent));
    await team.waitForSelector("#compromised-list li >> text=by alice");
    assert.deepEqual(await texts("#compromised-list li small"), ["through 1 marked flow(s)", "through 1 marked flow(s)", "by alice"].sort());
    assert.deepEqual(await texts("#marked-flow-list li small"), ["tcp 1 → 2 · by bob"]);
    await team.waitForSelector("#exclude-list li >> text=by carol");
    const [plain, name] = await texts("#exclude-list li small");
    assert.equal(plain, "by carol");
    assert.match(name, /^capture: .* · by carol$/);
    await team.waitForSelector("#session-list li >> text=by dave");
    const total = await (await page.request.get(`${BASE}/api/changes`)).json();
    assert.equal(await team.textContent("#changes-count"), (total.total + 1000).toLocaleString("en-US"));
    assert.ok(!(await team.locator("#changes-list").isVisible()), "folded");
    await team.click("#changes > summary");
    const lines = await texts("#changes-list li > span");
    assert.equal(lines.length, total.changes.length);
    assert.deepEqual(lines.slice(0, 5).map((t, i) => t.replace(total.changes[i].at, "")), [
      "dave saved the map named", "<b>eve</b> excluded updates.example.com", "excluded 192.0.2.50",
      "marked the flow 10.0.1.1 → 10.0.1.2 at 2024-05-01T12:50:00.000Z", "marked 10.0.1.9"]);
    // What a map keeps of a mark is what it says, not who made it.
    await team.fill("#session-name", "with marks");
    await team.click("#session-form button");
    await team.waitForSelector("#session-list li >> text=with marks");
    const kept = (await (await page.request.get(`${BASE}/api/sessions?name=with%20marks`)).json()).map.marks;
    assert.deepEqual(kept.hosts.map((h) => Object.keys(h).sort()), kept.hosts.map(() => ["ip", "note", "since", "time"]));
    assert.deepEqual(kept.flows.map((f) => Object.keys(f).sort()), [["dport", "dst", "note", "proto", "sport", "src", "start"]]);
    await post("sessions", "delete", { name: "with marks" });
    // It grows with this analyst's changes and, within seconds, with the others'.
    await accepting(team, /^Remove 192\.0\.2\.50 from /, () => team.click("#exclude-list li:has-text('192.0.2.50') button"));
    await team.waitForSelector("#changes-list li:first-child >> text=took off the exclude list: 192.0.2.50").catch(() => {});
    assert.match((await texts("#changes-list li:first-child > span"))[0], /took off the exclude list: 192\.0\.2\.50/);
    await team.unroute("**/api/compromised");
    await team.unroute("**/api/excludes");
    await team.unroute("**/api/changes");
    await post("compromised", "delete", { ip: "10.0.1.9" });
    await team.waitForSelector("#changes-list li:first-child >> text=unmarked 10.0.1.9", { timeout: 8000 });
    await post("compromised", "delete", { ip: "10.0.1.1" });
    await post("excludes", "delete", { entry: "updates.example.com" });
    await post("sessions", "delete", { name: "named" });
    await team.close();
  }

  // Filters too long for an address go in the request's body.
  {
    await map("10.0.0.9", "in");
    const long = (i) => `(${Array.from({ length: 22 }, (_, k) => `dport != ${20000 + 100 * i + k}`).join(" && ")})`;
    const sent = [], had = (await listedFilters()).length;
    page.on("request", (r) => { if (r.url().includes("/api/neighbors")) sent.push(r.method()); });
    for (let i = 0; i < 9; i++) {
      await page.fill("#filter", long(i));
      await page.press("#filter", "Enter");
      await waitStatus(new RegExp(`^Re-ran 1 of 1 query with ${had + i + 1} filter\\(s\\)`));
    }
    assert.equal(sent[0], "GET");
    assert.equal(sent[8], "POST");
    assert.ok((await ids()).includes("10.0.0.5"));
  }

  assert.deepEqual(errors, [], "browser console errors");
  console.log("UI actions test passed");
} finally {
  await finish(browser, page, "actions");
}
