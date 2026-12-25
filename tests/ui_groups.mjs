// Headless browser test of a busy server's ordinary clients drawn as one (D53): who is in the group and who
// stands on its own, what the group shows, how a host leaves it and how it is opened and made again, and that
// marks, paths, filters, saved maps and the report know of the hosts in it.
//   python tests/make_case.py DIR office
//   python -m threatbridge --case DIR --port 5057
//   TB_URL=http://127.0.0.1:5057 node tests/ui_groups.mjs [screenshot-dir]
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { accepting, checkpoint, clickMap, exclude, finish, inPage, keepMap, launch, openFile, unexclude } from "./ui_helpers.mjs";

const BASE = process.env.TB_URL || "http://127.0.0.1:5057";
const SHOTS = process.argv[2];
const { browser, page, errors, at, settled, answer } = await launch({ base: BASE });

const cyEval = (fn, arg) => inPage(page, fn, arg);
const status = () => page.textContent("#status");
const waitStatus = (re) => page.waitForFunction(
  (src) => new RegExp(src).test(document.getElementById("status").textContent), re.source)
  .catch(async () => { throw new Error(`the status is ${JSON.stringify(await status())}, not ${re}`); });
const listed = async () => {
  await settled();
  await page.waitForFunction(() => !window.threatbridge.listing());
  await page.waitForTimeout(150);                     // names, and what they change
  await settled();
};
const SRV = "10.4.0.9", ONE = `group|${SRV}||`, OUTSIDE = `group|${SRV}|outside|`;
const APART = [31, 32, 33, 34, 35, 36].map((i) => `10.4.1.${i}`);
const map = async (ip = SRV, { n = "200", order = "top" } = {}) => {
  await page.fill("#ip", ip);
  await page.selectOption("#direction", "in");
  await page.selectOption("#order", order);
  await page.fill("#window", "24h");
  await page.fill("#limit", n);
  await clickMap(page);
  await waitStatus(new RegExp(`^${ip.replace(/\./g, "\\.")}: showing`));
  await listed();
};
// What is drawn: the hosts by address, the groups by their label.
const drawn = () => cyEval(() => window.threatbridge.cy.nodes().filter((n) => n.visible())
  .map((n) => (n.data("clients") ? n.data("label") : n.id())).sort());
const groups = () => cyEval(() => Object.fromEntries(window.threatbridge.cy.nodes("[?clients]")
  .map((n) => [n.id(), n.data("clients").length])));
const places = () => cyEval(() => Object.fromEntries(window.threatbridge.cy.nodes().filter((n) => n.visible())
  .map((n) => [n.id(), [Math.round(n.position("x")), Math.round(n.position("y"))]])));
const view = () => cyEval(() => { const { cy } = window.threatbridge; return [cy.zoom(), cy.pan().x, cy.pan().y]; });
const selected = () => cyEval(() => window.threatbridge.cy.$(":selected").map((x) => x.id()));
const classes = (id) => cyEval((i) => window.threatbridge.cy.getElementById(i).classes().sort(), id);
const data = (id, k) => cyEval(([i, key]) => window.threatbridge.cy.getElementById(i).data(key), [id, k]);
const details = () => page.$$eval("#detail-body dl > dt", (l) => Object.fromEntries(l.map((dt) => [dt.textContent, dt.nextElementSibling.textContent])));
const members = () => page.$$eval("#detail-body ul.clients > li", (l) => l.map((li) => li.querySelector("span").firstChild.textContent));
const said = () => page.textContent("#map-chosen");
const note = () => page.textContent("#strip-note");
const node = (id) => `node[id = "${id}"]`;
const click = async (id, options = {}, kind = "node") => {
  const p = await at(`${kind}[id = "${id}"]`, kind);
  await (options.twice ? page.mouse.dblclick(p.x, p.y) : page.mouse.click(p.x, p.y, options));
  await listed();
};
const menu = async (id, kind) => {
  await click(id, { button: "right" }, kind);
  return page.$$eval("#menu [role=menuitem]", (l) => l.map((li) => li.textContent));
};
const choose = async (label) => { await page.click(`#menu li:text-is("${label}")`); await listed(); };
const unmoved = (before, now) => { for (const [id, p] of Object.entries(before)) if (now[id]) assert.deepEqual(now[id], p, id); };
const near = (p, q) => assert.ok(Math.hypot(p[0] - q[0], p[1] - q[1]) < 60, `${p} is not at ${q}`);
const inView = () => cyEval(() => {
  const { cy } = window.threatbridge, b = cy.elements().filter((x) => x.visible()).renderedBoundingBox();
  return b.x1 >= -1 && b.y1 >= -1 && b.x2 <= cy.width() + 1 && b.y2 <= cy.height() + 1;
});
const apart = (ids) => assert.ok(ids.every((id, i) => ids.slice(i + 1).every((o) => Math.hypot(o[0] - id[0], o[1] - id[1]) > 55)), "hosts apart");
// As another analyst does it.
const teammate = (path, body, method = "post") => page.request[method](`${BASE}${path}`, { headers: { "X-ThreatBridge": "1" }, data: body });
const shot = (name) => SHOTS && page.screenshot({ path: `${SHOTS}/${name}.png` });

try {
  await page.goto(BASE);
  await page.waitForFunction(() => window.threatbridge && document.getElementById("window").value !== "");

  // 1. The ordinary clients are one shape with their number, outside addresses another; each of the others is on
  //    its own, one for each reason. Everything the map tells of still counts every host.
  await map();
  const everyone = [SRV, ...APART, "25 outside clients", "30 clients"].sort();
  assert.deepEqual(await drawn(), everyone);
  assert.deepEqual(await groups(), { [ONE]: 30, [OUTSIDE]: 25 });
  assert.match(await status(), /^10\.4\.0\.9: showing top 61 of 61 distinct peer\(s\), .*; 55 ordinary clients drawn as 2$/);
  assert.equal(await note(), "61");
  assert.equal(await page.textContent("#map-size"), "62 host(s), 61 connection(s), 55 of the hosts in 2 group(s)");
  assert.equal(await page.isVisible(".legend .sw.clients"), true);
  assert.ok(await inView());
  apart(Object.values(await places()));
  const edge = await cyEval((id) => { const d = window.threatbridge.cy.getElementById(id).connectedEdges().data(); return [d.label, d.count, d.bytes, d.ports, d.protocols]; }, ONE);
  assert.deepEqual(edge, ["240 · 443", 240, 480000, [443], ["ssl"]]);
  await shot("groups-1");

  // 2. Selected: what its hosts are together, each of them, and their connections in the list. So with a click on
  //    its connection.
  for (const [id, kind] of [[ONE, "node"], [`${ONE}->${SRV}`, "edge"]]) {
    await click(SRV);
    assert.deepEqual(await members(), []);
    assert.equal((await details()).Degree, "61");
    assert.equal(await said(), "10.4.0.9, srv.corp.example, IOC host, 61 connection(s)");
    await click(id, {}, kind);
    assert.deepEqual(await selected(), [id]);
    const d = await details();
    assert.deepEqual([d["Clients of"], d.Hosts, d.Connections, d["Top dst ports"], d.Protocols, d["Outside addresses"]], [SRV, "30", "240", "443", "TLS", undefined]);
    assert.match(d["First contact"], /^2024-05-01T12:0/);
    assert.match(d["Last contact"], /^2024-05-01T12:[45]/);
    assert.deepEqual(await members(), [...Array(30).keys()].map((i) => `10.4.1.${i + 1}`));
    assert.equal(await page.textContent("#detail-body ul.clients > li:nth-child(7) small"), "ws-07 · 8 flow(s) · 16.0 kB");
    assert.equal(await note(), "30 clients: 30 of 61");
    assert.equal(await said(), `30 clients of ${SRV}, port 443, 240 flow(s), 480 kB`);
  }
  await click(OUTSIDE);
  assert.equal((await details())["Outside addresses"], "yes");
  assert.equal(await note(), "25 outside clients: 25 of 61");

  // Two quick clicks on two of them select the second, and aren't a double click on it. Nor are two slow ones, or a
  // right and a left click, on one; and they don't keep the double click that follows from being one.
  const [first, second] = [await at(node(SRV)), await at(node(ONE))], both = { [ONE]: 30, [OUTSIDE]: 25 };
  await page.mouse.click(first.x, first.y);
  await page.mouse.click(second.x, second.y);
  await listed();
  assert.deepEqual([await selected(), await groups()], [[ONE], both]);
  await page.waitForTimeout(400);
  await page.mouse.click(second.x, second.y);
  await listed();
  assert.deepEqual(await groups(), both);
  await page.waitForTimeout(400);
  await page.mouse.click(second.x, second.y, { button: "right" });
  await page.mouse.click(second.x, second.y);
  await listed();
  assert.deepEqual(await groups(), both);
  await page.waitForTimeout(400);
  await page.mouse.click(first.x, first.y);
  await page.mouse.dblclick(second.x, second.y);
  await waitStatus(/^Showing each of the 30 clients of /);
  // Three are one double click: asked once.
  await listed();
  let asked = 0;
  const count = (r) => { if (r.url().includes("/api/neighbors")) asked += 1; };
  page.on("request", count);
  const middle = await at(node(SRV));
  await page.mouse.click(middle.x, middle.y, { clickCount: 3 });
  await waitStatus(/^10\.4\.0\.9: showing/);
  await listed();
  page.off("request", count);
  assert.equal(asked, 1);
  await map();
  await click(ONE);

  // 3. One of its connections, from the list: its own details, the group lit with it, nobody added to the map.
  const seventh = `10.4.1.7->${SRV}`;
  await page.hover(`#strip-rows tr[data-edge="${seventh}"]`);
  assert.deepEqual(await cyEval(() => window.threatbridge.cy.$(".pointed").map((x) => x.id()).sort()), [SRV, ONE, `${ONE}->${SRV}`].sort());
  await page.click(`#strip-rows tr[data-edge="${seventh}"]`);
  await waitStatus(/^Threat line through 10\.4\.1\.7 → 10\.4\.0\.9/);
  await listed();
  assert.equal((await details()).Source, "10.4.1.7");
  assert.equal(await note(), "30 clients: 30 of 61");
  assert.deepEqual(await drawn(), everyone);
  assert.ok((await classes(`${ONE}->${SRV}`)).includes("line-selected") && !(await classes(`${ONE}->${SRV}`)).includes("faded"));
  assert.ok((await classes(`${OUTSIDE}->${SRV}`)).includes("faded"));
  await click(SRV);
  await page.focus("#cy");
  await page.keyboard.press("Escape");
  assert.deepEqual([await classes(`${ONE}->${SRV}`), await classes(OUTSIDE)], [[], []]);

  // The protocol highlighted: a group's connection as those of its hosts.
  for (const [protocol, hit] of [["rdp", ["10.4.1.31"]], ["ssl", [ONE, OUTSIDE, ...APART]], ["", []]]) {
    await page.selectOption("#protocol", protocol);
    assert.deepEqual(await cyEval(() => window.threatbridge.cy.edges(".proto-hit").filter((e) => e.visible()).map((e) => e.source().id()).sort()), hit.sort());
    assert.equal(await cyEval(() => window.threatbridge.cy.edges(".proto-dim").filter((e) => e.visible()).length), protocol ? 8 - hit.length : 0);
  }
  await listed();

  // 4. A host taken out of it is selected, on its own from then on, and nothing else moves; found by address or name too.
  await click(ONE);
  let was = await places();
  await page.click('#detail-body ul.clients > li:has-text("10.4.1.7") button');
  await listed();
  assert.deepEqual([await selected(), (await details()).Host, (await groups())[ONE]], [["10.4.1.7"], "10.4.1.7", 29]);
  unmoved(was, await places());
  assert.ok(await inView());
  assert.equal(await cyEval((id) => window.threatbridge.cy.getElementById(id).data("label"), ONE), "29 clients");
  assert.equal(await cyEval((id) => window.threatbridge.cy.getElementById(id).connectedEdges().data("label"), ONE), "232 · 443");
  for (const [text, ip, left] of [["10.4.1.8", "10.4.1.8", 28], ["ws-09.corp.example", "10.4.1.9", 27]]) {
    await page.fill("#find-host", text);
    await page.press("#find-host", "Enter");
    await waitStatus(new RegExp(`^Selected ${ip}$`));
    await listed();
    assert.deepEqual([await selected(), (await groups())[ONE]], [[ip], left]);
  }
  apart(Object.values(await places()));
  // One that gets smaller than those that are made stays, down to two.
  for (let i = 1; i <= 6; i++) {
    await page.fill("#find-host", `192.0.2.${i}`);
    await page.press("#find-host", "Enter");
    await waitStatus(new RegExp(`^Selected 192\\.0\\.2\\.${i}$`));
  }
  await listed();
  assert.deepEqual(await groups(), { [ONE]: 27, [OUTSIDE]: 19 });

  // 5. Opened, by its menu, a double click or Enter: every host. The server's menu makes it again, of those too that were out.
  const SMALL = await places();
  assert.deepEqual(await menu(ONE), ["Show each host", "Remove from map"]);
  assert.equal(await page.textContent("#menu .title"), `27 clients of ${SRV}`);
  await choose("Show each host");
  assert.equal(await status(), `Showing each of the 27 clients of ${SRV}`);
  assert.deepEqual(await groups(), { [OUTSIDE]: 19 });
  assert.equal((await drawn()).length, 1 + 36 + 1 + 6);
  apart(Object.values(await places()));
  assert.ok(await inView());
  const again = "Group its ordinary clients";
  assert.ok(!(await menu("10.4.1.7")).includes(again));
  await page.keyboard.press("Escape");
  // One the analyst dragged stays.
  const from = await at(node("10.4.1.12"));
  await page.mouse.move(from.x, from.y);
  await page.mouse.down();
  await page.mouse.move(from.x + 40, from.y + 25, { steps: 4 });
  await page.mouse.up();
  await listed();
  const dragged = (await places())["10.4.1.12"];
  assert.ok((await menu(SRV)).includes(again));
  await choose(again);
  assert.equal(await status(), `Grouped 35 clients of ${SRV}`);
  assert.deepEqual(await groups(), { [ONE]: 29, [OUTSIDE]: 25 });
  assert.deepEqual((await places())["10.4.1.12"], dragged);
  assert.ok(await inView());
  assert.ok(!(await menu(SRV)).includes(again), "nobody left to group");
  await page.keyboard.press("Escape");
  await click(ONE, { twice: true });
  await waitStatus(/^Showing each of the 29 clients of /);
  await menu(SRV);
  await choose(again);
  await click(ONE);
  await page.focus("#cy");
  await page.keyboard.press("Enter");
  await waitStatus(/^Showing each of the 29 clients of /);
  assert.deepEqual(await groups(), { [OUTSIDE]: 25 });
  assert.ok(Object.keys(SMALL).length < 20);

  // 6. The arrow keys reach a group, and the menu key opens its menu.
  await map();
  await page.focus("#cy");
  const reached = new Set();
  for (const key of ["ArrowDown", "ArrowRight", "ArrowDown", "ArrowLeft", "ArrowLeft", "ArrowUp", "ArrowUp", "ArrowRight", "ArrowRight", "ArrowDown", "ArrowDown", "ArrowLeft"]) {
    await page.keyboard.press(key);
    for (const id of await selected()) reached.add(id);
  }
  assert.ok(reached.has(ONE) || reached.has(OUTSIDE), [...reached].join(" "));
  assert.ok(![...reached].some((id) => /^10\.4\.1\.([12]?\d|30)$/.test(id)), "never one that isn't drawn");
  await click(OUTSIDE);
  await page.keyboard.press("Shift+F10");
  assert.equal(await page.textContent("#menu .title"), `25 outside clients of ${SRV}`);
  await page.keyboard.press("Escape");

  // 7. A host a teammate marks leaves its group, and what marks hide goes with the rest: the groups too. The map stays
  //    as it is. With srv marked too, the connections of all are suspect, and so are the groups', which are where they were.
  was = await places();
  const looked = await view(), hidden = (text) => page.waitForFunction((t) => document.getElementById("hidden-note").textContent === t, text);
  const calm = async () => { await listed(); unmoved(was, await places()); assert.deepEqual(await view(), looked); };
  await teammate("/api/compromised", { ip: "10.4.1.20", time: "2024-05-01T12:05:00Z" });
  await hidden("60 connection(s) hidden by marks");
  await calm();
  assert.deepEqual([await drawn(), await groups()], [[SRV, "10.4.1.20"], {}]);
  await teammate("/api/compromised", { ip: SRV, time: "2024-05-01T12:40:00Z" });
  await hidden("");
  await calm();
  assert.deepEqual(await drawn(), [SRV, ...APART, "10.4.1.20", "25 outside clients", "29 clients"].sort());
  assert.deepEqual(await groups(), { [`${ONE}suspect`]: 29, [`${OUTSIDE}suspect`]: 25 });
  assert.deepEqual(await cyEval(() => window.threatbridge.cy.edges(".attack").map((e) => [e.id(), e.visible()])), [[`10.4.1.20->${SRV}`, true]]);
  let now = await places();
  for (const id of [ONE, OUTSIDE]) {
    assert.deepEqual(now[`${id}suspect`], was[id]);
    assert.deepEqual(await classes(`${id}suspect->${SRV}`), ["suspect"]);
  }
  await shot("groups-2");
  // Unmarked, it doesn't go back by itself.
  for (const ip of [SRV, "10.4.1.20"]) await teammate("/api/compromised", { ip }, "delete");
  await page.waitForFunction(() => window.threatbridge.cy.elements(".suspect, [?compromised]").empty());
  await calm();
  assert.deepEqual([await groups(), (await drawn()).includes("10.4.1.20")], [{ [ONE]: 29, [OUTSIDE]: 25 }, true]);
  now = await places();
  assert.deepEqual([now[ONE], now[OUTSIDE]], [was[ONE], was[OUTSIDE]]);

  // As many marked hosts as make a group aren't one.
  const many = [...Array(20).keys()].map((i) => `10.4.1.${i + 1}`);
  for (const ip of many) await teammate("/api/compromised", { ip });
  await page.waitForFunction(() => window.threatbridge.cy.nodes("[?compromised]").length === 20);
  await map();
  assert.deepEqual([await drawn(), await groups()], [[SRV, ...many].sort(), {}]);
  for (const ip of many) await teammate("/api/compromised", { ip }, "delete");
  await page.waitForFunction(() => window.threatbridge.cy.elements(".suspect, [?compromised]").empty());

  // 8. With other filters the groups are made again, where they were, and those shown on their own still are.
  await map();
  await click(ONE);
  await page.click('#detail-body ul.clients > li:has-text("10.4.1.7") button');
  await listed();
  const seat = (await places())[ONE];
  await page.fill("#filter", "dport 443");
  await page.press("#filter", "Enter");
  await waitStatus(/^Re-ran 1 of 1 query with 1 filter\(s\): 62 host\(s\), 61 connection\(s\)$/);
  await listed();
  assert.deepEqual(await groups(), { [ONE]: 29, [OUTSIDE]: 25 });
  assert.ok((await drawn()).includes("10.4.1.7"));
  near((await places())[ONE], seat);
  await page.click("#filter-list li button");
  await waitStatus(/^Re-ran 1 of 1 query with 0 filter\(s\)/);
  await listed();

  // 9. A saved map keeps them: the group's place, and which hosts are out of it. So does a reload.
  const before = await places();
  const [saving] = await Promise.all([page.waitForEvent("download"), page.click("#session-download")]);
  const doc = JSON.parse(await readFile(await saving.path(), "utf8"));
  keepMap("groups", doc);
  assert.deepEqual(doc.groups.map((g) => [g.host, g.outside, g.look, typeof g.position.x]), [[SRV, false, "", "number"], [SRV, true, "", "number"]]);
  assert.equal(doc.nodes.length, 62);
  assert.deepEqual(doc.nodes.filter((n) => n.outside).length, 25);
  assert.deepEqual(doc.nodes.filter((n) => !n.position).length, 54);
  assert.ok(!JSON.stringify(doc).includes("grouped"));
  await page.waitForTimeout(400);
  await checkpoint(page, "groups-1");
  await page.reload();
  await waitStatus(/^Restored the map: 62 host\(s\), 61 connection\(s\)$/);
  await listed();
  assert.deepEqual([await places(), await groups()], [before, { [ONE]: 29, [OUTSIDE]: 25 }]);
  await map("10.4.0.10");
  await openFile(page, "groups.json", doc, { asks: false });
  await waitStatus(/^Opened groups\.json: 62 host\(s\), 61 connection\(s\)$/);
  await listed();
  assert.deepEqual([await places(), await groups()], [before, { [ONE]: 29, [OUTSIDE]: 25 }]);
  // Of a file changed by hand, what makes no sense is left out.
  await openFile(page, "odd.json", { ...doc, groups: [null, 5, { host: 7, look: "" }, { host: SRV, look: "x" }, { host: SRV, look: "", position: { x: "1" } }] });
  await waitStatus(/^Opened odd\.json: /);
  await listed();
  assert.deepEqual(await groups(), { [ONE]: 29, [OUTSIDE]: 25 });
  // A map saved before groups: every host as it was.
  await openFile(page, "old.json", { ...doc, groups: undefined, edges: doc.edges.map((e) => ({ ...e, client: undefined })) });
  await waitStatus(/^Opened old\.json: /);
  await listed();
  assert.deepEqual(await groups(), {});
  assert.equal((await drawn()).length, 62);

  // 10. The report says who is drawn as one, and lists every host.
  await openFile(page, "groups.json", doc);
  await waitStatus(/^Opened groups\.json: /);
  await listed();
  const files = [];
  page.on("download", (d) => files.push(d));
  await page.click("#report");
  await waitStatus(/^Saved the report: /);
  for (let i = 0; i < 100 && files.length < 3; i++) await page.waitForTimeout(50);
  const report = await readFile(await files.find((d) => d.suggestedFilename().endsWith(".md")).path(), "utf8");
  assert.match(report, /62 host\(s\), 61 connection\(s\)\./);
  assert.match(report, /Drawn as one: 29 clients of 10\.4\.0\.9 \(srv\), which did what most of its clients did\./);
  assert.match(report, /Drawn as one: 25 outside clients of 10\.4\.0\.9 \(srv\)/);
  const line = (ip) => report.split("\n").find((l) => l.startsWith(`| ${ip} |`));
  assert.match(line("10.4.1.8"), /\| clients of 10\.4\.0\.9 \|$/);
  assert.match(line("10.4.1.7"), /\| — \|$/);

  // 11. A group is removed at once, after a question; the shared exclude list takes a host out of one.
  await exclude(page, "10.4.1.11");
  await listed();
  assert.equal((await groups())[ONE], 28);
  assert.ok(!(await cyEval(() => window.threatbridge.cy.getElementById("10.4.1.11").nonempty())));
  await unexclude(page, "10.4.1.11");
  await menu(OUTSIDE);
  answer((d) => { assert.equal(d.message(), `Remove these 25 outside clients of ${SRV} from the map?`); return d.dismiss(); });
  await choose("Remove from map");
  assert.deepEqual(await groups(), { [ONE]: 28, [OUTSIDE]: 25 });
  await menu(OUTSIDE);
  await accepting(page, /^Remove these 25 outside clients of 10\.4\.0\.9 from the map\?$/, () => choose("Remove from map"));
  assert.deepEqual(await groups(), { [ONE]: 28 });
  assert.equal(await cyEval(() => window.threatbridge.cy.nodes("[!clients]").length), 36);
  await page.fill("#filter", "dport 443");                    // asked again, they stay away
  await page.press("#filter", "Enter");
  await waitStatus(/^Re-ran 1 of 1 query with 1 filter\(s\): 37 host\(s\)/);      // 10.4.1.11 is back: no longer excluded
  await listed();
  assert.deepEqual(await groups(), { [ONE]: 29 });
  await page.click("#filter-list li button");
  await waitStatus(/^Re-ran 1 of 1 query with 0 filter\(s\)/);

  // The report has them removed in one line.
  await page.waitForTimeout(1000);                            // Chromium drops more than some ten downloads a second
  files.length = 0;
  await page.click("#report");
  await waitStatus(/^Saved the report: /);
  for (let i = 0; i < 100 && files.length < 3; i++) await page.waitForTimeout(50);
  const lines = (await readFile(await files.find((d) => d.suggestedFilename().endsWith(".md")).path(), "utf8")).split("\n").filter((l) => / removed from the map/.test(l));
  assert.equal(lines.length, 1);
  assert.equal(lines[0].match(/192\.0\.2\.\d+/g).length, 25);

  // 12. No group of fewer than 20, nor of hosts asked for as the ones with the most bytes or the rarest.
  await map("10.4.0.10");
  assert.equal((await drawn()).length, 20);
  for (const order of ["bytes", "bottom"]) {
    await map(SRV, { order });
    assert.deepEqual([await groups(), (await drawn()).length], [{}, 62]);
    assert.ok(!/ordinary/.test(await status()));
  }

  assert.deepEqual(errors, []);
  console.log("UI groups test passed");
} finally {
  await finish(browser, page, "groups");
}
