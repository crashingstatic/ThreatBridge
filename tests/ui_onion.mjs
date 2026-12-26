// Headless browser test of Security Onion mode (D58), against a stand-in for Security Onion: that the map, a flow
// list, the list of connections and the report say when Elasticsearch searched only part of the records, for as long
// as the map rests on that; sensors; pages of flows; and packet downloads, two at once.
//   python tests/fake_onion.py 5059
//   TB_BACKEND=elastic TB_ES_URL=http://127.0.0.1:5059 TB_SOC_URL=http://127.0.0.1:5059 TB_SOC_CLIENT_ID=tb \
//     TB_SOC_CLIENT_SECRET=x TB_LIVE_DNS=false python -m threatbridge --port 5058
//   TB_URL=http://127.0.0.1:5058 TB_ONION=http://127.0.0.1:5059 node tests/ui_onion.mjs [screenshot-dir]
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { clickMap, exclude, finish, inPage, keepMap, launch, openFile, unexclude } from "./ui_helpers.mjs";

const BASE = process.env.TB_URL || "http://127.0.0.1:5058", ONION = process.env.TB_ONION || "http://127.0.0.1:5059";
const SHOTS = process.argv[2];
const { browser, page, errors, at, settled } = await launch({ base: BASE, expected: /503 \(SERVICE UNAVAILABLE\)/i });

const HOST = "10.0.0.5", TWICE = `10.0.1.1->${HOST}`;
const status = () => page.textContent("#status");
const waitStatus = (re) => page.waitForFunction((src) => new RegExp(src).test(document.getElementById("status").textContent), re.source)
  .catch(async () => { throw new Error(`the status is ${JSON.stringify(await status())}, not ${re}`); });
const control = async (wrong) => assert.ok((await page.request.post(`${ONION}/control`, { data: wrong })).ok());
const lacks = () => page.textContent("#incomplete");
const waitLacks = (text) => page.waitForFunction((t) => document.getElementById("incomplete").textContent === t, text)
  .catch(async () => { throw new Error(`the note is ${JSON.stringify(await lacks())}, not ${JSON.stringify(text)}`); });
const map = async (host = HOST) => {
  await page.fill("#ip", host);
  await page.fill("#ts", "2024-05-01T13:00:00Z");
  await page.selectOption("#direction", "in");
  await page.fill("#window", "1h");
  await clickMap(page);
  await waitStatus(new RegExp(`^${host.replaceAll(".", "\\.")}: (showing|nobody)`));
  await settled();
};
const edge = async (id) => {
  const p = await at(`edge[id = "${id}"]`, "edge");
  await page.mouse.click(p.x, p.y);
  await page.waitForSelector("#flows ol.flows li");
};
const details = () => page.$$eval("#detail-body dl > dt", (l) => Object.fromEntries(l.map((dt) => [dt.textContent, dt.nextElementSibling.textContent])));
const report = async () => {
  const files = [], take = (d) => files.push(d);
  page.on("download", take);
  await page.click("#report");
  await waitStatus(/^Saved the report: /);
  for (let i = 0; i < 100 && files.length < 3; i++) await page.waitForTimeout(50);
  page.off("download", take);
  return (await readFile(await files.find((d) => d.suggestedFilename().endsWith(".md")).path(), "utf8")).replace(/\\/g, "");
};
const changed = (path, more) => page.route(path, async (route) => {
  const response = await route.fetch();
  await route.fulfill({ response, json: { ...await response.json(), ...more } });
}, { times: 1 });
const PART = "Elasticsearch could not search 1 of 4 shards (circuit_breaking_exception)";

try {
  await page.goto(`${BASE}/`);
  await control({});
  await changed("**/api/activity", { incomplete: ["one sensor is away"] });
  await map();
  await page.waitForFunction(() => document.getElementById("strip-lacks").textContent === "The bars may be incomplete: one sensor is away.");
  assert.match(await status(), /^10\.0\.0\.5: showing top 8 of 8 distinct peer\(s\), /);
  assert.equal(await lacks(), "");
  assert.equal(await inPage(page, (id) => window.threatbridge.cy.getElementById(id).data("count"), TWICE), 120);

  // A connection two sensors saw: which, and that each counted it; every flow once, whatever order they come in.
  await edge(TWICE);
  assert.equal((await details()).Sensors, "so-1, so-2");
  const seen = [];
  for (;;) {
    seen.push(...await page.$$eval("#flows ol.flows li", (l) => l.map((li) => li.querySelector("small").textContent)));
    const next = page.locator("#flows .pager button", { hasText: "Newer" });
    if (await next.isDisabled()) break;
    const first = await page.textContent("#flows .pager span");
    await next.click();
    await page.waitForFunction((was) => document.querySelector("#flows .pager span").textContent !== was, first);
  }
  assert.equal(seen.length, 120);
  assert.equal(seen.filter((t) => t.endsWith(" · so-2")).length, 60);
  assert.equal(await page.locator("#flows p.warn").count(), 0);
  await edge(`10.0.1.2->${HOST}`);
  assert.equal((await details()).Sensors, "so-1");

  // One shard fails: the map made of its answers says so, and what is asked later says it of itself.
  await control({ down: 1 });
  await edge(TWICE);
  assert.equal(await page.textContent("#flows p.warn"), `The list may be incomplete: ${PART}.`);
  assert.equal(await lacks(), "");                                       // the map is from before
  await map();
  await waitLacks(`The map may be incomplete: ${PART}.`);
  await page.waitForFunction(() => !document.getElementById("strip-lacks").textContent);        // the same: said once
  if (SHOTS) await page.screenshot({ path: `${SHOTS}/onion-incomplete.png` });

  // A filter makes the map anew: what its answers lacked then is no longer said.
  await control({});
  await page.fill("#filter", "SMB");
  await page.press("#filter", "Enter");
  await waitStatus(/^Re-ran 1 of 1 query/);
  await waitLacks("");
  await control({ down: 1 });
  await page.click("#filter-list button");
  await waitStatus(/^Re-ran 1 of 1 query/);
  await waitLacks(`The map may be incomplete: ${PART}.`);

  // An expansion that finds nobody is kept for a reload, too: it is one of the map's queries.
  // It is still said once Elasticsearch is well, after a reload, and of the map saved as a file and opened.
  await control({});
  const p = await at('node[id = "10.0.1.3"]');
  await page.mouse.dblclick(p.x, p.y);
  await waitStatus(/^10\.0\.1\.3: /);
  await waitLacks(`The map may be incomplete: ${PART}.`);
  await page.waitForFunction(() => JSON.parse(sessionStorage.getItem("threatbridge-working-map")).map.queries.length === 2);     // kept for a reload
  await page.reload();
  await waitStatus(/^Restored the map/);
  await waitLacks(`The map may be incomplete: ${PART}.`);
  const [file] = await Promise.all([page.waitForEvent("download"), page.click("#session-download")]);
  const saved = JSON.parse(await readFile(await file.path(), "utf8"));
  assert.deepEqual(saved.queries.map((q) => q.incomplete), [[PART], undefined]);
  assert.deepEqual(saved.edges.find((e) => e.source === "10.0.1.1").sensors, ["so-1", "so-2"]);
  keepMap("onion", saved);

  // The report says it.
  assert.ok((await report()).includes(`The map may be incomplete: ${PART}.`));

  // Made anew, the map rests on whole answers; the file's still doesn't.
  await map();
  await waitLacks("");
  await openFile(page, "onion.json", saved, { asks: false });
  await waitStatus(/^Opened onion\.json/);
  await waitLacks(`The map may be incomplete: ${PART}.`);
  await edge(TWICE);
  assert.equal((await details()).Sensors, "so-1, so-2");

  // Other peers may have more than the last of these: the report says so with the query.
  await changed("**/api/neighbors?*", { truncated: true });
  await map();
  assert.match(await status(), / — WARNING: may be incomplete$/);
  assert.match(await report(), /8 of 8 [^|]*, most connections first; others may belong here/);

  // Two searches over times that overlap: the connection is asked for again over both, and what that lacks is said.
  await page.fill("#range-to", "2024-05-01T12:01:45Z");
  await map("10.0.3.2");
  await changed("**/api/edges", { incomplete: ["one sensor is away"] });
  await page.fill("#range-to", "");
  await page.fill("#range-from", "2024-05-01T12:01:15Z");
  const again = await at('node[id = "10.0.3.1"]');
  await page.mouse.click(again.x, again.y, { button: "right" });
  await page.locator("#menu li", { hasText: "Expand outbound, after" }).click();
  await waitLacks("The map may be incomplete: one sensor is away.");
  await edge("10.0.3.1->10.0.3.2");
  assert.deepEqual([(await details()).Connections, (await details()).Sensors.slice(0, 10)], ["3", "so-1, so-2"]);
  await page.fill("#range-from", "");

  // A name on the exclude list: its address from the DNS records, and what they lacked.
  await map();
  await exclude(page, "wsus.test");
  await page.waitForFunction(() => !window.threatbridge.cy.getElementById("10.0.1.8").length);
  assert.match(await page.textContent("#exclude-list li:has-text('wsus.test')"), /10\.0\.1\.8/);
  await unexclude(page, "wsus.test");

  // Two packet downloads at once: the third is told so, and can be had once one is done.
  await control({ sensor: 4 });
  await edge(TWICE);
  const buttons = page.locator("#flows button", { hasText: "Download PCAP" });
  const downloads = [];
  page.on("download", (d) => downloads.push(d));
  await buttons.nth(0).click();
  await buttons.nth(1).click();
  await page.waitForTimeout(500);
  await buttons.nth(2).click();
  await waitStatus(/^2 packet downloads are under way: try again when one is done$/);
  for (let i = 0; i < 200 && downloads.length < 2; i++) await page.waitForTimeout(50);
  assert.equal(downloads.length, 2);
  assert.equal((await readFile(await downloads[0].path())).subarray(4).toString(), "packets");
  // Cancel frees its place, though the sensor is not done.
  await control({ sensor: 60 });
  await buttons.nth(0).click();
  await buttons.nth(1).click();
  await page.waitForSelector("#busy:not([hidden])");
  await page.waitForTimeout(500);
  await page.click("#cancel");
  await waitStatus(/^Cancelled$/);
  await control({});
  for (let i = 0; i < 10 && !(await status()).startsWith("PCAP of"); i++) {     // it looks at the job every 2 s
    await page.waitForTimeout(1000);
    await buttons.nth(2).click();
    await waitStatus(/^(PCAP of|2 packet downloads)/);
  }
  for (let i = 0; i < 200 && downloads.length < 3; i++) await page.waitForTimeout(50);
  assert.equal(downloads.length, 3);

  assert.deepEqual(errors, []);
} finally {
  await finish(browser, page, "ui_onion");
}
console.log("ui_onion: ok");

