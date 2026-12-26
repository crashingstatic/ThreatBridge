// Shared setup for the browser tests: a Chromium page that collects console errors, screen
// positions of graph elements, and JavaScript coverage when JS_COVERAGE is set:
//   JS_COVERAGE=DIR node tests/ui_case.mjs ...   writes DIR/<test>.json (V8 block coverage)
//   node tests/js_coverage.mjs DIR                lists the parts of the map's script no test ran
// Set CHROMIUM_PATH to use a preinstalled browser, and TB_TOKEN to the server's login token
// (local mode, D23).
import assert from "node:assert/strict";
import { mkdirSync, writeFileSync } from "node:fs";
import { chromium } from "playwright";

const COVERAGE_DIR = process.env.JS_COVERAGE;

// What answers the questions of each browser context's pages (see launch and accepting).
const questions = new WeakMap();

// A page in a new browser. `errors` collects page exceptions and console errors, except
// console messages matching `expected`. `at(selector, kind)` gives the screen position (and
// id) of a node's centre, or of an edge's midpoint with kind "edge".
export async function launch({ context = {}, expected = null, base = null } = {}) {
  const browser = await chromium.launch(
    process.env.CHROMIUM_PATH ? { executablePath: process.env.CHROMIUM_PATH } : {});
  const ctx = await browser.newContext({ viewport: { width: 1400, height: 850 }, ...context });
  // Local mode's login (D23): with TB_TOKEN set (as the CI servers are started), the cookie that
  // opening the printed address would set for the server at `base`.
  if (process.env.TB_TOKEN && base) {
    const url = new URL(base);
    await ctx.addCookies([{ name: `tb_token_${url.port}`, value: process.env.TB_TOKEN, url: url.origin }]);
  }
  // The side panel's parts and the toolbar's More unfolded, as an analyst who uses them all would have left them (D49).
  await ctx.addInitScript((ids) => {
    if (!localStorage.getItem("threatbridge-panel")) {
      localStorage.setItem("threatbridge-panel", JSON.stringify(Object.fromEntries(ids.map((id) => [id, true]))));
    }
  }, ["routes", "contacts", "flagged", "sessions", "excludes", "more"]);
  const page = await ctx.newPage();
  if (COVERAGE_DIR) await page.coverage.startJSCoverage({ resetOnNavigation: false });
  const errors = [];
  page.on("console", (m) => {
    if (m.type() === "error" && !(expected && expected.test(m.text()))) errors.push(m.text());
  });
  page.on("pageerror", (e) => errors.push(String(e)));
  // Questions (D37: whatever removes or overwrites what an undo couldn't bring back asks first),
  // on any page of this browser. Each is answered by the test: by the next answer it queued
  // (answer()), or yes where it named the question (accepting()). One that no test expected is
  // answered no and listed in `errors`, so a question where none belongs fails the test.
  const answers = [];
  const asked = { agree: null };
  questions.set(ctx, asked);
  ctx.on("dialog", (d) => {
    const fn = answers.shift();
    if (fn) {                                              // one that fails would leave the question open for good
      // Not faster than a person could: a "no" at once is what a browser that shows no questions gives.
      return new Promise((resolve) => { setTimeout(resolve, 60); }).then(() => fn(d)).catch((e) => { errors.push(`the answer failed: ${e}`); return d.dismiss().catch(() => {}); });
    }
    if (asked.agree && asked.agree.question.test(d.message())) {
      asked.agree.times += 1;
      return d.accept().catch(() => {});
    }
    console.error(`unexpected question: ${d.message()}`);
    errors.push(`unexpected question: ${d.message()}`);
    return d.dismiss().catch(() => {});
  });
  const answer = (fn) => answers.push(fn);
  const unused = () => answers.splice(0).length;            // answers no question took, dropped
  // Marks may hide part of the map and lay it out again: positions are read once that settles.
  // So are the attack paths, which are searched in the background (D43).
  const settled = () => page.waitForFunction(() => !(window.threatbridge && window.threatbridge.settling &&
                                                     window.threatbridge.settling()));
  const at = async (selector, kind) => {
    await settled();
    return position(selector, kind);
  };
  // Cytoscape keeps where the map is on the page, and catches up only 100 ms after the map
  // moves (as when the status line wraps): a click before then would miss. Catch it up now.
  const position = (selector, kind) => page.evaluate(([sel, k]) => {
    window.threatbridge.cy.resize();
    const el = window.threatbridge.cy.$(sel)[0];
    const p = k === "edge" ? el.renderedMidpoint() : el.renderedPosition();
    const box = document.getElementById("cy").getBoundingClientRect();
    return { x: p.x + box.left, y: p.y + box.top, id: el.id() };
  }, [selector, kind]);
  return { browser, ctx, page, errors, at, answer, unused, settled };
}

// What `fn` answers in the page. Many calls on the map answer the map itself, or a part of it: that is
// no answer to a test, and copying it out of the page takes 14 s and 2.9 GB of memory.
export async function inPage(page, fn, arg) {
  const answer = await page.evaluateHandle(fn, arg);
  const value = await answer.evaluate((x) => (x && typeof x.instanceString === "function" ? undefined : x));
  await answer.dispose();
  return value;
}

async function saveCoverage(page, name) {
  const entries = await page.coverage.stopJSCoverage();
  mkdirSync(COVERAGE_DIR, { recursive: true });
  writeFileSync(`${COVERAGE_DIR}/${name}.json`,
                JSON.stringify(entries.filter((e) => /\/static\/(app|js\/\w+)\.js$/.test(e.url))));
}

// Do `action`, saying yes to the question it asks, which must match `question`; it must ask it
// once, or with `maybe`, need not.
export async function accepting(page, question, action, { maybe = false } = {}) {
  const asked = questions.get(page.context());
  const agree = asked.agree = { question, times: 0 };
  try {
    const done = await action();
    // It may come only once the server has answered (replacing a saved map).
    for (let i = 0; i < 100 && !maybe && !agree.times; i++) await page.waitForTimeout(50);
    assert.ok(maybe || agree.times === 1, `asked ${agree.times} times: ${question}`);
    return done;
  } finally {
    asked.agree = null;
  }
}

// Click Map, saying yes if it asks before discarding the map.
export const clickMap = (page) => accepting(page, /^Discard this map \(\d+ hosts?\) and start a new one from /,
                                            () => page.click("#go"), { maybe: true });

// Add an entry to the shared exclude list from its box, or take one off it: both ask first (D37).
const literal = (text) => text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
export const exclude = async (page, entry) => {
  await page.fill("#exclude-input", entry);
  await accepting(page, new RegExp(`^Add ${literal(entry)} to the shared exclude list, for every analyst\\?$`),
                  () => page.press("#exclude-input", "Enter"));
};
export const unexclude = (page, entry) => accepting(
  page, new RegExp(`^Remove ${literal(entry)} from the shared exclude list, for every analyst\\?$`),
  () => page.click(`#exclude-list li:has-text('${entry}') button`));

// Take every shared mark away.
export async function clearMarks(page, base) {
  const { version } = await (await page.request.get(`${base}/api/compromised`)).json();
  const r = await page.request.put(`${base}/api/compromised`, {
    headers: { "X-ThreatBridge": "1" }, data: { hosts: [], flows: [], version } });
  assert.ok(r.ok(), await r.text());
}

// Open a map file. Over a map worked on, that asks before discarding it (D32).
export async function openFile(page, name, content, { asks = true } = {}) {
  const choose = () => page.setInputFiles("#session-file", {
    name, mimeType: "application/json",
    buffer: Buffer.from(typeof content === "string" ? content : JSON.stringify(content)) });
  if (!asks) return choose();
  return accepting(page, new RegExp(`^Discard this map \\(\\d+ hosts?\\) and open ${literal(name)}\\?$`), choose);
}

// Before loading the page again: coverage of the page loaded so far is lost on navigation,
// so save it under `name` and start afresh.
export async function checkpoint(page, name) {
  if (!COVERAGE_DIR) return;
  await saveCoverage(page, name);
  await page.coverage.startJSCoverage({ resetOnNavigation: false });
}

// With TB_SAVED_MAPS set, keep a map document the map saved: test_openapi.py checks each one
// against the map document format (D22).
export function keepMap(name, doc) {
  if (!process.env.TB_SAVED_MAPS) return;
  mkdirSync(process.env.TB_SAVED_MAPS, { recursive: true });
  writeFileSync(`${process.env.TB_SAVED_MAPS}/${name}.json`, JSON.stringify(doc));
}

// Save what the page ran of the map's script (when JS_COVERAGE is set) and close the browser.
export async function finish(browser, page, name) {
  if (COVERAGE_DIR) await saveCoverage(page, name);
  await browser.close();
}
