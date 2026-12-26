// Merge the coverage written by the browser tests (see ui_helpers.mjs) and list, for each file of the map's
// script, the lines that no test ran, grouped into blocks, then the functions that never ran.
//   node tests/js_coverage.mjs DIR
import { readdirSync, readFileSync } from "node:fs";

const dir = process.argv[2];
const files = new Map();             // path -> its coverage in each page
for (const name of readdirSync(dir).filter((n) => n.endsWith(".json"))) {
  for (const entry of JSON.parse(readFileSync(`${dir}/${name}`, "utf8"))) {
    const path = new URL(entry.url).pathname.replace("/static/", "");
    files.set(path, [...(files.get(path) || []), entry]);
  }
}

// Whether each character ran in any test. Ranges nest and the innermost decides, so paint the
// largest first and let the inner ones overwrite them.
function covered(entries, length) {
  const ran = new Array(length).fill(0);
  for (const entry of entries) {
    const counts = new Array(length).fill(1);
    const ranges = entry.functions.flatMap((f) => f.ranges)
      .sort((a, b) => (b.endOffset - b.startOffset) - (a.endOffset - a.startOffset));
    for (const r of ranges) counts.fill(r.count > 0 ? 1 : 0, r.startOffset, r.endOffset);
    counts.forEach((c, i) => { ran[i] ||= c; });
  }
  return ran;
}

// The functions (event handlers included) that never ran, by where they start.
function idle(entries) {
  const ran = new Map();
  for (const { functions } of entries) {
    for (const { ranges: [r] } of functions) ran.set(r.startOffset, (ran.get(r.startOffset) || 0) + r.count);
  }
  return [...ran].filter(([, n]) => n === 0).map(([start]) => start).sort((a, b) => a - b);
}

let total = 0, missed = 0;
const never = [];
for (const [path, entries] of [...files].sort(([a], [b]) => (a < b ? -1 : 1))) {
  const { source } = entries[0], ran = covered(entries, source.length);
  let offset = 0, block = [];
  const flush = () => {
    if (block.length) console.log(`${path}\n${block.map(([n, l]) => `${String(n).padStart(4)}  ${l}`).join("\n")}\n`);
    block = [];
  };
  source.split("\n").forEach((line, i) => {
    const code = line.trim();
    if (code && !code.startsWith("//") && !["}", "};", "});", ");"].includes(code)) {
      total += 1;
      if (!ran[offset + line.search(/\S/)]) { missed += 1; block.push([i + 1, line]); } else flush();
    }
    offset += line.length + 1;
  });
  flush();
  for (const start of idle(entries)) {
    never.push(`${path}:${source.slice(0, start).split("\n").length}  ${source.slice(start, start + 90).split("\n")[0]}`);
  }
}
console.log(`${total - missed} of ${total} code lines ran (${(100 * (total - missed) / total).toFixed(1)}%)`);
console.log(`\nfunctions that never ran: ${never.length}`);
for (const f of never) console.log(f);
