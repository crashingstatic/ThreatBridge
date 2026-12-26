// The report's sections as a self-contained HTML file, and in Markdown.
const REPORT_CSP = "default-src 'none'; img-src data:; style-src 'unsafe-inline'";
const REPORT_STYLE = `body { font: 13px/1.45 system-ui, sans-serif; color: #111; margin: 24px; }
h1 { font-size: 22px; } h2 { font-size: 17px; margin-top: 28px; border-bottom: 1px solid #ccc; }
h3 { font-size: 14px; margin: 18px 0 6px; } h4 { font-size: 13px; margin: 12px 0 4px; }
table { border-collapse: collapse; margin: 6px 0 12px; } th, td { border: 1px solid #bbb; padding: 3px 6px;
text-align: left; vertical-align: top; } th { background: #eee; } td { overflow-wrap: break-word; }
td.whole { white-space: nowrap; } td.long { overflow-wrap: anywhere; }
code { font-size: 12px; } img { max-width: 100%; border: 1px solid #bbb; }
@media print { body { margin: 0; } table { font-size: 10px; } h2, h3 { break-after: avoid; } .appendix { break-before: page; } tr { break-inside: avoid; } }`;

export function reportHtml(title, generated, sections) {
  const doc = document.implementation.createHTMLDocument(title);
  const mk = (tag, props, ...children) => {
    const node = Object.assign(doc.createElement(tag), props || {});
    node.append(...children);
    return node;
  };
  const charset = doc.createElement("meta");
  charset.setAttribute("charset", "utf-8");
  doc.head.prepend(charset, mk("meta", { httpEquiv: "Content-Security-Policy", content: REPORT_CSP }));
  doc.body.append(mk("h1", { textContent: title }), mk("p", { textContent: generated }));
  for (const [i, s] of sections.entries()) {
    if (s.appendix && !sections[i - 1].appendix) doc.body.append(mk("h1", { textContent: "Appendix", className: "appendix" }));
    doc.body.append(mk("h2", { textContent: s.title }));
    for (const part of s.parts) {
      if (part.text) doc.body.append(mk("p", { textContent: part.text }));
      if (part.heading) doc.body.append(mk("h3", { textContent: part.heading }));
      if (part.image) doc.body.append(mk("img", { src: part.image, alt: "The map" }));
      if (part.image === "") doc.body.append(mk("p", { textContent: "The map is empty." }));
      if (part.table) {
        // A short value without spaces (a time, a port) stays whole; a long one (a path, a digest) wraps anywhere.
        const cell = (tag, v) => {
          const text = v == null ? "" : String(v);
          return mk(tag, { textContent: text, className: /\s/.test(text) ? "" : text.length > 32 ? "long" : "whole" });
        };
        const head = part.table.columns.some((col) => col) ? [mk("thead", {}, mk("tr", {}, ...part.table.columns.map((col) => cell("th", col))))] : [];
        doc.body.append(mk("table", {}, ...head,
                           mk("tbody", {}, ...part.table.rows.map((r) => mk("tr", {}, ...r.map((v) => cell("td", v)))))));
      }
    }
  }
  // The style goes in as text: a style element would meet this page's own policy, which refuses
  // inline styles (the report's own policy allows them).
  return `<!doctype html>\n${doc.documentElement.outerHTML.replace("</head>", `<style>${REPORT_STYLE}</style></head>`)}\n`;
}

// Markdown: what could change a cell's meaning is escaped; a line break becomes a space.
const md = (v) => String(v ?? "").replace(/[\r\n\t]+/g, " ").replace(/[\\`*_[\]<>|&~]/g, "\\$&");

export function reportMarkdown(title, generated, sections, imageFile) {
  const out = [`# ${md(title)}`, "", md(generated), ""];
  for (const [i, s] of sections.entries()) {
    if (s.appendix && !sections[i - 1].appendix) out.push("# Appendix", "");
    out.push(`## ${md(s.title)}`, "");
    for (const part of s.parts) {
      if (part.text) out.push(md(part.text), "");
      if (part.heading) out.push(`### ${md(part.heading)}`, "");
      if (part.image) out.push(`![The map](${imageFile})`, "");
      if (part.image === "") out.push("The map is empty.", "");
      if (part.table) {
        const cols = part.table.columns.map((col) => md(col) || " ");
        out.push(`| ${cols.join(" | ")} |`, `|${cols.map(() => "---").join("|")}|`,
                 ...part.table.rows.map((r) => `| ${r.map(md).join(" | ")} |`), "");
      }
    }
  }
  return out.join("\n");
}
