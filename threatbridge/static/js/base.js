// Pieces of the page: elements, buttons, list entries, the status line, questions to the analyst.
import { thousands, timesText, TIMESTAMP } from "./text.js";

export const $ = (id) => document.getElementById(id);
export const statusEl = $("status");
export const menu = $("menu");

export function setStatus(msg, isError, isWarn) {
  statusEl.textContent = timesText(msg || "");
  statusEl.classList.toggle("error", !!isError);
  statusEl.classList.toggle("warn", !!isWarn && !isError);
}

// Tell what went wrong, but not of an answer nobody waits for any more (askMap).
// A fault of the page itself goes to the console too, with where it happened. (No answer from the server is a TypeError as well.)
export function fail(err) {
  if (err instanceof ReferenceError || (err instanceof TypeError && !/fetch/i.test(err.message))) console.error(err);
  if (!err.late) setStatus(err.message, !err.cancelled);
}

// An element with properties (textContent, className, ...) and children.
export function el(tag, props, ...children) {
  const node = Object.assign(document.createElement(tag), props);
  node.append(...children);
  return node;
}

// A button doing `action`; what goes wrong is shown in the status bar.
export function button(label, action, props) {
  const b = el("button", Object.assign({ type: "button", textContent: label }, props));
  b.addEventListener("click", () => Promise.resolve(action()).catch(fail));
  return b;
}
export const withTimes = (text) => timesText(text).split(TIMESTAMP)
  .map((part, i) => (i % 2 ? el("span", { className: "nowrap", textContent: part }) : part)).filter((p) => p !== "");

// A list entry: its text, a note in small type under it (if any), and a button.
export function listEntry(text, note, label, action) {
  const span = el("span", {}, ...withTimes(text));
  if (note) span.append(el("small", { className: "resolved", textContent: timesText(note) }));
  return el("li", {}, span, button(label, action, { ariaLabel: `${label} ${timesText(text)}` }));
}

export const hintItem = (text) => el("li", { className: "hint", textContent: text });
export const count = (id, text) => { $(`${id}-count`).textContent = typeof text === "number" ? thousands(text) : text; };

// An element that acts on a click, and on Enter or Space when it has the focus (D33).
export function clickable(node, action) {
  node.tabIndex = 0;
  node.setAttribute("role", "button");
  node.addEventListener("click", action);
  node.addEventListener("keydown", (e) => {
    if (e.key === "Enter" || e.key === " ") { e.preventDefault(); action(); }
  });
  return node;
}

// Draw part of the page again without losing the keyboard's place in it (D33): the same button of the same
// entry; the entry gone, that of the one now in its place; none left, the field its entries come from.
export function keepFocus(root, redraw) {
  const at = document.activeElement;
  if (at === root || !root.contains(at)) { redraw(); return; }
  const stops = () => [...root.querySelectorAll("button:enabled, a[href], [tabindex='0']")];
  const entryOf = (x) => x.closest("li")?.textContent;
  const was = stops(), entry = entryOf(at), label = at.textContent, alike = (list) => list.filter((x) => x.textContent === label);
  const nth = was.filter((x) => entryOf(x) === entry).indexOf(at), place = alike(was).indexOf(at);
  redraw();
  const now = stops(), same = now.filter((x) => entryOf(x) === entry), part = root.closest(".part");
  const near = (list, i) => list[Math.max(0, Math.min(i, list.length - 1))];
  (same.find((x) => x.textContent === label) || near(same, nth) ||
   (now.length !== was.length && near(alike(now), place)) || near(now, was.indexOf(at)) ||      // gone, or its text is another
   (part ? part.querySelector("input") || part.querySelector("summary") : $("filter"))).focus();
}

// A question to the analyst. A browser told to show no more of them answers no at once, and what was
// asked for would not be done without a word.
export function agrees(question) {
  const asked = performance.now(), yes = window.confirm(timesText(question));
  if (!yes && performance.now() - asked < 50) {
    setStatus(`Not done: the browser hides this page's questions until it is reloaded: ${question}`, true);
  }
  return yes;
}

export const some = (names) => names.slice(0, 5).join(", ") + (names.length > 5 ? ` and ${names.length - 5} more` : "");
export const sleep = (ms) => new Promise((done) => setTimeout(done, ms));

export const by = (made) => (made.by ? ` by ${made.by}` : "");
