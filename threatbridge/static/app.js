/* ThreatBridge map UI. All data rendered via textContent; no HTML injection. */
(function () {
  "use strict";

  const $ = (id) => document.getElementById(id);
  const statusEl = $("status");
  const menu = $("menu");
  let iocTime = null;          // anchor of the root (IOC) event; upper bound for SOC pivots
  let cfg = {};                // /api/config
  let compromised = new Map(); // ip -> {ip, time, note, direct, count}: every marked host (D15)
  let markedFlows = new Map(); // flowKey -> marked flow
  let markedPairs = new Set(); // "src->dst" of the connections holding a marked flow
  let marks = { hosts: [], flows: [] };   // the marks shown: hosts marked themselves, and flows
  let shared = null;           // the shared marks as last read: {hosts, marked, flows, version}
  let localMap = null;         // the opened map whose own marks are shown (D19), or null
  let filters = [];            // the analyst's filter expressions, combined with AND (D17)
  let queries = [];            // the queries the map was built from, to re-run with the filters
  let madeFrom;                // the evidence it was made from: cfg.evidence then (D50)
  let detailsFor = null;       // host shown in the details panel
  let flowsFor = null;         // connection whose flows the details panel lists
  let lastFlows = null;        // the page of flows listed, to redraw when marks change
  let flagged = { beacons: new Map(), long: new Map() };   // "src->dst" -> its best beacon, its long flows (ATK-12)
  let shownPaths = null;       // the attack paths listed: /api/paths' pairs (for the report, D31)
  let shownRoutes = null;      // the paths between two hosts listed: /api/paths' answer
  let shownLine = null;        // the threat line highlighted: /api/threatline's answer
  const FLOW_PAGE = 50;
  const WRITE_HEADERS = { "Content-Type": "application/json", "X-ThreatBridge": "1" };
  // Each colour says one thing (D47). Every pair that can meet is told apart by colour-blind
  // analysts, too, and stands out from the background: tests/test_colours.py computes it.
  const COLORS = { node: "#9aa7bd", edge: "#76859c", root: "#47a4ff", outside: "#ffd447",
                   up: "#9152ff", down: "#10d0a8", attack: "#ff7f57", compromised: "#d42a2a",
                   outline: "#ff8a8a", route: "#f5a3f7", protocol: "#ffe066", selected: "#ffffff", mark: "#d8dee9" };

  const STYLE = [
    // Labels are sized with the map: they shrink as it zooms out, and are never hidden (D34).
    { selector: "node", style: {
        "background-color": COLORS.node, label: "data(label)", color: "#d8dee9", "text-wrap": "wrap",
        "font-size": 12, "text-valign": "bottom", "text-margin-y": 4, width: 18, height: 18,
        "text-background-color": "#11151c", "text-background-opacity": 0.7, "text-background-padding": 1 } },
    { selector: "node[?outside]", style: { "background-color": COLORS.outside, shape: "round-rectangle" } },
    // The IOC host: a diamond with a white border, not only its blue (D34); an
    // expanded host's border, below, still says how it was expanded.
    // (round-diamond: this Cytoscape misses a click at the centre of a plain diamond.)
    { selector: "node[?root]", style: { "background-color": COLORS.root, shape: "round-diamond", width: 32, height: 32,
                                        "border-width": 2, "border-color": "#fff" } },
    { selector: "node[?expandedIn], node[?expandedOut]", style: { "border-width": 2, "border-color": COLORS.mark } },
    { selector: "node[?expandedIn][?expandedOut]", style: { "border-width": 3, "border-color": "#fff" } },
    // A host's ordinary clients, drawn as one (D53).
    { selector: "node[?clients]", style: { width: 34, height: 34, "border-width": 7, "border-style": "double", "border-color": COLORS.mark } },
    // A connection is as wide as its bytes are many, from 100 to 10 GB (D47).
    { selector: "edge", style: {
        width: "mapData(logBytes, 2, 10, 1, 8)", "curve-style": "bezier",
        "line-color": COLORS.edge, "target-arrow-color": COLORS.edge, "source-arrow-color": COLORS.edge,
        "target-arrow-shape": "triangle", "arrow-scale": 0.9, label: "data(label)",
        "font-size": 8, color: "#8a94a6", "text-rotation": "autorotate", "text-background-color": "#11151c",
        "text-background-opacity": 0.8, "text-background-padding": 1 } },
    { selector: "node[?compromised]", style: {
        "background-color": COLORS.compromised, "border-width": 3, "border-color": COLORS.outline } },
    // Marked connections are solid, suspect ones dashed (D16). Marked ones, and those on a path
    // between compromised hosts (D45), are dark red, outlined light red. An attack path or a path
    // between two hosts keeps its own colour, dashed or solid as above.
    { selector: "edge.marked, edge.joining", style: {
        width: "mapData(logBytes, 2, 10, 3, 8)", "line-color": COLORS.compromised,
        "target-arrow-color": COLORS.compromised, "source-arrow-color": COLORS.compromised,
        "line-outline-width": 1.5, "line-outline-color": COLORS.outline, "z-index": 9 } },
    { selector: "edge.suspect", style: { "line-style": "dashed", "line-dash-pattern": [10, 6] } },
    { selector: "edge.marked", style: { "line-style": "solid" } },
    // One that is there because its source called a compromised host: a hollow arrow back to it (D16).
    { selector: "edge.called-back, edge.attack-back, edge.route-back", style: {
        "source-arrow-shape": "triangle", "source-arrow-fill": "hollow" } },
    // Attack paths, paths between two hosts, and the threat line through a clicked edge.
    { selector: "edge.attack", style: {
        "line-color": COLORS.attack, "target-arrow-color": COLORS.attack, "source-arrow-color": COLORS.attack,
        width: 6, "z-index": 10 } },
    { selector: "edge.route", style: {
        "line-color": COLORS.route, "target-arrow-color": COLORS.route, "source-arrow-color": COLORS.route,
        width: 6, "z-index": 10 } },
    { selector: "edge.up", style: {
        "line-color": COLORS.up, "target-arrow-color": COLORS.up, width: 5, "z-index": 11 } },
    { selector: "edge.down", style: {
        "line-color": COLORS.down, "target-arrow-color": COLORS.down, width: 5, "z-index": 11 } },
    { selector: "edge.line-selected", style: {
        "line-color": COLORS.selected, "target-arrow-color": COLORS.selected, width: 6, "z-index": 12 } },
    { selector: "node.up", style: { "border-width": 4, "border-color": COLORS.up } },
    { selector: "node.down", style: { "border-width": 4, "border-color": COLORS.down } },
    { selector: ".faded", style: { opacity: 0.15 } },
    // The protocol filter (toolbar): edges carrying the chosen protocol glow, the rest fade.
    { selector: "edge.proto-dim", style: { opacity: 0.2 } },
    { selector: "edge.proto-hit", style: {
        opacity: 1, "underlay-color": COLORS.protocol, "underlay-opacity": 0.55, "underlay-padding": 4,
        "z-index": 20 } },
    // An address more than one machine held in the time range (D27): a dashed outline, outside
    // the border, which says whether the host was expanded.
    { selector: "node[?shared]", style: { "outline-width": 2, "outline-style": "dashed", "outline-color": COLORS.mark,
                                          "outline-offset": 2 } },
    // Beacons and long connections (ATK-12): a marker halfway along, the label level below it, clear of it
    // whichever way the connection runs, and of names, which are below their hosts.
    { selector: "edge[?long], edge[?beacon]", style: {
        "text-rotation": "none", "text-margin-y": "mapData(logBytes, 2, 10, 10, 19)" } },
    { selector: "edge[?long]", style: { "mid-target-arrow-shape": "square", "mid-target-arrow-color": COLORS.mark } },
    { selector: "edge[?beacon]", style: { "mid-target-arrow-shape": "diamond", "mid-target-arrow-color": COLORS.mark } },
    // Hidden by the marks: restored when they change (D16). Hiding comes before any dimming.
    { selector: ".mark-hidden, .grouped", style: { display: "none" } },
    { selector: ":selected", style: { "overlay-color": "#fff", "overlay-opacity": 0.15 } },
    // The connection of the row pointed at in the list under the map, and its hosts (D47).
    { selector: ".pointed", style: { opacity: 1, "overlay-color": "#fff", "overlay-opacity": 0.3, "z-index": 30 } },
  ];
  const cy = cytoscape({ container: $("cy"), wheelSensitivity: 0.3, maxZoom: 1.6, style: STYLE });

  window.threatbridge = { cy }; // handle for debugging / UI tests
  // The map's hosts and connections, those in a group too (D53), but not the groups drawn for them.
  const hosts = (more = "") => cy.nodes(`[!clients]${more}`), links = (more = "") => cy.edges(`[!clients]${more}`);
  const linksOf = (n) => n.connectedEdges("[!clients]");
  const isGroup = (x) => Boolean(x.data("clients"));
  const OFF = ".mark-hidden, .grouped";          // not drawn

  // Protocols as the server names them (Zeek's service names), as the map shows them (D14).
  const PROTOCOL_ALIASES = { "ftp-data": "ftp", krb_tcp: "krb" };
  const protocolName = (p) => (cfg.protocol_names || {})[p] || p.toUpperCase();

  function setStatus(msg, isError, isWarn) {
    statusEl.textContent = msg || "";
    statusEl.classList.toggle("error", !!isError);
    statusEl.classList.toggle("warn", !!isWarn && !isError);
  }

  // Tell what went wrong, but not of an answer nobody waits for any more (askMap).
  function fail(err) { if (!err.late) setStatus(err.message, !err.cancelled); }

  // An element with properties (textContent, className, ...) and children.
  function el(tag, props, ...children) {
    const node = Object.assign(document.createElement(tag), props);
    node.append(...children);
    return node;
  }

  // A button doing `action`; what goes wrong is shown in the status bar.
  function button(label, action, props) {
    const b = el("button", Object.assign({ type: "button", textContent: label }, props));
    b.addEventListener("click", () => Promise.resolve(action()).catch(fail));
    return b;
  }

  // Text with each timestamp in it kept on one line (D34).
  const TIMESTAMP = /(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?Z)/;
  const withTimes = (text) => String(text).split(TIMESTAMP)
    .map((part, i) => (i % 2 ? el("span", { className: "nowrap", textContent: part }) : part)).filter((p) => p !== "");

  // A list entry: its text, a note in small type under it (if any), and a button.
  function listEntry(text, note, label, action) {
    const span = el("span", {}, ...withTimes(text));
    if (note) span.append(el("small", { className: "resolved", textContent: note }));
    return el("li", {}, span, button(label, action, { ariaLabel: `${label} ${text}` }));
  }

  const hintItem = (text) => el("li", { className: "hint", textContent: text });

  // ---- the side panel: its parts fold (D49), as the analyst left them in this browser. A part that has
  // what was just asked for opens. Beside its title: how much is in it.
  const PANEL_KEPT = "threatbridge-panel";
  const unfolded = {};
  try { Object.assign(unfolded, JSON.parse(localStorage.getItem(PANEL_KEPT) || "{}")); } catch (_) { /* storage blocked */ }
  for (const part of document.querySelectorAll("#panel > .part")) {
    if (typeof unfolded[part.id] === "boolean") part.open = unfolded[part.id];
    part.querySelector("summary").addEventListener("click", () => {
      unfolded[part.id] = !part.open;                 // as it is once this click has done its work
      try { localStorage.setItem(PANEL_KEPT, JSON.stringify(unfolded)); } catch (_) { /* storage blocked */ }
    });
  }
  // Open the part `id`, and bring it into view unless the analyst is already at work in it.
  function unfold(id) {
    $(id).open = true;
    if (!$(id).contains(document.activeElement)) $("panel").scrollTop += $(id).getBoundingClientRect().top - $("panel").getBoundingClientRect().top;
  }
  const count = (id, text) => { $(`${id}-count`).textContent = typeof text === "number" ? text.toLocaleString("en-US") : text; };

  // An element that acts on a click, and on Enter or Space when it has the focus (D33).
  function clickable(node, action) {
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
  function keepFocus(root, redraw) {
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

  // The analyst's time range (toolbar): sent with every query, which it limits. Blank = open.
  function withRange(params) {
    const lo = $("range-from").value.trim(), hi = $("range-to").value.trim();
    if (lo) params.set("range_from", lo);
    if (hi) params.set("range_to", hi);
    return params;
  }

  // ---- requests: one still running after a second shows its time and can be cancelled ---
  const inFlight = new Set();   // AbortControllers
  let busySince = 0, busyTimer = null;

  function showBusy() {
    const secs = Math.floor((Date.now() - busySince) / 1000);
    $("busy").hidden = !inFlight.size || secs < 1;
    $("busy-text").textContent = `Working… ${secs} s`;
    if (!inFlight.size) { clearInterval(busyTimer); busyTimer = null; }
  }

  // The response read as `read` ("json" or "blob"); an error answer becomes an Error with
  // the server's message, the HTTP status and, of a search that would take very long, how long.
  // Aborted, it ends on the server, too (D43).
  async function request(url, opts, read, controller = new AbortController()) {
    if (!inFlight.size) { busySince = Date.now(); busyTimer = setInterval(showBusy, 250); }
    inFlight.add(controller);
    try {
      const r = await fetch(url, Object.assign({ credentials: "same-origin", signal: controller.signal }, opts || {}));
      if (!r.ok) {
        let body = null;
        try { body = await r.json(); } catch (_) { /* not JSON */ }
        throw Object.assign(new Error((body && body.error) || `HTTP ${r.status}`),
                            { status: r.status, seconds: body && body.seconds, there: body && body.there });
      }
      return await r[read]();
    } catch (err) {
      if (err.name === "AbortError") throw Object.assign(new Error("Cancelled"), { cancelled: true });
      throw err;
    } finally {
      inFlight.delete(controller);
      showBusy();
    }
  }

  const getJSON = (url, opts, controller) => request(url, opts, "json", controller);

  // A query about the map's data, with the analyst's filters (D17). An opened map's own marks
  // (D19), and `extra` fields, go in a POST; otherwise a GET says it all. `as`: the filters and
  // the marks to ask with, for a map being made.
  function ask(path, params, extra, controller, as = { filters, marks: localMap && marks }) {
    if (as.marks || extra) {
      const body = Object.assign(Object.fromEntries(params.entries()), extra || {}, { filters: as.filters });
      if (as.marks) body.marks = as.marks;
      return getJSON(path, { method: "POST", headers: WRITE_HEADERS, body: JSON.stringify(body) }, controller);
    }
    const all = new URLSearchParams(params);
    for (const f of as.filters) all.append("filter", f);
    if (`${all}`.length > 4000) return ask(path, params, {}, controller, as);          // longer than servers take in an address
    return getJSON(`${path}?${all}`, undefined, controller);
  }

  // The same, where only the latest answer counts: asking again gives up the request before it.
  const latest = {};    // what is asked -> its AbortController
  const giveUp = (what) => { if (latest[what]) latest[what].abort(); };
  function askLatest(what, path, params, extra) {
    giveUp(what);
    latest[what] = new AbortController();
    return ask(path, params, extra, latest[what]);
  }

  $("cancel").addEventListener("click", () => { for (const c of inFlight) c.abort(); });

  // What the map shown waits for (D46). Once another map has taken its place (replaceMap), or a
  // newer request for the same thing (`what`) was made, an answer isn't drawn: it ends as an error,
  // `late`, that isn't told.
  let mapNumber = 0;              // goes up with each map
  const forMap = new Set();       // the AbortControllers of its requests
  async function askMap(path, params, what, extra) {
    const number = mapNumber, controller = new AbortController();
    if (what) { giveUp(what); latest[what] = controller; }
    forMap.add(controller);
    const check = (err) => {
      const replaced = number !== mapNumber;
      return replaced || (what && latest[what] !== controller) ? Object.assign(err, { late: true, replaced }) : err;
    };
    try {
      const r = await ask(path, params, extra, controller);
      if (check({}).late) throw new Error("No longer wanted");
      return r;
    } catch (err) {
      throw check(err);
    } finally {
      forMap.delete(controller);
    }
  }

  // Writes to a shared list go one at a time, in the order made, so each answer includes the
  // writes before it (the server may run two at once and answer them in either order).
  const writing = {};   // url -> the last write to it
  let writes = 0;       // how many were made
  function write(url, method, body) {
    writes += 1;
    const payload = JSON.stringify(body);
    const sent = (writing[url] || Promise.resolve()).then(() =>
      getJSON(url, { method, headers: WRITE_HEADERS, body: payload }));
    writing[url] = sent.catch(() => {}).finally(() => { writes += 1; refreshChanges(); });
    return sent;
  }

  // Once a submitted entry is stored, empty its form, unless the analyst has typed something
  // else in it meanwhile.
  function clearForm(ids, submitted) {
    if (ids.every((id, i) => $(id).value.trim() === submitted[i])) for (const id of ids) $(id).value = "";
  }

  // What was changed of what the analysts share, the latest first, and by whom (D56).
  const DID = { mark: "marked", unmark: "unmarked", share: "replaced the shared marks", exclude: "excluded",
                unexclude: "took off the exclude list:", save: "saved the map", delete: "deleted the map",
                pcap: "fetched the packets of" };
  function refreshChanges() {
    getJSON("/api/changes").then((r) => {
      count("changes", r.total);
      $("changes-list").replaceChildren(...r.changes.map((c) => el("li", {}, el("span", {},
        ...withTimes(`${c.by ? `${c.by} ` : ""}${DID[c.did] || c.did} ${c.what}`), el("small", { className: "resolved", textContent: c.at })))));
    }).catch(() => {});
  }

  // Offer `blob` to the analyst as a file called `name`.
  function saveFile(blob, name) {
    const a = el("a", { href: URL.createObjectURL(blob), download: name });
    document.body.append(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(a.href), 60000);
  }

  // ---- placing hosts (D29). A new host goes in free space next to the host it came from;
  // then Fit, automatic, evens out the distances between hosts (hosts the analyst dragged stay
  // where they were put) and brings the whole map into view. Tidy, asked for, lays the whole
  // map out again.
  const PLACE_RING = 110;    // between the rings of places around a host (model units)
  const RING_STEP = 100;     // between the rings of a map laid out: their hosts aren't side by side
  const RING_GAP = 90;       // the least distance between two hosts of such a ring
  const PLACE_GAP = 80;      // the least distance from a new host to any other
  const PLACE_RINGS = 8;
  const PLACE_CLEAR = 20;    // the least distance between a host and a connection from its parent
  const HOST_CLEAR = 11;     // a connection nearer to a host than this passes over it: it is 18 wide
  const SPACING = PLACE_RING;  // the distance Fit keeps between hosts (model units)
  const isPlaced = (n) => n.scratch("_placed") === true;
  const setPlaced = (nodes) => nodes.forEach((n) => { n.scratch("_placed", true); });
  const isPinned = (n) => n.scratch("_pinned") === true;          // dragged by the analyst
  cy.on("dragfree", "node", (e) => { e.target.scratch("_pinned", true); });
  // Fit: the whole map in view, at the map's size now (Cytoscape notices a resized window only
  // a little later).
  const fitView = () => { cy.resize(); measureLabels(); cy.fit(cy.elements().not(OFF), 20); };
  // Cytoscape measures a changed label when it next draws it. Asked before that how big the map is, it
  // goes by the old label, and then cuts the new one to that size: so measure those first.
  const relabelled = cy.collection();
  cy.on("data", "node, edge", (e) => {
    if (e.target.scratch("_label") === e.target.data("label")) return;
    e.target.scratch("_label", e.target.data("label"));
    relabelled.merge(e.target);
  });
  function measureLabels() {
    relabelled.recalculateRenderedStyle(false);
    relabelled.unmerge(relabelled);
  }
  const allInView = () => {
    measureLabels();
    const box = cy.elements().not(OFF).boundingBox(), view = cy.extent();
    return box.x1 >= view.x1 && box.x2 <= view.x2 && box.y1 >= view.y1 && box.y2 <= view.y2;
  };
  // Hosts that came to the map out of sight (D51): how many still are, with a button that brings them into view.
  let unseen = new Set();
  function tellUnseen(more = []) {
    for (const n of more) unseen.add(n.id());
    if (!unseen.size) return;
    const inView = (p) => p.x >= 0 && p.y >= 0 && p.x <= cy.width() && p.y <= cy.height();
    unseen = new Set([...unseen].filter((id) => {
      const n = cy.getElementById(id);
      return n.nonempty() && !n.is(OFF) && !inView(n.renderedPosition());
    }));
    $("unseen").hidden = !unseen.size;
    const many = [...unseen].reduce((sum, id) => sum + (cy.getElementById(id).data("clients") || [id]).length, 0);
    $("unseen-count").textContent = `${many} host(s) outside the view`;
  }
  cy.on("viewport", () => tellUnseen());
  $("unseen-fit").addEventListener("click", () => { fitView(); $("cy").focus(); });      // the button goes
  // Before the map's size changes; call what it returns after. The whole map stays in view if it was;
  // if the analyst had zoomed in, what is in the middle stays there.
  function holdView() {
    const whole = allInView(), height = cy.height();
    return () => {
      cy.resize();
      if (whole) fitView(); else cy.panBy({ x: 0, y: (cy.height() - height) / 2 });
    };
  }

  // Tidy (toolbar, the map's menu): the whole map laid out again. Hosts placed by hand move
  // too, so it asks first when there are any (D37).
  function tidy() {
    const pinned = cy.nodes().filter(isPinned).length;
    if (pinned && !agrees(`Lay out the whole map again? The ${pinned} host${pinned === 1 ? "" : "s"} ` +
                                  "you placed by hand will move too.")) return;
    layoutRings();
  }

  // Rings are stretched to the map's shape, so that a wide map fills a wide view: [across, down].
  function stretch() {
    const shape = Math.min(2, Math.max(0.5, (cy.width() || 1) / (cy.height() || 1)));
    return [Math.max(1, shape), Math.max(1, 1 / shape)];
  }

  // `count` places as far apart as they can be on the ring of radius r around p, from `turn` (0 to 1
  // of the way between two of them) on, clockwise from the right.
  function ringPlaces(p, r, count, turn = 0) {
    const [sx, sy] = stretch(), STEPS = 720, at = [0];
    const point = (i) => ({ x: p.x + r * sx * Math.cos((2 * Math.PI * i) / STEPS), y: p.y + r * sy * Math.sin((2 * Math.PI * i) / STEPS) });
    for (let i = 1; i <= STEPS; i++) {
      const u = point(i - 1), v = point(i);
      at.push(at[i - 1] + Math.hypot(v.x - u.x, v.y - u.y));
    }
    const places = [];
    for (let k = 0, i = 0; k < count; k++) {
      const want = (at[STEPS] * (k + turn)) / count;
      while (at[i + 1] < want) i++;
      places.push(point(i + (want - at[i]) / (at[i + 1] - at[i])));
    }
    return places;
  }
  const ringLength = (r) => { const [sx, sy] = stretch(); return 2 * Math.PI * r * Math.sqrt((sx * sx + sy * sy) / 2); };

  // Places for `count` hosts in a ring around the middle, turned, and each moved a little where there is
  // room, so that their connections to it pass as far as can be from the hosts at `taken`, inside the
  // ring; if some must pass over one, as few as can be.
  function ringClear(r, count, taken) {
    const middle = { x: 0, y: 0 }, STEPS = Math.max(360, 24 * count), wide = STEPS / count;
    if (!taken.length || taken.length * STEPS > 4e5) return ringPlaces(middle, r, count);
    const fine = ringPlaces(middle, r, STEPS), room = fine.map((q) => Math.min(...taken.map((o) => segmentDistance(o, middle, q))));
    const most = Math.max(0, Math.floor((wide - (PLACE_GAP * 1.05 * STEPS) / ringLength(r)) / 2));      // still PLACE_GAP apart
    let best = null;
    for (const clear of [4 * HOST_CLEAR, 3 * HOST_CLEAR, 2 * HOST_CLEAR, HOST_CLEAR]) {
      for (let turn = 0; turn < wide; turn += Math.max(1, Math.floor(wide / 24))) {
        let over = 0;
        const places = [...Array(count).keys()].map((k) => {
          const want = Math.round(turn + k * wide), at = (d) => (want + d + STEPS) % STEPS;
          for (let d = 0; d <= most; d++) for (const i of [at(d), at(-d)]) if (room[i] >= clear) return fine[i];
          over += 1;
          return fine[at(0)];
        });
        if (!over) return places;
        if (clear === HOST_CLEAR && (!best || over < best.over)) best = { over, places };
      }
    }
    return best.places;
  }

  // The whole map laid out: the IOC host in the middle (without one, the host with the most
  // connections), the hosts connected to it in rings around it, each further host next to the one
  // it came from, outwards; then the view fitted to it. In a ring the hosts are in the order of
  // first contact, and those with most connections of their own are in the outermost, where they
  // have room. What the marks hide is left out (and keeps its place).
  function layoutRings() {
    const shown = cy.elements().not(OFF), nodes = shown.nodes();
    if (nodes.empty()) return;
    nodes.forEach((n) => { n.scratch("_placed", false); n.scratch("_pinned", false); });
    const near = new Map(nodes.map((n) => [n.id(), n.neighborhood("node").and(nodes).length]));
    const root = nodes.filter("[?root]").nonempty() ? nodes.filter("[?root]")[0] : nodes.max((n) => near.get(n.id())).ele;
    const place = (n, pos) => { n.position(pos); n.scratch("_placed", true); };
    place(root, { x: 0, y: 0 });
    const first = (n) => n.data("anchor") || "\uffff";
    const peers = root.neighborhood("node").and(nodes).filter((n) => n.id() !== root.id())
      .sort((a, b) => near.get(a.id()) - near.get(b.id()) || first(a).localeCompare(first(b)) || a.id().localeCompare(b.id())).toArray();
    // SPACING apart in a ring, or a little less where that saves a ring.
    const holds = (r, gap) => Math.max(1, Math.floor(ringLength(r) / gap));
    const rings = (gap) => { let n = 0; for (let left = peers.length; left > 0; n++) left -= holds(SPACING + n * RING_STEP, gap); return n; };
    const gap = rings(RING_GAP) < rings(SPACING) ? RING_GAP : SPACING;
    const taken = [];
    for (let r = SPACING; peers.length; r += RING_STEP) {
      const here = peers.splice(0, holds(r, gap))
        .sort((a, b) => first(a).localeCompare(first(b)) || a.id().localeCompare(b.id()));
      const places = ringClear(r, here.length, taken);
      here.forEach((n, i) => place(n, places[i]));
      taken.push(...places);
    }
    const further = nodes.filter((n) => !isPlaced(n));
    placeNew(further, nodes);
    if (further.nonempty()) settle();
    fitView();
  }

  // Fit's spacing: hosts closer than SPACING push apart, and connected hosts too far apart pull
  // together, a little each round, until little moves. Too far is 1.5 SPACING, or for a host with
  // many connections the size of the rings they need. Hosts the analyst dragged stay put; the
  // others make room around them.
  function settle(rounds = 80) {
    const nodes = cy.nodes().not(OFF);
    if (nodes.length < 2) return;
    const at = new Map(nodes.map((n, i) => [n.id(), i]));
    const x = nodes.map((n) => n.position("x")), y = nodes.map((n) => n.position("y"));
    const fixed = nodes.map(isPinned);
    const joined = cy.edges().not(OFF).map((e) => [at.get(e.source().id()), at.get(e.target().id())])
      .filter(([a, b]) => a !== undefined && b !== undefined && a !== b);
    const [sx, sy] = stretch(), linked = new Float64Array(x.length);
    for (const [i, j] of joined) { linked[i] += 1; linked[j] += 1; }
    const reach = joined.map(([i, j]) => SPACING * 1.5 * Math.max(1, Math.sqrt(Math.max(linked[i], linked[j]) / (Math.PI * sx * sy))));
    const share = (i, j) => (fixed[i] ? 0 : fixed[j] ? 1 : 0.5);   // how much of a push i takes
    for (let r = 0; r < rounds; r++) {
      const dx = new Float64Array(x.length), dy = new Float64Array(x.length);
      const cells = new Map();
      x.forEach((_, i) => {
        const k = `${Math.floor(x[i] / SPACING)},${Math.floor(y[i] / SPACING)}`;
        if (!cells.has(k)) cells.set(k, []);
        cells.get(k).push(i);
      });
      x.forEach((_, i) => {
        const cxi = Math.floor(x[i] / SPACING), cyi = Math.floor(y[i] / SPACING);
        for (let a = cxi - 1; a <= cxi + 1; a++) {
          for (let b = cyi - 1; b <= cyi + 1; b++) {
            for (const j of cells.get(`${a},${b}`) || []) {
              if (j <= i) continue;
              let ux = x[j] - x[i], uy = y[j] - y[i];
              const d = Math.hypot(ux, uy);
              if (d >= SPACING) continue;
              if (d < 1e-6) { ux = Math.cos(i + j); uy = Math.sin(i + j); } else { ux /= d; uy /= d; }
              const push = SPACING - d;
              dx[i] -= ux * push * share(i, j); dy[i] -= uy * push * share(i, j);
              dx[j] += ux * push * share(j, i); dy[j] += uy * push * share(j, i);
            }
          }
        }
      });
      for (const [k, [i, j]] of joined.entries()) {
        const ux = x[j] - x[i], uy = y[j] - y[i], d = Math.hypot(ux / sx, uy / sy);
        if (d <= reach[k]) continue;
        const pull = (d - reach[k]) * 0.2 / d;
        dx[i] += ux * pull * share(i, j) * 2; dy[i] += uy * pull * share(i, j) * 2;
        dx[j] -= ux * pull * share(j, i) * 2; dy[j] -= uy * pull * share(j, i) * 2;
      }
      let moved = 0;
      x.forEach((_, i) => {
        if (fixed[i]) return;
        const step = Math.hypot(dx[i], dy[i]), cap = Math.min(1, (SPACING / 2) / (step || 1)) * 0.5;
        x[i] += dx[i] * cap; y[i] += dy[i] * cap;
        moved = Math.max(moved, step * cap);
      });
      if (moved < 0.5) break;
    }
    cy.batch(() => nodes.forEach((n, i) => { if (!fixed[i]) n.position({ x: x[i], y: y[i] }); }));
  }

  // After the map changed: a new map laid out in rings, or its new hosts placed; then Fit. When another
  // analyst's change did it (`theirs`, D51), nothing on the map moves, nor does the view.
  function relayout(theirs) {
    showStrip();
    markFlags();
    regroup();
    const drawn = cy.nodes().not(OFF), fresh = drawn.filter((n) => !isPlaced(n));
    if (fresh.nonempty()) {
      if (fresh.length === drawn.length) {
        layoutRings();
      } else {
        placeNew(fresh);
        if (theirs) tellUnseen(fresh);
        else { settle(); fitView(); }
      }
    }
    refreshMachines(theirs).catch(() => {});
    widen().catch(fail);
  }

  // ---- a host's ordinary clients drawn as one (D53): GROUP_LEAST or more that the server says do what the
  // others do, on the map only for their connection to it, and nothing else about them known: not marked,
  // on a path, a beacon, a long connection or expanded. Only hosts not on the map yet are grouped: one
  // that is drawn stays, until the analyst asks for the group. The hosts and their connections are still
  // there, not drawn (class "grouped"); a group is one more host and connection, with "clients" for data.
  const GROUP_LEAST = 20;
  const seats = new Map();       // group -> its place, {position, pinned}: for one that comes back
  const groupId = (g) => ["group", g.host, g.outside ? "outside" : "", g.look].join("|");
  const seatOf = (n) => (isPlaced(n) ? { position: Object.assign({}, n.position()), pinned: isPinned(n) } : null);
  const groupText = (n) => n.data("label");

  // The groups drawn and their places; one of them by its id; a saved map's, if well formed.
  const groupSeats = () => new Map(cy.nodes("[?clients]").map((n) => [n.id(), seatOf(n)]));
  const groupNamed = (id) => { const [, host, outside, look] = id.split("|"); return { host, outside: Boolean(outside), look }; };
  function savedSeat(g) {
    if (!g || !isText(g.host) || !["", "suspect", "suspect called-back"].includes(g.look)) return;
    const position = savedPlace(g.position);
    seats.set(groupId(g), position && { position, pinned: g.pinned === true });
  }

  // The group a connection's source belongs to, null if to none.
  function groupOf(e) {
    const n = e.source(), d = n.data();
    if (!e.data("client") || e.data("beacon") || e.data("long") || e.is(".mark-hidden, .marked, .joining, .attack, .route") ||
        isPlaced(n) || n.scratch("_apart") || d.root || d.compromised || d.expandedIn || d.expandedOut ||
        linksOf(n).not(".mark-hidden").length !== 1) return null;
    const look = ["suspect", "called-back"].filter((c) => e.hasClass(c)).join(" ");
    return { host: e.target().id(), outside: Boolean(d.outside), look };
  }

  // Draw the groups there are now. Whether that adds something to what is drawn, or takes something away.
  function regroup() {
    const found = new Map(), inside = new Set();
    for (const e of links("[?client]")) {
      const g = groupOf(e), id = g && groupId(g);
      if (!g) continue;
      if (!found.has(id)) found.set(id, Object.assign(g, { edges: [] }));
      found.get(id).edges.push(e);
    }
    for (const [id, g] of found) {
      if (g.edges.length < (seats.has(id) || cy.getElementById(id).nonempty() ? 2 : GROUP_LEAST)) found.delete(id);
      else for (const e of g.edges) inside.add(e.source().id());
    }
    let changed = false;
    cy.batch(() => {
      for (const n of hosts()) {
        if (inside.has(n.id()) === n.hasClass("grouped")) continue;
        n.union(linksOf(n)).toggleClass("grouped", inside.has(n.id()));
        changed = true;
      }
      const gone = cy.nodes("[?clients]").filter((n) => !found.has(n.id()));
      for (const n of gone) seats.set(n.id(), seatOf(n));
      for (const [id, g] of found) {
        const [node, edge] = groupData(id, g), old = cy.getElementById(id);
        if (old.nonempty()) {
          for (const [x, d] of [[old, node], [cy.getElementById(edge.id), edge]]) {
            if (Object.keys(d).some((k) => JSON.stringify(d[k]) !== JSON.stringify(x.data(k)))) x.data(d);
          }
          continue;
        }
        // It comes where it was, or where these clients were when their connections looked otherwise.
        const same = groupId(Object.assign({}, g, { look: "" }));
        const before = seats.has(id) ? id : [...seats.keys()].reverse().find((x) => x.startsWith(same) && seats.get(x));
        const n = cy.add({ group: "nodes", data: node }), seat = seats.get(before);
        cy.add({ group: "edges", data: edge, classes: g.look });
        if (seat) { n.position(seat.position); setPlaced(n); n.scratch("_pinned", seat.pinned); }
        seats.delete(before);
        changed = true;
      }
      gone.remove();
    });
    lightGroups();
    return changed;
  }

  // What a group and its connection show: of all its hosts together.
  function groupData(id, g) {
    const each = g.edges.map((e) => e.data()), times = (k) => each.map((d) => d[k]).filter((t) => t).sort();
    const volumes = each.map((d) => d.bytes).filter((v) => v != null), used = new Map();
    for (const d of each) for (const port of d.ports) used.set(port, (used.get(port) || 0) + 1);
    const all = { count: each.reduce((sum, d) => sum + d.count, 0), bytes: volumes.length ? volumes.reduce((a, b) => a + b) : null,
                  ports: [...used].sort((a, b) => b[1] - a[1] || a[0] - b[0]).slice(0, 5).map(([port]) => port),
                  protocols: [...new Set(each.flatMap((d) => d.protocols))].sort(),
                  first_seen: times("first_seen")[0], last_seen: times("last_seen").pop(),
                  open_from: times("open_from")[0], open_to: times("open_to").pop() };
    const clients = g.edges.map((e) => e.source().id()).sort((a, b) => a.localeCompare(b, "en", { numeric: true }));
    const node = { id, clients, host: g.host, outside: g.outside, look: g.look, anchor: all.open_from || all.first_seen || null,
                   label: `${clients.length} ${g.outside ? "outside " : ""}clients`,
                   depth: Math.min(...g.edges.map((e) => e.source().data("depth") ?? 1e9)) };
    return [node, Object.assign({ id: `${id}->${g.host}`, source: id, target: g.host, direction: "in", clients }, shown(all))];
  }

  // A group is lit up when one of its hosts is, and faded when they all are.
  function lightGroups() {
    for (const n of cy.nodes("[?clients]")) {
      const members = cy.collection(n.data("clients").map((ip) => cy.getElementById(ip)[0]).filter((m) => m));
      for (const [x, of] of [[n, members], [n.connectedEdges(), members.connectedEdges("[!clients]")]]) {
        for (const c of ["up", "down", "line-selected"]) x.toggleClass(c, of.is(`.${c}`));
        x.toggleClass("faded", of.not(".faded").empty());
      }
    }
  }

  // Whatever changed a host or a connection may take it out of its group: at once, moving nothing else.
  let groupsWaiting = false;
  cy.on("add remove data class", "node[!clients], edge[!clients]", () => {
    if (groupsWaiting) return;
    groupsWaiting = true;
    queueMicrotask(() => { groupsWaiting = false; if (regroup()) relayout(true); });
  });

  // What stands for a host or a connection on the map: its group's, if it is in one.
  const groupWith = (ip) => cy.nodes("[?clients]").filter((n) => n.data("clients").includes(ip));
  const faceOf = (x) => (!x.hasClass("grouped") ? x : x.isNode() ? groupWith(x.id()) : groupWith(x.source().id()).connectedEdges());

  // A host out of its group, chosen. The others stay where they are, and the whole map in view if it was.
  function takeOut(ip) {
    const n = cy.getElementById(ip);
    if (n.empty()) return;
    if (n.hasClass("grouped")) {
      const whole = allInView();
      n.scratch("_apart", true);
      relayout(true);
      if (whole && !allInView()) fitView();
    }
    chooseHost(n);
  }

  // Every host of a group on its own; and back again, those that would be in one.
  function openGroup(n) {
    const what = `${groupText(n)} of ${n.data("host")}`;
    for (const ip of n.data("clients")) cy.getElementById(ip).scratch("_apart", true);
    relayout();
    seats.delete(n.id());
    setStatus(`Showing each of the ${what}`);
  }

  // A host's clients that are drawn each on its own and could be in a group, by group; those the analyst dragged stay.
  function groupable(host) {
    const found = new Map();
    for (const e of links("[?client]").filter((x) => x.target().id() === host && !isPinned(x.source()))) {
      const n = e.source(), was = [n.scratch("_placed"), n.scratch("_apart")];
      n.scratch("_placed", false); n.scratch("_apart", false);
      const g = groupOf(e), id = g && groupId(g);
      n.scratch("_placed", was[0]); n.scratch("_apart", was[1]);
      if (g) found.set(id, [...(found.get(id) || []), n]);
    }
    for (const [id, all] of found) {
      const apart = all.filter((n) => !n.hasClass("grouped"));
      if (all.length < GROUP_LEAST || !apart.length) found.delete(id); else found.set(id, apart);
    }
    return [...found.values()].flat();
  }

  function gather(host) {
    const apart = groupable(host);
    for (const n of apart) { n.scratch("_placed", false); n.scratch("_apart", false); }
    relayout();
    settle();
    fitView();
    setStatus(`Grouped ${apart.length} clients of ${host}`);
  }

  // How many of a host's clients are drawn as one, for the status line; "" if none are.
  function groupedText(ip) {
    const many = cy.nodes("[?clients]").filter((n) => n.data("host") === ip).map((n) => n.data("clients").length);
    return many.length ? `; ${many.reduce((a, b) => a + b)} ordinary clients drawn as ${many.length === 1 ? "one" : many.length}` : "";
  }

  function groupDetails(n) {
    detailsFor = n.id();
    const d = n.connectedEdges().data(), host = n.data("host");
    showDetails([
      ["Clients of", host], ["Hosts", n.data("clients").length], ...(n.data("outside") ? [["Outside addresses", "yes"]] : []),
      ["First contact", d.open_from || d.first_seen], ["Last contact", d.open_to || d.last_seen], ["Connections", d.count],
      ["Bytes", bytesText(d.bytes)], ["Top dst ports", d.ports.join(", ")], ["Protocols", d.protocols.map(protocolName).join(", ")]]);
    $("detail-body").append(el("ul", { className: "entries clients" }, ...n.data("clients").map((ip) => {
      const m = cy.getElementById(ip), e = cy.getElementById(`${ip}->${host}`), name = shortName(m);
      return listEntry(ip, [name, `${e.data("count")} flow(s)`, volume(e.data("bytes"))].filter((t) => t).join(" · "), "Show", () => takeOut(ip));
    })));
  }

  function groupMenu(n, x, y, fromKeyboard) {
    groupDetails(n);
    showMenu(x, y, [
      { title: `${groupText(n)} of ${n.data("host")}` },
      { label: "Show each host", action: () => openGroup(n) },
      { label: "Remove from map", action: () => removeGroup(n) },
    ], fromKeyboard);
  }

  function removeGroup(n) {
    const clients = n.data("clients");
    if (!agrees(`Remove these ${groupText(n)} of ${n.data("host")} from the map?`)) return;
    for (const ip of clients) {
      queries.push({ op: "remove", ip });
      cy.getElementById(ip).remove();
    }
    regroup();
    seats.delete(n.id());
    settle();
    fitView();
  }

  // Distance from point p to the segment a-b.
  function segmentDistance(p, a, b) {
    const dx = b.x - a.x, dy = b.y - a.y, len2 = dx * dx + dy * dy;
    const t = len2 ? Math.max(0, Math.min(1, ((p.x - a.x) * dx + (p.y - a.y) * dy) / len2)) : 0;
    return Math.hypot(p.x - a.x - t * dx, p.y - a.y - t * dy);
  }

  // Each new host goes on the nearest free place around a host already placed that it is
  // connected to (the one fewest hops from the IOC host), first on the side away from that
  // host's own connections; hosts connected to none, or to one with no free place around it, go
  // around the map. A place is free if no host is near it, and neither its connection to the
  // parent nor the parent's other connections pass near a host. Fit (settle, fitView) follows.
  function placeNew(fresh, among = cy.nodes().not(OFF)) {
    if (fresh.empty()) return;
    const cell = (v) => Math.floor(v / PLACE_GAP);
    const grid = new Map();
    const put = (pos) => {
      const k = `${cell(pos.x)},${cell(pos.y)}`;
      if (!grid.has(k)) grid.set(k, []);
      grid.get(k).push(pos);
    };
    const free = (pos) => {
      for (let i = cell(pos.x) - 1; i <= cell(pos.x) + 1; i++) {
        for (let j = cell(pos.y) - 1; j <= cell(pos.y) + 1; j++) {
          for (const q of grid.get(`${i},${j}`) || []) if (Math.hypot(q.x - pos.x, q.y - pos.y) < PLACE_GAP) return false;
        }
      }
      return true;
    };
    const before = new Set();
    among.forEach((n) => { if (isPlaced(n)) { before.add(n.id()); put(n.position()); } });
    // Away from the parent's connections placed before; straight down if it has none.
    const away = new Map();
    const direction = (parent) => {
      if (!away.has(parent.id())) {
        const old = parent.neighborhood("node").filter((m) => before.has(m.id()));
        const p = parent.position();
        let dx = 0, dy = 0;
        old.forEach((m) => { dx += p.x - m.position("x"); dy += p.y - m.position("y"); });
        away.set(parent.id(), Math.hypot(dx, dy) > 1e-6 ? Math.atan2(dy, dx) : Math.PI / 2);
      }
      return away.get(parent.id());
    };
    // The places of each parent's connected hosts: its connections run to them.
    const spokes = new Map();
    const spokesOf = (parent) => {
      if (!spokes.has(parent.id())) {
        spokes.set(parent.id(), parent.neighborhood("node").filter((m) => before.has(m.id())).map((m) => m.position()));
      }
      return spokes.get(parent.id());
    };
    const clear = (pos, parent) => {
      const c = parent.position();
      return spokesOf(parent).every((q) => segmentDistance(q, c, pos) >= PLACE_CLEAR &&
                                           segmentDistance(pos, c, q) >= PLACE_CLEAR);
    };
    const near = (parent) => {
      const p = parent.position(), want = direction(parent), spots = [];
      for (let k = 1; k <= PLACE_RINGS; k++) {
        const r = PLACE_RING * k, count = Math.max(8, Math.round((2 * Math.PI * r) / PLACE_GAP));
        for (let i = 0; i < count; i++) {
          const a = want + (2 * Math.PI * i) / count;
          const off = Math.abs(Math.atan2(Math.sin(a - want), Math.cos(a - want)));
          const round = (v) => Math.round(v * 100) / 100;
          spots.push({ x: round(p.x + r * Math.cos(a)), y: round(p.y + r * Math.sin(a)),
                       rank: [off > Math.PI * 0.55 ? 1 : 0, k, off] });
        }
      }
      spots.sort((u, v) => u.rank[0] - v.rank[0] || u.rank[1] - v.rank[1] || u.rank[2] - v.rank[2]);
      return spots.find((pos) => free(pos) && clear(pos, parent));
    };
    // Around the map as it was: the first free place on the smallest ring that has it all inside.
    let round = null;
    const aside = () => {
      if (!round) {
        const pts = [...grid.values()].flat(), [sx, sy] = stretch();
        if (!pts.length) return { x: 0, y: 0 };
        const mid = (v) => (Math.min(...v) + Math.max(...v)) / 2;
        round = { x: mid(pts.map((q) => q.x)), y: mid(pts.map((q) => q.y)) };
        round.r = Math.max(...pts.map((q) => Math.hypot((q.x - round.x) / sx, (q.y - round.y) / sy)));
      }
      for (let r = round.r + PLACE_RING; ; r += PLACE_RING) {
        const pos = ringPlaces(round, r, Math.max(4, Math.floor(ringLength(r) / SPACING))).find(free);
        if (pos) return pos;
      }
    };
    let left = fresh;
    const added = [];
    while (left.nonempty()) {
      const ready = left.filter((n) => n.neighborhood("node").some(isPlaced));
      for (const n of (ready.nonempty() ? ready : left.slice(0, 1))) {
        const parents = n.neighborhood("node").filter(isPlaced);
        const parent = parents.empty() ? null : parents.min((m) => m.data("depth") ?? 1e9).ele;
        const pos = (parent && near(parent)) || aside();
        n.position({ x: pos.x, y: pos.y });
        n.scratch("_placed", true);
        put(pos);
        if (parent) spokesOf(parent).push({ x: pos.x, y: pos.y });
        added.push(n);
      }
      left = left.filter((n) => !isPlaced(n));
    }
  }

  // ---- names (D47) and machines behind addresses (D27): what each host was called at its time, from
  // the hosts file and the evidence, and whether it is an outside address; from DHCP evidence, the
  // machine it was then, and whether its address changed hands in the time range.
  let machinesAsked = 0;
  const hasLeases = () => Boolean(cfg.case && cfg.case.leases);
  const hasLogons = () => Boolean(cfg.case && cfg.case.logons);   // D28: accounts from Windows events
  // Whether a machine's lease, or that there is none, rests on a local time read as UTC.
  const readAsUtc = (m) => cfg.case && cfg.case.dhcp_read_as_utc.length &&
    (!m || m.sources.some((s) => cfg.case.dhcp_read_as_utc.includes(s)));
  const machineText = (m) => (m ? `${m.name || "no name"} (${m.mac})` : "unknown");

  // A host's name as the map has room for it, "" if it has none. Of an inside host's, the first
  // part: "dc01" of dc01.corp.example. An outside host's keeps its end, which says whose it is:
  // login.microsoft.com.evil.example isn't Microsoft's.
  const NAME_SHOWN = 22;
  function shorten({ names, outside }) {
    if (!names || !names.length) return "";
    const full = names[0].name, name = outside || /^[\d.]+$/.test(full) ? full : full.split(".")[0];
    if (name.length <= NAME_SHOWN) return name;
    return outside ? `…${name.slice(1 - NAME_SHOWN)}` : `${name.slice(0, NAME_SHOWN - 1)}…`;
  }
  const shortName = (n) => shorten(n.data());
  // Names in evidence may be an attacker's choice: the address is always there, too.
  const hostLabel = (n) => [shortName(n), n.id()].filter((t) => t).join("\n");

  // What /api/machines says of hosts [{ip, time}].
  async function machinesOf(hosts) {
    const body = Object.assign({ hosts }, Object.fromEntries(withRange(new URLSearchParams())));
    return (await getJSON("/api/machines", { method: "POST", headers: WRITE_HEADERS, body: JSON.stringify(body) })).hosts;
  }

  // Also takes away what the exclude list covers. Those hosts.
  async function refreshMachines(theirs) {
    const asked = ++machinesAsked;
    const found = await machinesOf(hosts().map((n) => ({ ip: n.id(), time: n.data("anchor") || null })));
    if (asked !== machinesAsked) return [];       // the map changed meanwhile: a newer answer comes
    // Drawn by an answer that was on its way when the exclude list changed.
    const gone = drop(new Set(found.filter((h) => h.excluded).map((h) => h.ip)), theirs);
    if (gone.length) setStatus(`On the exclude list, and left out: ${some(gone)}`);
    const whole = allInView();
    cy.batch(() => {
      for (const h of found) {
        const n = cy.getElementById(h.ip);
        if (n.empty()) continue;
        n.data({ machine: h.machine, shared: h.machines > 1, names: h.names, outside: h.outside });
        n.data("label", hostLabel(n));
      }
    });
    if (whole && !theirs && !allInView()) fitView();         // longer labels at the edge
    if (detailsFor) refreshDetails(detailsFor);
    return gone;
  }

  // A host of the map. `first` to `last` (or only `first`): when what is being drawn reaches it.
  function addNode(ip, first, extra, last) {
    let n = cy.getElementById(ip);
    if (n.empty()) {
      n = cy.add({ group: "nodes", data: Object.assign(
        { id: ip, label: ip, anchor: first, compromised: compromised.has(ip) }, extra || {}) });
    }
    if (first) contact(n, first, last && last > first ? last : first);
    return n;
  }

  // A host keeps its first contact on the map ("anchor") and its last ("last", when later):
  // expanding it looks from a Window before the one to a Window after the other.
  function contact(n, first, last) {
    const known = n.data("anchor");
    const latest = [known, n.data("last"), last].filter((x) => x).sort().pop();
    if (!known || first < known) n.data("anchor", first);
    if (latest > n.data("anchor")) n.data("last", latest);
  }

  const contacts = (n) => [n.data("anchor"), n.data("last")].filter((x) => x);
  // As told to the analyst: the last only when it is a minute or more after the first.
  const contactsShown = (n) => contacts(n).filter((t, i, all) => !i || Date.parse(t) - Date.parse(all[0]) >= 60000);

  // An edge's data: what the queries said of it ("full"), and what is shown, the same until the
  // marks narrow it to its marked and suspect flows (shown()). full.whole: it counts every flow
  // open from open_from to open_to, not only those of a path or a threat line.
  function edgeData(src, dst, direction, found) {
    const { count, bytes, ports, protocols, first_seen, last_seen, sensors } = found;
    // When its flows were open; Security Onion goes by when they started.
    const full = { count, bytes, ports, protocols, first_seen, last_seen,
                   open_from: found.open_from || first_seen, open_to: found.open_to || last_seen,
                   sensors: sensors || [], whole: found.whole !== false };
    if (!full.whole && found.within && found.within.length > 1) full.within = found.within;      // the times between are not of the line
    return Object.assign({ id: `${src}->${dst}`, source: src, target: dst, direction, full }, shown(full));
  }

  function shown(d) {
    return { count: d.count, bytes: d.bytes, ports: d.ports, protocols: d.protocols, sensors: d.sensors || [], first_seen: d.first_seen,
             last_seen: d.last_seen, open_from: d.open_from, open_to: d.open_to, logBytes: Math.log10((d.bytes || 0) + 1),
             label: `${d.count}${d.ports.length ? " · " + d.ports.join(",") : ""}` };
  }

  // Draw a connection, or add what a query found of it to what is drawn. `range`: the time the
  // query looked at, if it counted every flow there. The answer that takes in the other stands; if
  // neither does, the connection is asked for again over both (widen), and shows the most known of
  // it meanwhile.
  function mergeEdge(src, dst, direction, found, range) {
    const data = edgeData(src, dst, direction, Object.assign({}, found, { whole: Boolean(range) }));
    const e = cy.getElementById(data.id);
    if (e.empty()) return cy.add({ group: "edges", data });
    const was = e.data("full"), now = data.full;
    const inside = (d, from, to) => from <= d.open_from && d.open_to <= to;
    if (!was.open_from || (range && inside(was, ...range))) {
      e.removeData("kept");
      e.data(data);
      hidingDue();
    } else if (!was.whole || !inside(now, was.open_from, was.open_to)) {
      const least = (k) => [was[k], now[k]].sort()[0], most = (k) => [was[k], now[k]].sort()[1];
      const both = (k) => [...new Set([...was[k], ...now[k]])];
      const full = { count: Math.max(was.count, now.count), bytes: Math.max(was.bytes || 0, now.bytes || 0) || null, ports: both("ports"), protocols: both("protocols"), sensors: both("sensors"),
                     first_seen: least("first_seen"), last_seen: most("last_seen"),
                     open_from: least("open_from"), open_to: most("open_to"), whole: false };
      e.removeData("kept");
      e.data(Object.assign({ full }, shown(full)));
      toWiden.add(data.id);
      hidingDue();
    }
    return e;
  }

  // The times the flows it counts were open in, if that isn't all from open_from to open_to: those of the marked and
  // suspect ones, or of a threat line.
  const withinOf = (e) => (e.data("kept") || e.data("full")).within || null;

  const toWiden = new Set();      // connections to ask for again, over all the time they are drawn for
  async function widen() {
    const edges = cy.edges().filter((e) => toWiden.has(e.id()));
    toWiden.clear();
    if (edges.empty()) return;
    const r = await askMap("/api/edges", new URLSearchParams(), null, { edges: drawn(edges) });
    if (r.incomplete.length && queries.length) queries[queries.length - 1].incomplete = r.incomplete;
    tellIncomplete();
    cy.batch(() => {
      for (const found of r.edges) {
        const e = cy.getElementById(`${found.source}->${found.target}`);
        if (found.count && e.nonempty()) mergeEdge(found.source, found.target, e.data("direction"), found, [found.from, found.to]);
      }
    });
  }

  // ---- protocol filter: edges carrying the chosen protocol glow, the others fade -----------
  const protocolSelect = $("protocol");

  function applyProtocol() {
    const want = protocolSelect.value;
    cy.batch(() => {
      cy.edges().removeClass("proto-hit proto-dim");
      if (!want) return;
      for (const e of cy.edges().not(".mark-hidden")) {
        e.addClass(e.data("protocols").includes(want) ? "proto-hit" : "proto-dim");
      }
    });
    $("apply-protocol").disabled = !want;
  }

  // The drop-down lists every protocol on the map's edges, by name. A choice holds until
  // another is made (or Clear): while no edge carries it, it says so, and every edge fades.
  function refreshProtocols() {
    const found = new Set(cy.edges().not(".mark-hidden").map((e) => e.data("protocols")).flat());
    const chosen = protocolSelect.value;
    const options = [...found].sort((a, b) => protocolName(a).localeCompare(protocolName(b)))
      .map((p) => new Option(protocolName(p), p));
    if (chosen && !found.has(chosen)) options.unshift(new Option(`${protocolName(chosen)} (not on the map)`, chosen));
    protocolSelect.replaceChildren(new Option("All", ""), ...options);
    protocolSelect.value = chosen;
    applyProtocol();
  }

  // Once per change to the map, however many edges it added, removed or updated.
  let protocolsDue = false;
  cy.on("add remove data", "edge", () => {
    if (protocolsDue) return;
    protocolsDue = true;
    queueMicrotask(() => { protocolsDue = false; refreshProtocols(); });
  });
  protocolSelect.addEventListener("change", refreshProtocols);

  function clearHighlight() {
    cy.elements().removeClass("up down line-selected faded");
    lightGroups();
    shownLine = null;
  }

  function focus(elements) {
    clearHighlight();
    cy.elements().not(elements).addClass("faded");
    lightGroups();
  }

  // ---- the queries the map is built from: each is logged, to re-run with the filters -------
  // The toolbar's Window, N and peer order, as a query uses them.
  function settingsNow() {
    return { window: $("window").value.trim(), limit: $("limit").value.trim(), order: $("order").value };
  }

  // direction "in": peer -> host; "out": host -> peer. time: "before" its last contact or "after"
  // its first; by default inbound looks back and outbound forward.
  const defaultTime = (direction) => (direction === "in" ? "before" : "after");

  // Where a map with no time typed starts looking, in the box for it.
  function showBlankTime() {
    if (cfg.case) $("ts").placeholder = `blank = ${$("direction").value === "out" ? "start" : "end"} of data`;
  }
  $("direction").addEventListener("change", showBlankTime);

  // The directions of a query: "both" is two of them (D48).
  const directions = (direction) => (direction === "both" ? ["in", "out"] : [direction]);

  async function expand(ip, direction, time) {
    const node = cy.getElementById(ip);
    const [anchor, last] = node.nonempty() ? contacts(node) : [$("ts").value.trim()];
    const asked = directions(direction).map((way) => Object.assign(
      { op: "expand", ip, direction: way, time: time || defaultTime(way), anchor, last }, settingsNow()));
    sayAsking(asked);
    const found = [];
    for (const q of asked) {
      const r = await logged(q);
      draw(q, r);
      found.push(r);
    }
    relayout();
    setStatus(expansionText(found) + groupedText(ip), false, found.some((r) => r.truncated));
  }

  function sayAsking(asked) {
    const ways = asked.map((q) => `${q.direction === "in" ? "inbound" : "outbound"} ` +
                                  `(${(q.time || defaultTime(q.direction)) === "before" ? "past" : "future"})`);
    setStatus(`Querying ${ways.join(" and ")} for ${asked[0].ip}…`);
  }

  // Log a query of the map shown, and get its answer. One that fails leaves the log, unless the
  // map made since with other filters has it (requery).
  async function logged(q, what) {
    const log = queries;
    log.push(q);
    try {
      return await answerTo(q, (path, fields) => askMap(path, params(fields), what));
    } catch (err) {
      if (!err.replaced && log.includes(q)) log.splice(log.indexOf(q), 1);
      throw err;
    }
  }

  // A request's parameters, with the time range; those with nothing in them left out.
  const params = (fields) => withRange(new URLSearchParams(Object.entries(fields).filter(([, v]) => v)));

  // What the server answers to a logged query, asked with get(path, fields); null if it is nothing
  // to ask.
  async function answerTo(q, get) {
    switch (q.op) {
      case "root": {
        // The server says what the host's address and time are; its time bounds the SOC pivots.
        const looksBack = (q.time || defaultTime(q.direction)) === "before";
        const { ip, anchor } = await get("/api/resolve", { ip: q.ip, direction: looksBack ? "in" : "out", ts: q.ts });
        return answerTo(Object.assign({}, q, { op: "expand", ip, anchor }), get);
      }
      case "expand":
        return get("/api/neighbors", { ip: q.ip, direction: q.direction, time: q.time || defaultTime(q.direction),
                                       window: q.window, limit: q.limit, order: q.order, ts: q.anchor, ts_last: q.last });
      case "threatline": return get("/api/threatline", { a: q.a, b: q.b, from: q.from, to: q.to, window: q.window });
      case "routes": return get("/api/paths", { src: q.src, dst: q.dst, window: q.window, src_time: q.src_time,
                                                dst_time: q.dst_time });
      case "contacts": return get("/api/contacts", { target: q.target, limit: q.limit });
      // One connection: added from a list, or of a map saved before filters (version 1), as drawn.
      case "edge": return get("/api/edge", { src: q.source, dst: q.target, from: q.from, to: q.to });
      default: return null;
    }
  }

  // What the answers lack that the map was made from (D58): said for as long as it is on screen.
  const lacking = () => [...new Set(queries.flatMap((q) => q.incomplete || []))];
  const incompleteText = (what, lacks) => (lacks && lacks.length ? `${what} may be incomplete: ${lacks.join("; ")}.` : "");
  function tellIncomplete() {
    const lacks = lacking();
    $("incomplete").textContent = incompleteText("The map", lacks);
    $("strip-lacks").textContent = incompleteText("The bars", (list.lacks || []).filter((text) => !lacks.includes(text)));
  }

  // Put a query's answer on the map.
  const answered = new WeakMap();        // what the queries drawn were answered, for the report (D31)
  function draw(q, r) {
    answered.set(q, r);
    if (r && r.incomplete && r.incomplete.length) q.incomplete = r.incomplete; else delete q.incomplete;
    tellIncomplete();
    if (q.op === "routes") { showRoutes(r); return; }
    cy.batch(() => {
      switch (q.op) {
        case "root":
          iocTime = r.anchor;
          addNode(r.ip, r.anchor, { root: true, depth: 0 });
          drawExpansion(r);
          break;
        case "expand": drawExpansion(r); break;
        case "threatline": drawLine(r); break;
        case "contacts": drawContacts(r); break;
        case "edge":
          if (!r.count) break;
          for (const ip of [q.source, q.target]) addNode(ip, r.open_from || r.first_seen, {}, r.open_to || r.last_seen);
          mergeEdge(q.source, q.target, q.direction, r, [q.from, q.to || q.from]).data("client", false);   // asked for by itself
          break;
        case "node": addNode(q.id, q.data.anchor || null, q.data); break;    // a version 1 map's host
        case "remove": cy.getElementById(q.ip).not("[?root]").remove(); break;
        default:
      }
    });
  }

  // A host's peers, as hosts and connections.
  function drawExpansion(res) {
    const inbound = res.direction === "in";
    const host = addNode(res.ip, null, { depth: 0 });
    const depth = (host.data("depth") || 0) + 1;
    if (!host.data("anchor")) contact(host, res.anchor, res.anchor);
    host.data(inbound ? "expandedIn" : "expandedOut", true);
    for (const p of res.peers) {
      // The next hop follows on from when this one could be made.
      addNode(p.peer, p.open_from || p.first_seen, { depth, outside: p.outside }, p.open_to || p.last_seen);
      const [src, dst] = inbound ? [p.peer, res.ip] : [res.ip, p.peer];
      const e = mergeEdge(src, dst, res.direction, p, [res.start, res.end]);
      // An ordinary client (D53), unless something else was found of it before.
      if (inbound && e.data("client") !== false) e.data("client", p.ordinary === true);
    }
  }

  // What the searches for a host's peers, one for each direction asked for, found.
  function expansionText(found) {
    const { ip } = found[0], isAbsent = (r) => r.nothing && !r.nothing.seen;
    if (found.every(isAbsent)) return `${ip} is not in the evidence`;
    if (found.length === 1) return `${ip}: ${found[0].peers.length ? "showing " : ""}${peersText(found[0])}`;
    return `${ip}: ${found.map((r) => `${r.direction === "in" ? "inbound" : "outbound"}: ${peersText(r, true)}`).join(" · ")}`;
  }

  // `both`: the other direction is told of beside this one.
  function peersText(r, both) {
    if (r.start > r.end) return "the window is outside the time range";
    if (!r.peers.length) return nobodyText(r, `, ${r.start} → ${r.end}`, both);
    return `${r.order === "bottom" ? "rarest" : "top"} ${r.peers.length}${r.order === "bytes" ? " by volume" : ""}` +
      (r.distinct_peers != null ? ` of ${r.distinct_peers} distinct peer(s)` : "") + `, ${r.start} → ${r.end}` +
      (r.unknown_bytes ? `, volume not known of ${r.unknown_bytes}` : "") +
      (!r.truncated ? "" : r.order === "top" ? " — WARNING: other hosts may have more connections than the last of these"
        : " — WARNING: scan hit the peer cap; the list may be incomplete");
  }

  // Why a search for a host's peers found nobody (D48). `when`: the time searched, as text.
  function nobodyText(r, when, both) {
    const why = r.nothing || {}, inbound = r.direction === "in", span = (s) => `${s.first} → ${s.last}`;
    const parts = [
      why.hidden ? `the filters or the exclude list hide the ${why.hidden} host(s) ${inbound ? "that connected to it" : "it connected to"}`
        : why.stopped ? (inbound ? "nobody got through to it" : "it got through to nobody")
          : inbound ? "nobody connected to it" : "it connected to nobody"];
    parts[0] += when;
    if (why.stopped) parts.push(inbound ? `${why.stopped} host(s) tried` : `it tried ${why.stopped} host(s)`);
    if (why.other_way && !both) parts.push(inbound ? `it connected to ${why.other_way} host(s)` : `${why.other_way} host(s) connected to it`);
    if (why.this_way) parts.push(`${inbound ? "connections to it" : "its connections"}: ${span(why.this_way)}`);
    else if (why.seen && !why.hidden && !why.stopped && !why.other_way) parts.push(`seen ${span(why.seen)}`);
    return parts.join("; ");
  }

  // A question to the analyst. A browser told to show no more of them answers no at once, and what was
  // asked for would not be done without a word.
  function agrees(question) {
    const asked = performance.now(), yes = window.confirm(question);
    if (!yes && performance.now() - asked < 50) {
      setStatus(`Not done: the browser no longer shows this page's questions until it is reloaded. This one was: ${question}`, true);
    }
    return yes;
  }

  // Whether the map on screen may go: yes unless it was worked on beyond its first expansion
  // (or opened from a file or the saved maps) and the analyst says no (D32).
  function mayDiscard(then) {
    const count = hosts().length;
    return !(count && (queries.some((q) => q.op !== "root") || localMap)) ||
      agrees(`Discard this map (${count} host${count === 1 ? "" : "s"}) and ${then}?`);
  }

  // The map being made, until it takes the place of the one shown (D46): {queries, filters, again}.
  // again(filters): start making it over with other filters.
  let coming = null;
  // The filters the analyst has asked for, shown yet or not.
  const filtersAsked = () => (coming || { filters }).filters;

  // The answers to a new map's queries, Map(query -> answer), asked for one after the other, with
  // those logged meanwhile. A query the server refuses has the error for its answer; anything else
  // that goes wrong ends it all, as does a newer map.
  async function prepare(next, marked) {
    if (coming) coming.controller.abort();
    coming = next;
    next.controller = new AbortController();
    const as = { filters: next.filters, marks: marked };
    // A host's time is asked for once: "now" is the same moment for both directions.
    const resolved = new Map();
    const resolve = (url) => {
      if (!resolved.has(url)) resolved.set(url, getJSON(url, undefined, next.controller));
      return resolved.get(url);
    };
    const get = (path, fields) => (path === "/api/resolve" ? resolve(`${path}?${params(fields)}`)
      : ask(path, params(fields), null, next.controller, as));
    const answers = new Map();
    // Of the hosts asked about by name, those on the exclude list by now: they don't come back.
    const off = excludedOf(next.queries.filter((q) => q.op !== "root").flatMap(hostsAsked)).catch(() => new Set());
    try {
      for (let q; (q = next.queries.find((x) => !answers.has(x)));) {
        answers.set(q, await answerTo(q, get).catch((err) => {
          if (err.status === 400) return err;
          throw err;
        }));
        if (coming !== next) throw new Error("No longer wanted");
      }
      next.off = await off;
      if (coming !== next) throw new Error("No longer wanted");
      return answers;
    } catch (err) {
      throw Object.assign(err, { late: coming !== next });
    } finally {
      if (coming === next) coming = null;
    }
  }

  const hostsAsked = (q) => [q.ip, q.id, q.source, q.target].filter(isText);

  // Take the map shown away, for another one. What it was still waiting for is given up.
  function clearMap() {
    mapNumber += 1;
    for (const c of forMap) c.abort();
    if (coming) coming.controller.abort();
    coming = null;
    clearHighlight();
    cy.elements().remove();
    seats.clear();
    detailsFor = flowsFor = lastFlows = null;
    $("detail-body").replaceChildren();            // of the old map
    madeFrom = cfg.evidence;
  }

  // What the side panel tells of a map's own queries, for a map that has none of them.
  function clearLists() {
    shownRoutes = null;
    for (const id of ["route-summary", "route-list", "contact-summary", "contact-list"]) $(id).replaceChildren();
  }

  // Map: a fresh map, with the shared marks again (D19) and the filters still applied.
  // `at`: the time to look from, and "before" if both directions look back from it.
  async function start(at = { ts: $("ts").value.trim() }) {
    const ip = $("ip").value.trim();
    if (!ip) { setStatus("Enter an IP address", true); return; }
    if (!mayDiscard(`start a new one from ${ip}`)) return;
    // Both directions with no time to look from: the last Window of what can be shown.
    const direction = $("direction").value, back = direction === "both" && (at.time || !at.ts);
    const asked = directions(direction).map((way) => Object.assign(
      { op: "root", ip, ts: at.ts, direction: way, ...(back ? { time: "before" } : {}) }, settingsNow()));
    await startWith(asked, filtersAsked()).catch(fail);
  }

  async function startWith(asked, wanted) {
    const next = { queries: asked.slice(), filters: wanted, again: (other) => startWith(asked, other) };
    sayAsking(asked);
    const answers = await prepare(next, null), found = asked.map((q) => answers.get(q));
    const refused = found.find((r) => r instanceof Error);
    if (refused) throw refused;
    clearMap();
    clearLists();
    if (localMap) leaveLocal();
    queries = next.queries;
    filters = wanted;
    renderFilters();
    asked.forEach((q, i) => draw(q, found[i]));
    relayout();
    setStatus(expansionText(found) + groupedText(found[0].ip), false, found.some((r) => r.truncated));
    rememberInUrl(found[0].ip);
    refreshPaths(true).catch(fail);
    await loadFlagged();
  }

  // The map's root and settings in the page's URL, so a reload or a shared link reopens it.
  function rememberInUrl(ip) {
    const q = withRange(new URLSearchParams({ ip, ts: iocTime || "", dir: $("direction").value,
                                              window: $("window").value.trim(), order: $("order").value }));
    if (queries.some((r) => r.op === "root" && r.time)) q.set("time", "before");
    history.replaceState(null, "", `?${q}`);
    keepWorking();                             // the working map is kept with the address it has now
  }

  // Make the map again with the filters `wanted` (D17): ask its queries, and once every answer is
  // there, draw them and lay it out. Until then the map and the filters stay as they are. Marked
  // hosts on the map stay, even with no flow left; with filters, other hosts left with no
  // connection go.
  async function requery(wanted) {
    if (coming && coming.again) return coming.again(wanted);
    const plural = (n) => `${n} quer${n === 1 ? "y" : "ies"}`, asked = queries.filter((q) => q.op !== "remove").length;
    setStatus(`Re-running ${plural(asked)} with ${wanted.length} filter(s)…`);
    const next = { queries, filters: wanted }, answers = await prepare(next, localMap && marks);
    const keep = hosts().filter((n) => compromised.has(n.id())).map((n) => [n.id(), contacts(n)]);
    const places = new Map(hosts().filter(isPlaced).map((n) => [n.id(), Object.assign({}, n.position())]));
    const pinned = new Set(hosts().filter(isPinned).map((n) => n.id())), groups = groupSeats();
    clearMap();
    for (const [id, seat] of groups) seats.set(id, seat);
    filters = wanted;
    renderFilters();
    const refused = [];
    for (const q of queries) {
      const r = answers.get(q), excluded = q.op !== "root" && hostsAsked(q).find((ip) => next.off.has(ip));
      if (excluded) { if (q.op !== "remove") refused.push(`${excluded} is on the exclude list`); }
      else if (r instanceof Error) refused.push(r.message);
      else draw(q, r);
    }
    for (const [ip, [first, last]] of keep) if (cy.getElementById(ip).empty()) addNode(ip, first || null, {}, last);
    if (filters.length) {
      hosts().filter((n) => n.degree() === 0 && !compromised.has(n.id()) && !n.data("root")).remove();
    }
    for (const [ip, pos] of places) {                 // the hosts still on the map keep their places
      const n = cy.getElementById(ip);
      if (n.nonempty()) { n.position(pos); setPlaced(n); n.scratch("_pinned", pinned.has(ip)); }
    }
    markEdges();
    relayout();
    settle();
    fitView();
    refreshPaths(true).catch(fail);
    await loadFlagged();
    await refreshHiding();
    setStatus(`Re-ran ${asked - refused.length} of ${plural(asked)} with ` +
              `${filters.length} filter(s): ${hosts().length} host(s), ${links().length} connection(s)` +
              (refused.length ? `. Left out: ${refused[0]}${refused.length > 1 ? `, and ${refused.length - 1} more` : ""}` : ""));
    return null;
  }

  function showDetails(rows) {
    flowsFor = null;
    lastFlows = null;
    const dl = el("dl");
    for (const [k, v] of rows) dl.append(el("dt", { textContent: k }), el("dd", {}, ...withTimes(v == null ? "—" : String(v))));
    $("detail-body").replaceChildren(dl);
  }

  function refreshDetails(ip) {
    const n = cy.getElementById(ip);
    if (detailsFor === ip && n.nonempty()) nodeDetails(n);
  }

  function compromisedText(ip) {
    const h = compromised.get(ip);
    if (!h) return "no";
    const time = markTimes(h.time, h.since, "yes, time unknown");
    const through = h.count - (h.direct ? 1 : 0);
    return through ? `${time} (through ${through} marked flow(s))` : time;
  }

  function nodeDetails(n) {
    if (isGroup(n)) { groupDetails(n); return; }
    detailsFor = n.id();
    const names = (n.data("names") || []).map((x) => `${x.name} (${x.source})`);
    const rows = [
      ["Host", n.id()], ...(names.length ? [[names.length > 1 ? "Names" : "Name", names.join(", ")]] : []),
      ...(n.data("outside") ? [["Outside address", "yes"]] : []), [n.data("root") ? "Anchor time" : "First contact", n.data("anchor")],
      ...contactsShown(n).slice(1).map((t) => ["Last contact", t]), ["IOC root", n.data("root") ? "yes" : "no"],
      ["Compromised", compromisedText(n.id())],
      ...((compromised.get(n.id()) || {}).note ? [["Note", compromised.get(n.id()).note]] : []),
      ["Hops from IOC", n.data("depth")],
      ["Inbound expanded", n.data("expandedIn") ? "yes" : "no"],
      ["Outbound expanded", n.data("expandedOut") ? "yes" : "no"],
      ["Degree", linksOf(n).length],
    ];
    if (hasLeases()) rows.push(["Machine", machineText(n.data("machine"))]);
    if (readAsUtc(n.data("machine"))) rows.push(["Lease times", "the DHCP server's local time, read as UTC"]);
    showDetails(rows);
    if (hasLeases() && n.data("shared")) showHolders(n.id()).catch(() => {});
  }

  // Every machine that held the address in the time range, under the host's details.
  async function showHolders(ip) {
    const dl = $("detail-body").querySelector("dl");       // drawn again meanwhile, the panel has another
    const r = await getJSON(`/api/machines?${withRange(new URLSearchParams({ ip }))}`);
    for (const m of r.held_by) {
      dl.append(el("dt", { textContent: "Held by" }),
                el("dd", {}, ...withTimes(`${machineText(m)}, ${m.from} → ${m.until || "end"}`)));
    }
  }

  // "5.3 GB"; "" when unknown.
  function volume(bytes) {
    if (bytes == null) return "";
    const unit = Math.min(4, Math.max(0, Math.floor(Math.log10(Math.max(bytes, 1) * 1.0005) / 3)));
    const n = bytes / 1000 ** unit;
    return `${unit && n < 99.95 ? n.toFixed(1) : Math.round(n)} ${["B", "kB", "MB", "GB", "TB"][unit]}`;
  }
  const bytesText = (bytes) => (bytes == null ? null
    : bytes.toLocaleString("en-US") + (bytes < 1000 ? "" : ` (${volume(bytes)})`));

  function edgeDetails(e) {
    if (isGroup(e)) { groupDetails(e.source()); return; }
    detailsFor = null;
    const rows = [
      ["Source", e.data("source")], ["Destination", e.data("target")],
      ["Connections", e.data("count")], ["Bytes", bytesText(e.data("bytes"))], ["Top dst ports", (e.data("ports") || []).join(", ")],
      ["Protocols", e.data("protocols").map(protocolName).join(", ")],
      ...(e.data("sensors").length ? [["Sensors", e.data("sensors").join(", ") + (e.data("sensors").length > 1 ? "; a flow that several saw counts once for each" : "")]] : []),
      ["First seen", e.data("first_seen")], ["Last seen", e.data("last_seen")],
    ];
    const beacon = flagged.beacons.get(e.id()), long = flagged.long.get(e.id());
    if (beacon) rows.push(["Beacon", beaconText(beacon)]);
    if (long) rows.push(["Long flows", `${long.flows}, the longest ${duration(long.longest)}`]);
    if (e.data("kept")) rows.push(["Marks keep", `${e.data("kept").marked} marked, ${e.data("kept").suspect} suspect ` +
                                                 `of ${e.data("full").count}`]);
    const why = [];
    if (e.hasClass("called-back")) why.push(`${e.data("source")} connected to ${e.data("target")}, compromised by then`);
    if (e.hasClass("joining") && e.hasClass("suspect")) why.push("on a path between compromised hosts");
    if (why.length) rows.push(["Suspect because", why.join("; ")]);
    showDetails(rows);
    if (cfg.analysis) $("detail-body").append(el("section", { id: "line-timeline" }));
    flowsFor = { src: e.data("source"), dst: e.data("target"), from: e.data("open_from"), to: e.data("open_to"),
                 within: withinOf(e) };
    if (hasLogons()) showAccounts(flowsFor).catch(() => {});
    loadFlows(flowsFor, 0).catch((err) => fail(err));
  }

  // The accounts that made the connection's flows (D28), under its details when any are known.
  async function showAccounts(conn) {
    const r = await getJSON(`/api/accounts?${withRange(new URLSearchParams({ src: conn.src, dst: conn.dst,
                                                                             from: conn.from, to: conn.to }))}`);
    if (flowsFor !== conn || !r.accounts.length) return;
    const text = r.accounts.map((a) => `${a.account} (${a.flows} flow${a.flows === 1 ? "" : "s"})`).join(", ");
    $("detail-body").querySelector("dl").append(el("dt", { textContent: "Accounts" }),
                                                el("dd", { className: "accounts", textContent: text }));
  }

  // The accounts of one flow or hop, each once, in order: ["CORP\\alice", ...].
  const accountNames = (accounts) => [...new Set((accounts || []).map((a) => (typeof a === "string" ? a : a.account)))];

  // Which events tell a flow's accounts: "4624 (type 10) on DC01 at 12:10:05".
  const accountEvents = (accounts) => accounts.map((a) =>
    `${a.account}: ${a.event}${a.logon_type ? ` (type ${a.logon_type})` : ""} on ${a.host} at ${a.time}`).join("\n");

  // ---- a connection's flows, oldest first, a page at a time -----------------
  async function loadFlows(conn, offset) {
    const params = withRange(new URLSearchParams({ src: conn.src, dst: conn.dst, from: conn.from,
                                                   to: conn.to, offset, limit: FLOW_PAGE }));
    const r = await ask("/api/flows", params, conn.within ? { within: conn.within } : null);
    if (flowsFor === conn) renderFlows(conn, r); // else another element was clicked meanwhile
  }

  // "SMB · tcp 51234 → 445 · 1.204 s · 12 pkts · 3,410 B"; missing values are left out.
  function flowMeta(f) {
    const ports = f.proto === "tcp" || f.proto === "udp" ? ` ${f.sport} → ${f.dport}` : "";
    const n = (v) => v.toLocaleString("en-US");
    return [f.protocols.map(protocolName).join("/"), `${f.proto || "?"}${ports}`,
            f.duration == null ? null : `${f.duration.toFixed(6).replace(/0{1,3}$/, "")} s`,
            f.packets == null ? null : `${n(f.packets)} pkts`,
            f.bytes == null ? null : `${n(f.bytes)} B` + (f.bytes_sent == null || f.bytes_received == null ? ""
              : ` (${n(f.bytes_sent)} sent, ${n(f.bytes_received)} received)`),
            f.state, f.sensor].filter((x) => x).join(" · ");
  }

  function renderFlows(conn, r) {
    let section = $("flows");
    const stay = section && lastFlows && lastFlows.offset === r.offset ? section.querySelector("ol").scrollTop : 0;
    lastFlows = r;
    if (!section) $("detail-body").append(section = el("section", { id: "flows" }));
    const page = (label, offset, enabled) => button(label, () => loadFlows(conn, offset), { disabled: !enabled });
    const last = Math.max(0, Math.floor((r.total - 1) / FLOW_PAGE) * FLOW_PAGE);
    const info = el("span", { textContent: r.flows.length
      ? `${r.offset + 1}–${r.offset + r.flows.length} of ${r.total.toLocaleString("en-US")}`
      : "none in the time range" });
    const pager = el("div", { className: "pager" }, page("First", 0, r.offset > 0),
                     page("Older", Math.max(0, r.offset - FLOW_PAGE), r.offset > 0), info,
                     page("Newer", r.offset + FLOW_PAGE, r.offset + FLOW_PAGE < r.total),
                     page("Last", last, r.offset < last));
    const list = el("ol", { className: "flows", start: r.offset + 1 }, ...r.flows.map((f) => {
      const li = el("li", { textContent: f.start }, el("small", { textContent: flowMeta(f) }));
      if (f.accounts && f.accounts.length) {
        li.append(el("small", { className: "accounts", textContent: `Account: ${accountNames(f.accounts).join(", ")}`,
                                title: accountEvents(f.accounts) }));
      }
      if (f.community_id) li.append(el("code", { className: "cid", textContent: f.community_id, title: "Community ID" }));
      const key = flowOf(conn, f), mark = key && markedFlows.get(flowKey(key));
      if (mark && mark.note) li.append(el("small", { className: "note", textContent: mark.note }));
      const actions = flowActions(conn, f);
      if (actions) li.append(actions);
      return li;
    }));
    keepFocus(section, () => {
      const lacks = incompleteText("The list", r.incomplete);
      section.replaceChildren(el("h3", { textContent: "Flows, oldest first" }), ...(lacks ? [el("p", { className: "warn", textContent: lacks })] : []), pager, list);
      list.scrollTop = stay;             // a flow marked in the middle of it stays under the pointer
    });
  }

  // A flow's own actions: mark it compromised (D15), and in Security Onion mode its packets.
  function flowActions(conn, f) {
    const span = el("span", { className: "actions" });
    const key = flowOf(conn, f);
    if (key) {
      const marked = markedFlows.has(flowKey(key));
      span.append(button(marked ? "Unmark" : "Mark compromised", () => (marked ? confirmUnmarkFlow(key) : markFlow(key)),
                         { className: "mark", ariaLabel: `${marked ? "Unmark" : "Mark compromised"}, flow of ${f.start}` }));
    }
    if (f.id && cfg.soc_pivots !== false) {
      if (f.soc_pcap) {
        span.append(el("a", { href: f.soc_pcap, target: "_blank", rel: "noopener noreferrer", textContent: "PCAP in SOC" }));
      }
      if (cfg.pcap_download) span.append(button("Download PCAP", () => downloadPcap(conn, f)));
    }
    return span.childElementCount ? span : null;
  }

  async function downloadPcap(conn, f) {
    setStatus(`Asking the sensor for the packets of ${conn.src} → ${conn.dst} at ${f.start}…`);
    const blob = await request("/api/pcap", { method: "POST", headers: WRITE_HEADERS,
                                              body: JSON.stringify({ id: f.id, time: f.start }) }, "blob");
    saveFile(blob, `${conn.src}_${conn.dst}_${f.start}.pcap`.replace(/[:]/g, "-"));
    setStatus(`PCAP of ${conn.src} → ${conn.dst} at ${f.start}: ${blob.size.toLocaleString("en-US")} B`);
  }

  // ---- context menu ---------------------------------------------------------
  function hideMenu() { menu.hidden = true; menu.replaceChildren(); menuFrom = null; }

  let menuFrom = null;             // what had the focus when the menu was opened from the keyboard

  // Close the menu, and give the focus back to what had it: the map, or a row of the list.
  function leaveMenu() {
    const from = menuFrom;
    hideMenu();
    if (from) ((from.dataset.edge ? rowOf(from.dataset.edge) : from.isConnected && from !== document.body && from) || $("cy")).focus();
  }

  // A menu at (x, y). Opened from the keyboard, its first item has the focus; the arrow keys,
  // Home and End move it, Enter or Space chooses, Escape closes it.
  function showMenu(x, y, items, fromKeyboard) {
    menuFrom = fromKeyboard ? document.activeElement : null;
    menu.replaceChildren(...items.map((it) => {
      if (it === "-") return el("li", { className: "sep", role: "separator" });
      if (it.title) return el("li", { className: "title", textContent: it.title });
      const li = el("li", { textContent: it.label, tabIndex: -1 });
      li.setAttribute("role", "menuitem");
      li.addEventListener("click", () => { leaveMenu(); Promise.resolve(it.action()).catch(fail); });
      return li;
    }));
    menu.hidden = false;
    const r = menu.getBoundingClientRect();
    menu.style.left = `${Math.min(x, window.innerWidth - r.width - 4)}px`;
    menu.style.top = `${Math.min(y, window.innerHeight - r.height - 4)}px`;
    if (fromKeyboard) menu.querySelector("[role=menuitem]")?.focus();
  }

  menu.addEventListener("keydown", (e) => {
    const items = [...menu.querySelectorAll("[role=menuitem]")];
    const at = items.indexOf(document.activeElement);
    const go = { ArrowDown: at + 1, ArrowUp: at - 1, Home: 0, End: items.length - 1 }[e.key];
    if (go !== undefined) {
      e.preventDefault();
      items[(go + items.length) % items.length]?.focus();
    } else if ((e.key === "Enter" || e.key === " ") && at >= 0) {
      e.preventDefault();
      items[at].click();
    } else if (e.key === "Escape" || e.key === "Tab") {
      e.preventDefault();
      e.stopPropagation();
      leaveMenu();
    }
  });

  async function pivot(a, b, until) {
    const params = withRange(new URLSearchParams({ a }));
    if (b) params.set("b", b);
    if (until) params.set("until", until);
    return getJSON(`/api/pivot?${params}`);
  }

  async function openPivot(a, b, until) {
    const p = await pivot(a, b, until);
    window.open(p.url, "_blank", "noopener");
    setStatus(`Opened SOC filter: ${p.query}`);
  }

  async function copyPivot(a, b, until) {
    const p = await pivot(a, b, until);
    await navigator.clipboard.writeText(p.query);
    setStatus("SOC query copied to clipboard");
  }

  cy.on("cxttap", "edge", (evt) => connectionMenu(evt.target, evt.originalEvent.clientX, evt.originalEvent.clientY));

  function connectionMenu(e, x, y, fromKeyboard) {
    if (isGroup(e)) { groupMenu(e.source(), x, y, fromKeyboard); return; }
    const [a, b, until] = [e.data("source"), e.data("target"), iocTime];
    edgeDetails(e);
    const items = [];
    if (e.data("count") === 1) {     // one flow: mark it here (D15); otherwise in the flow list
      items.push({ label: markedPairs.has(e.id()) ? "Unmark compromised" : "Mark compromised",
                   action: () => toggleOnlyFlow(e) });
    }
    if (cfg.soc_pivots !== false) {
      items.push({ label: `Filter SOC Dashboards: all conversations up to IOC time`, action: () => openPivot(a, b, until) },
                 { label: "Copy SOC query", action: () => copyPivot(a, b, until) });
    }
    if (items.length) showMenu(x, y, [{ title: `${a} ↔ ${b}` }, ...items], fromKeyboard);
  }

  // The flow of a single-flow connection, marked or unmarked.
  async function toggleOnlyFlow(e) {
    const conn = { src: e.data("source"), dst: e.data("target"), from: e.data("open_from"), to: e.data("open_to") };
    const params = withRange(new URLSearchParams({ src: conn.src, dst: conn.dst, from: conn.from, to: conn.to,
                                                   offset: 0, limit: 1 }));
    const within = withinOf(e);
    const r = await ask("/api/flows", params, within ? { within } : null);
    const key = r.flows.length ? flowOf(conn, r.flows[0]) : null;
    if (!key) throw new Error(`No flow of ${conn.src} → ${conn.dst} to mark`);
    return markedFlows.has(flowKey(key)) ? confirmUnmarkFlow(key) : markFlow(key);
  }

  cy.on("cxttap", "node", (evt) => hostMenu(evt.target, evt.originalEvent.clientX, evt.originalEvent.clientY));

  function hostMenu(n, x, y, fromKeyboard) {
    if (isGroup(n)) { groupMenu(n, x, y, fromKeyboard); return; }
    nodeDetails(n);
    showMenu(x, y, [
      { title: `${n.id()} @ ${contactsShown(n).join(" → ") || "now"}` },
      { label: "Expand inbound: who connected to it (past)", action: () => expand(n.id(), "in", "before") },
      { label: "Expand outbound: who it connected to (future)", action: () => expand(n.id(), "out", "after") },
      { label: "Expand outbound: who it connected to (past)", action: () => expand(n.id(), "out", "before") },
      { label: "Expand inbound: who connected to it (future)", action: () => expand(n.id(), "in", "after") },
      "-",
      ...(cfg.soc_pivots === false ? [] :
        [{ label: "Open host in SOC dashboard", action: () => openPivot(n.id(), null, null) }]),
      ...compromiseItems(n),
      ...(cfg.contacts ? [{ label: "Inside hosts that talked to it", action: () => findContacts(n.id()) }] : []),
      ...(cfg.analysis ? [
        { label: "Find paths from this host…", action: () => routeEnd(n.id(), "src") },
        { label: "Find paths to this host…", action: () => routeEnd(n.id(), "dst") }] : []),
      ...(groupable(n.id()).length ? [{ label: "Group its ordinary clients", action: () => gather(n.id()) }] : []),
      { label: "Remove from map", action: () => removeHost(n) },
      { label: "Add to shared exclude list", action: () => addExclude(n.id()) },
    ], fromKeyboard);
  }

  // ---- the keyboard (D33): the selected host or connection's menu with the context-menu key or
  // Shift+F10. On the map the arrow keys select the next host that way, Enter expands the selected
  // host, as a double click does, and traces the selected connection, and Escape is a click beside
  // them. Find host selects a host. Connections are in the list under the map.
  const typing = (t) => t && (t.closest("input, textarea, select") || t.isContentEditable);
  document.addEventListener("keydown", (e) => {
    if (!(e.key === "ContextMenu" || (e.shiftKey && e.key === "F10")) || typing(e.target) || !menu.hidden) return;
    const row = e.target.closest && e.target.closest("#strip-rows tr");
    if (row) {
      const at = row.getBoundingClientRect();
      e.preventDefault();
      connectionMenu(cy.getElementById(row.dataset.edge), at.left + 20, at.bottom, true);
      return;
    }
    const chosen = cy.$(":selected").not(OFF).first();
    const box = $("cy").getBoundingClientRect();
    if (chosen.empty()) {                      // nothing selected: the map's own menu, if it has the focus
      if (document.activeElement !== $("cy")) return;
      e.preventDefault();
      mapMenu(box.left + box.width / 2, box.top + box.height / 2, true);
      return;
    }
    e.preventDefault();
    const p = chosen.isNode() ? chosen.renderedPosition() : chosen.renderedMidpoint();
    (chosen.isNode() ? hostMenu : connectionMenu)(chosen, box.left + p.x, box.top + p.y, true);
  });
  const WAYS = { ArrowRight: [1, 0], ArrowLeft: [-1, 0], ArrowDown: [0, 1], ArrowUp: [0, -1] };
  // The host nearest to what is selected, that way: at most as far to the side as along. With nothing
  // selected, the IOC host.
  function hostTowards([x, y]) {
    const drawn = cy.nodes().not(OFF), from = cy.$(":selected").not(OFF).first();
    if (from.empty()) return drawn.filter("[?root]").nonempty() ? drawn.filter("[?root]").first() : drawn.first();
    const at = from.isNode() ? from.position() : from.midpoint(), off = (n) => [n.position("x") - at.x, n.position("y") - at.y];
    const there = drawn.not(from).filter((n) => {
      const [dx, dy] = off(n), along = dx * x + dy * y;
      return along > 0 && Math.abs(dx * y - dy * x) <= along;
    });
    return there.empty() ? there : there.min((n) => Math.hypot(...off(n))).ele;
  }

  function chooseHost(n) {
    cy.$(":selected").unselect();
    n.select();
    const p = n.renderedPosition();
    if (p.x < 0 || p.y < 0 || p.x > cy.width() || p.y > cy.height()) cy.center(n);
    n.emit("tap");
  }

  // Cytoscape takes the focus from the page when the map is clicked: the keyboard goes on from there.
  cy.on("tap cxttap", (evt) => { if (evt.originalEvent) $("cy").focus({ preventScroll: true }); });
  $("cy").addEventListener("keydown", (e) => {
    if (!menu.hidden) {                    // opened with the mouse: the arrows go into it
      const items = menu.querySelectorAll("[role=menuitem]");
      if (e.key !== "ArrowDown" && e.key !== "ArrowUp") return;
      e.preventDefault();
      menuFrom = $("cy");
      items[e.key === "ArrowDown" ? 0 : items.length - 1].focus();
      return;
    }
    if (WAYS[e.key] && !e.shiftKey && !e.ctrlKey && !e.altKey && !e.metaKey) {
      e.preventDefault();
      const n = hostTowards(WAYS[e.key]);
      if (n.nonempty()) chooseHost(n);
      return;
    }
    if (e.key === "Escape") { cy.$(":selected").unselect(); clearHighlight(); return; }
    if (e.key !== "Enter") return;
    const chosen = cy.$(":selected").not(OFF).first();
    if (chosen.empty()) return;
    e.preventDefault();
    if (chosen.isNode()) openUp(chosen); else chosen.emit("tap");
  });

  function findHost() {
    const text = $("find-host").value.trim();
    if (!text) return;
    const shown = hosts().not(".mark-hidden");
    const want = text.toLowerCase(), named = (m) => (m.data("names") || []).map((x) => x.name.toLowerCase());
    const n = [(m) => m.id() === want, (m) => named(m).includes(want), (m) => m.id().startsWith(want),
               (m) => named(m).some((name) => name.startsWith(want))]
      .map((fits) => shown.filter(fits).first()).find((found) => found.nonempty()) || cy.collection();
    if (n.empty()) { setStatus(`${text} is not on the map`); return; }
    takeOut(n.id());
    cy.center(n);
    $("cy").focus();
    setStatus(`Selected ${n.id()}`);
  }
  $("find-host").addEventListener("keydown", (e) => { if (e.key === "Enter") findHost(); });

  // Remove from map asks first (owner, 2026-11-25). It changes only this map: other analysts'
  // maps, the shared lists and saved maps keep the host.
  function removeHost(n) {
    if (n.data("root")) return;
    const count = linksOf(n).length;
    if (!agrees(`Remove ${n.id()}${count ? ` and its ${count} connection${count === 1 ? "" : "s"}` : ""} ` +
                        "from the map?")) return;
    queries.push({ op: "remove", ip: n.id() });
    n.remove();
    settle();
    fitView();
  }

  function compromiseItems(n) {
    if (compromised.has(n.id())) {
      return [{ label: "Unmark compromised", action: () => confirmUnmark(n.id()) }];
    }
    const items = contactsShown(n).map((time) => ({ label: `Mark compromised at ${time}`,
                                               action: () => markCompromised(n.id(), time) }));
    items.push({ label: "Mark compromised (time unknown)", action: () => markCompromised(n.id(), "") });
    return items;
  }

  // A click selects, a double click expands (owner, 2026-12-25). Neither a click on a connection
  // nor what it lights up adds hosts (D46).
  cy.on("tap", "node, edge", () => { $("panel").scrollTop = 0; });       // where the details are
  cy.on("tap", "node", (evt) => nodeDetails(evt.target));
  // A double click is two clicks on one host within DOUBLE_CLICK ms. Cytoscape's own pairs any two quick
  // clicks, right ones too, wherever they were.
  const DOUBLE_CLICK = 400;
  let clicked = { on: null, at: 0 };
  cy.on("tap cxttap", (evt) => {
    if (!evt.originalEvent) return;
    const at = evt.originalEvent.timeStamp, twice = evt.type === "tap" && evt.target === clicked.on && at - clicked.at <= DOUBLE_CLICK;
    clicked = { on: twice || evt.type !== "tap" ? null : evt.target, at };
    if (twice && evt.target !== cy && evt.target.isNode()) openUp(evt.target);
  });
  function openUp(n) {
    if (isGroup(n)) openGroup(n); else expand(n.id(), $("direction").value).catch(fail);
  }
  cy.on("tap", "edge", (evt) => {
    edgeDetails(evt.target);
    if (cfg.analysis && !isGroup(evt.target)) showThreatLine(evt.target).catch(fail);
  });
  cy.on("tap", (evt) => { if (evt.target === cy) { hideMenu(); clearHighlight(); } });
  // The map's own menu (right-click its background): lay it out again, or bring it back into
  // view after zooming or panning by hand.
  function mapMenu(x, y, fromKeyboard) {
    showMenu(x, y, [{ label: "Tidy", action: tidy }, { label: "Fit", action: fitView }], fromKeyboard);
  }
  cy.on("cxttap", (evt) => { if (evt.target === cy) mapMenu(evt.originalEvent.clientX, evt.originalEvent.clientY); });
  document.addEventListener("click", (e) => { if (!menu.contains(e.target)) hideMenu(); });
  document.addEventListener("keydown", (e) => { if (e.key === "Escape") hideMenu(); });

  $("go").addEventListener("click", () => start());
  $("tidy").addEventListener("click", tidy);
  // Clear resets the protocol preview, nothing else (D18).
  $("clear").addEventListener("click", () => { protocolSelect.value = ""; refreshProtocols(); });
  // Enter in the host or its time maps it. In the Window, N or the time range it changes only
  // what is asked next, and what follows every change: the attack paths, what the marks keep, and
  // the beacons and long connections (D32).
  for (const id of ["ip", "ts"]) {
    $(id).addEventListener("keydown", (e) => { if (e.key === "Enter") start(); });
  }
  for (const id of ["window", "range-from", "range-to"]) {
    $(id).addEventListener("keydown", (e) => {
      if (e.key !== "Enter") return;
      refreshPaths(true).catch(fail);
      hidingDue();
      if (id !== "window") loadFlagged().catch(fail);
    });
  }

  // ---- the connections in time order (D47): a list under the map, one row per connection drawn, by first
  // contact, with when it was active, its flows and its bytes. A host selected on the map limits it
  // to that host's connections.
  const LIST_SHOWN = 500;        // rows, until the analyst asks for all; more connections than that
                                 // are asked about only as their rows are shown
  const LIST_SMALLEST = 74, LIST_SIZE = 150;     // its height: one row, and at first five (pixels)
  const LIST_KEPT = "threatbridge-list";         // its height and whether it is closed, in this browser
  const list = { host: null, by: "first", back: false, all: false, drawn: "", rows: [], asked: null,
                 axis: null, active: new Map(), left: new Set(), size: LIST_SIZE, closed: false };

  const SORTS = {
    first: (a, b) => (a.first < b.first ? -1 : a.first > b.first ? 1 : 0),
    pair: (a, b) => a.pair.localeCompare(b.pair, "en", { numeric: true }),
    port: (a, b) => a.port.localeCompare(b.port, "en", { numeric: true }),
    flows: (a, b) => b.flows - a.flows,                                       // most first
    bytes: (a, b) => (b.bytes ?? -1) - (a.bytes ?? -1),
  };
  // What a row's connection is on the map, drawn in the same colour; the first that applies.
  const LOOKS = { "line-selected": "", down: "threat line: later", up: "threat line: earlier", route: "path between two hosts",
                  attack: "attack path", marked: "marked", joining: "suspect, on a path between compromised hosts" };

  function listRows() {
    const rows = links().not(".mark-hidden").map((e) => {
      const d = e.data(), ends = [e.source(), e.target()].map((n) => ({ ip: n.id(), name: shortName(n), outside: Boolean(n.data("outside")) }));
      return { id: e.id(), first: d.first_seen || d.open_from || "", ends, pair: ends.map((x) => x.name || x.ip).join(" "),
               port: [d.protocols.map(protocolName).join("/"), d.ports.join(",")].filter((t) => t).join(" "),
               flows: d.count, bytes: d.bytes, look: Object.keys(LOOKS).find((c) => e.hasClass(c)) || "",
               faded: e.hasClass("faded") || e.hasClass("proto-dim") };
    });
    const order = SORTS[list.by], turn = list.back ? -1 : 1;
    return rows.sort((a, b) => turn * order(a, b) || SORTS.first(a, b) || (a.id < b.id ? -1 : 1));
  }

  // The map changed: draw the list again, once for all of it.
  let listTimer = null;
  const listDue = () => { if (!listTimer) listTimer = setTimeout(drawList, 40); };
  cy.on("add remove data class", "edge", listDue);
  cy.on("add remove data", "node", listDue);

  function drawList() {
    clearTimeout(listTimer);
    listTimer = null;
    const every = listRows(), host = list.host && cy.getElementById(list.host), group = host && host.data("clients");
    const wanted = new Set(group || [list.host]), mine = host ? every.filter((r) => r.ends.some((x) => wanted.has(x.ip))) : every;
    const rows = list.all ? mine : mine.slice(0, LIST_SHOWN);
    const n = (v) => v.toLocaleString("en-US");
    tellSize(every.length);
    tellIncomplete();
    $("strip-note").textContent = host ? `${group ? groupText(host) : shortName(host) || list.host}: ${n(mine.length)} of ${n(every.length)}` : n(every.length);
    $("strip-every").hidden = !host;
    $("strip-more").hidden = rows.length === mine.length;
    $("strip-more").textContent = `Show all ${n(mine.length)}`;
    for (const th of $("strip-head").querySelectorAll("th[data-sort]")) {
      const chosen = th.dataset.sort === list.by, falling = ["flows", "bytes"].includes(list.by) !== list.back;
      if (chosen) th.setAttribute("aria-sort", falling ? "descending" : "ascending"); else th.removeAttribute("aria-sort");
    }
    const drawn = JSON.stringify(rows);
    if (drawn !== list.drawn) {
      list.drawn = drawn;
      list.rows = rows;
      const focused = document.activeElement && document.activeElement.closest("#strip-rows tr");
      $("strip-rows").replaceChildren(...rows.map(listRow));
      drawLanes();
      if (focused) (rowOf(focused.dataset.edge) || $("strip-body")).focus();
    }
    showChosen(false);
    if (!list.closed) askActivity(every.length <= LIST_SHOWN ? every : rows).catch(fail);
  }

  const rowOf = (id) => [...$("strip-rows").children].find((tr) => tr.dataset.edge === id);

  function listRow(r) {
    const end = (x) => [el("span", { className: "sw outside", hidden: !x.outside }),
                        el("span", { className: x.outside ? "name end" : "name" }, el("span", { textContent: x.name })),
                        el("span", { className: x.name ? "address" : "address only", textContent: x.ip }),
                        ...(x.outside ? [el("span", { className: "unseen", textContent: " (outside)" })] : [])];
    const pair = el("div", { className: "pair" }, ...end(r.ends[0]), el("span", { textContent: "→" }), ...end(r.ends[1]));
    if (LOOKS[r.look]) pair.append(el("span", { className: "unseen", textContent: `, ${LOOKS[r.look]}` }));
    const tr = el("tr", { className: [r.look, r.faded ? "faded" : ""].join(" ").trim(), tabIndex: -1 },
      el("td", { textContent: r.first.slice(0, 19).replace("T", " ") }), el("td", {}, pair), el("td", { textContent: r.port }),
      el("td", { className: "lane" }), el("td", { className: "number", textContent: r.flows.toLocaleString("en-US") }),
      el("td", { className: "number", textContent: volume(r.bytes) || "—" }));
    tr.dataset.edge = r.id;
    return tr;
  }

  // Ask when these connections were active, unless that is known. Bars are drawn when it is.
  async function askActivity(rows) {
    let room = cfg.limits ? cfg.limits.within : 0;
    const left = new Set();                  // no bars: of an old file without times, or too many to send
    const edges = rows.map((r) => cy.getElementById(r.id)).map((e) => {
      const span = { source: e.data("source"), target: e.data("target"), from: e.data("open_from"), to: e.data("open_to") };
      const within = withinOf(e);
      if (!span.from) { left.add(e.id()); return null; }
      if (within) { room -= within.length; if (room < 0) { left.add(e.id()); return null; } span.within = within; }
      return span;
    }).filter((x) => x);
    const what = JSON.stringify([mapNumber, filters, edges]);
    if (what === list.asked) return;
    list.asked = what;
    try {
      const r = edges.length ? await askMap("/api/activity", new URLSearchParams(), "activity", { edges })
        : { start: null, connections: [], incomplete: [] };
      list.axis = r.start && { from: Date.parse(r.start) / 1000, step: r.seconds,
                               count: Math.round((Date.parse(r.end) - Date.parse(r.start)) / 1000 / r.seconds) };
      list.left = left;
      list.lacks = r.incomplete;
      tellIncomplete();
      list.active = new Map(r.connections.map((c) => [`${c.source}->${c.target}`, new Map(c.active)]));
      drawLanes();
    } catch (err) {
      if (list.asked === what) list.asked = null;
      throw err;
    }
  }

  const svg = (tag, attributes, ...children) => {
    const node = document.createElementNS("http://www.w3.org/2000/svg", tag);
    for (const [k, v] of Object.entries(attributes)) node.setAttribute(k, v);
    node.append(...children);
    return node;
  };

  // The marks on the time axis: [seconds from its start, text], as many as there is room for.
  const TICKS = [1, 2, 5, 10, 15, 30, 60, 120, 300, 600, 900, 1800, 3600, 7200, 10800, 21600, 43200,
                 ...[1, 2, 7, 14, 30, 90, 365, 730, 3650].map((d) => d * 86400)];
  function ticks(axis, width) {
    const span = axis.count * axis.step, out = [];
    const step = TICKS.find((s) => (width * s) / span >= (s < 60 ? 72 : 56)) || TICKS[TICKS.length - 1];
    for (let t = Math.ceil(axis.from / step) * step; t < axis.from + span; t += step) {
      const at = new Date(t * 1000).toISOString();
      const cut = width * (1 - (t - axis.from) / span) < (step < 60 ? 56 : 40);       // no room left for its text
      out.push([t - axis.from, cut ? "" : t % 86400 ? at.slice(11, step < 60 ? 19 : 16) : at.slice(span > 300 * 86400 ? 0 : 5, 10)]);
    }
    return out;
  }

  // Each row's bars: one per stretch of time, as high as its flows, of the row's own most.
  function drawLanes() {
    const axis = list.axis, head = $("strip-axis");
    const marks = axis ? ticks(axis, head.clientWidth || 300) : [];
    head.replaceChildren(...marks.map(([t, text]) => {
      const s = el("span", { textContent: text });
      s.style.left = `${(100 * t) / (axis.count * axis.step)}%`;
      return s;
    }));
    const grid = marks.map(([t]) => `M${+(t / axis.step).toFixed(3)} 0V12`).join("");
    for (const tr of $("strip-rows").children) {
      const active = axis && list.active.get(tr.dataset.edge), lane = tr.querySelector(".lane");
      if (!active) { lane.textContent = list.left.has(tr.dataset.edge) ? "—" : ""; continue; }
      const most = Math.max(...active.values());
      const bars = [...active].map(([i, flows]) => `M${i + 0.08} 12v${-(3 + (9 * flows) / most).toFixed(1)}h.84V12z`).join("");
      lane.replaceChildren(svg("svg", { viewBox: `0 0 ${axis.count} 12`, preserveAspectRatio: "none", "aria-hidden": "true" },
                               svg("path", { class: "grid", d: grid }), svg("path", { class: "bars", d: bars })));
    }
  }

  // The time under the pointer in a row's bars, and the flows then.
  function showStretch(e) {
    const picture = e.target.closest && e.target.closest(".lane svg"), axis = list.axis, tip = $("strip-tip");
    tip.hidden = !picture || !axis;
    if (tip.hidden) return;
    const box = picture.getBoundingClientRect(), active = list.active.get(picture.closest("tr").dataset.edge);
    const i = Math.min(axis.count - 1, Math.max(0, Math.floor(((e.clientX - box.left) / box.width) * axis.count)));
    // One pixel off a bar still means the bar.
    const near = [i, i - 1, i + 1].find((j) => active.has(j) && Math.abs(j - i) * box.width <= 3 * axis.count) ?? i;
    const at = (j) => new Date((axis.from + j * axis.step) * 1000).toISOString().slice(0, 19).replace("T", " ");
    const flows = active.get(near) || 0;
    tip.textContent = `${at(near)} → ${at(near + 1).slice(at(near).slice(0, 10) === at(near + 1).slice(0, 10) ? 11 : 0)}: ` +
                      `${flows ? flows.toLocaleString("en-US") : "no"} flow${flows === 1 ? "" : "s"}`;
    tip.style.left = `${Math.min(e.clientX + 12, window.innerWidth - tip.offsetWidth - 8)}px`;
    tip.style.top = `${e.clientY - tip.offsetHeight - 10}px`;
  }

  // The host selected on the map limits the list; so it stays while one of its connections is selected.
  let followTimer = false;
  cy.on("select unselect remove", () => {
    if (followTimer) return;
    followTimer = true;
    queueMicrotask(() => {
      followTimer = false;
      const edge = cy.$("edge:selected"), was = list.host;
      const node = cy.$("node:selected").union(edge.filter(isGroup).sources()), group = cy.getElementById(list.host || "").data("clients") || [];
      if (node.nonempty()) list.host = node.length === 1 ? node.id() : null;
      else if (edge.empty() || !edge.connectedNodes().some((n) => n.id() === list.host || group.includes(n.id()))) list.host = null;
      if (list.host !== was) { list.all = false; drawList(); }
      showChosen(true);
      tellChosen();
    });
  });

  // What a screen reader is told (D33): the size of the map, and the host or connection selected.
  function tellSize(connections) {
    const count = hosts().not(".mark-hidden").length, grouped = hosts(".grouped").length;
    $("map-size").textContent = count ? `${count} host(s), ${connections} connection(s)` +
      (grouped ? `, ${grouped} of the hosts in ${cy.nodes("[?clients]").length} group(s)` : "") : "empty";
  }
  function tellChosen() {
    const chosen = cy.$(":selected").not(".mark-hidden"), d = chosen.length === 1 && chosen.data();
    let said = [];
    if (d && d.clients) {
      const all = (chosen.isNode() ? chosen.connectedEdges() : chosen).data();
      said = [`${groupText(chosen.isNode() ? chosen : chosen.source())} of ${all.target}`, all.ports.length && `port ${all.ports.join(", ")}`,
              `${all.count} flow(s)`, volume(all.bytes)];
    } else if (d && chosen.isNode()) {
      said = [d.id, ...(d.names || []).slice(0, 1).map((x) => x.name), d.root && "IOC host", d.outside && "outside address",
              compromised.has(d.id) && "compromised", `${linksOf(chosen).not(".mark-hidden").length} connection(s)`];
    } else if (d) {
      const look = Object.keys(LOOKS).find((c) => chosen.hasClass(c));
      said = [`${d.source} to ${d.target}`, d.protocols.map(protocolName).join(" and "), d.ports.length && `port ${d.ports.join(", ")}`,
              `${d.count} flow(s)`, volume(d.bytes), LOOKS[look]];
    }
    $("map-chosen").textContent = said.filter((t) => t).join(", ");
  }

  // The selected connection's row.
  function showChosen(scroll) {
    const chosen = new Set(cy.$("edge:selected").map((e) => e.id()));
    let entry = null;
    for (const tr of $("strip-rows").children) {
      const on = chosen.has(tr.dataset.edge);
      tr.setAttribute("aria-selected", String(on));
      if (on) entry = tr;
      if (on && scroll) tr.scrollIntoView({ block: "nearest" });
    }
    // Tab reaches one row; the arrow keys the others.
    const stop = [...$("strip-rows").children].find((tr) => tr.tabIndex === 0);
    if (entry || !stop) setStop(entry || $("strip-rows").firstElementChild);
  }
  function setStop(tr) {
    for (const other of $("strip-rows").children) if (other.tabIndex === 0) other.tabIndex = -1;
    if (tr) tr.tabIndex = 0;
  }

  // A row pointed at, or with the focus, shows where its connection is.
  function pointAt(tr) {
    const e = tr ? faceOf(cy.getElementById(tr.dataset.edge)) : cy.collection();
    cy.batch(() => {
      cy.elements(".pointed").not(e.union(e.connectedNodes())).removeClass("pointed");
      e.union(e.connectedNodes()).addClass("pointed");
    });
  }

  // A row is its connection: a click on it is one on the map (D3).
  function chooseRow(tr) {
    const e = cy.getElementById(tr.dataset.edge);
    if (e.empty()) return;
    cy.$(":selected").unselect();
    e.select();
    const face = faceOf(e), box = face.boundingBox({ includeLabels: false }), view = cy.extent();
    if (box.x2 < view.x1 || box.x1 > view.x2 || box.y2 < view.y1 || box.y1 > view.y2) cy.center(face);
    e.emit("tap");
  }

  const rowAt = (e) => e.target.closest("#strip-rows tr");
  $("strip-rows").addEventListener("click", (e) => { if (rowAt(e)) chooseRow(rowAt(e)); });
  $("strip-rows").addEventListener("contextmenu", (e) => {
    if (!rowAt(e)) return;
    e.preventDefault();
    connectionMenu(cy.getElementById(rowAt(e).dataset.edge), e.clientX, e.clientY);
  });
  $("strip-rows").addEventListener("pointerover", (e) => pointAt(rowAt(e)));
  $("strip-rows").addEventListener("pointermove", showStretch);
  $("strip-rows").addEventListener("pointerleave", () => { pointAt(null); $("strip-tip").hidden = true; });
  $("strip-rows").addEventListener("focusin", (e) => { if (rowAt(e)) { setStop(rowAt(e)); pointAt(rowAt(e)); } });
  $("strip-rows").addEventListener("focusout", () => pointAt(null));
  $("strip-rows").addEventListener("keydown", (e) => {
    const tr = rowAt(e), rows = $("strip-rows").children;
    if (!tr) return;
    const to = { ArrowDown: tr.nextElementSibling, ArrowUp: tr.previousElementSibling,
                 Home: rows[0], End: rows[rows.length - 1] }[e.key];
    if (e.key === "Enter" || e.key === " ") chooseRow(tr); else if (to) to.focus(); else return;
    e.preventDefault();
  });
  $("strip-head").addEventListener("click", (e) => {
    const by = e.target.closest("button") && e.target.closest("th").dataset.sort;
    if (!by) return;
    list.back = by === list.by && !list.back;
    list.by = by;
    drawList();
  });
  const toRow = () => ($("strip-rows").querySelector("tr[tabindex='0']") || $("strip-body")).focus();    // the button goes
  $("strip-every").addEventListener("click", () => { list.host = null; drawList(); toRow(); });
  $("strip-more").addEventListener("click", () => { list.all = true; drawList(); toRow(); });

  // ---- its size
  try {
    const was = JSON.parse(localStorage.getItem(LIST_KEPT) || "{}");
    if (Number.isFinite(was.size)) list.size = was.size;
    list.closed = was.closed === true;
  } catch (_) { /* storage blocked: as at first */ }

  const listRoom = () => Math.max(LIST_SMALLEST, $("stage").clientHeight - 150);     // the map keeps the rest

  // Show the list as `size` and `closed` say; `keep`: remember that.
  function sizeList(keep) {
    const size = Math.round(Math.min(listRoom(), Math.max(LIST_SMALLEST, list.size)));
    $("strip").style.height = list.closed ? "auto" : `${size}px`;
    $("strip-body").hidden = $("strip-size").hidden = list.closed;
    $("strip-toggle").setAttribute("aria-expanded", String(!list.closed));
    for (const [k, v] of [["valuemin", LIST_SMALLEST], ["valuemax", listRoom()], ["valuenow", size]]) $("strip-size").setAttribute(`aria-${k}`, v);
    if (!keep) return;
    try { localStorage.setItem(LIST_KEPT, JSON.stringify({ size: list.size, closed: list.closed })); } catch (_) { /* storage blocked */ }
  }

  // The list is there with a map: before the map is laid out, which goes by the room left.
  function showStrip() {
    if (!$("strip").hidden) return;
    $("strip").hidden = false;
    sizeList(false);
    listDue();
  }

  $("strip-toggle").addEventListener("click", () => {
    const after = holdView();
    list.closed = !list.closed;
    sizeList(true);
    after();
    if (!list.closed) { drawList(); drawLanes(); }
  });
  const setSize = (size) => { list.size = Math.min(listRoom(), Math.max(LIST_SMALLEST, size)); };
  $("strip-size").addEventListener("pointerdown", (e) => {
    const from = e.clientY, size = $("strip").offsetHeight, handle = $("strip-size"), after = holdView();
    e.preventDefault();
    handle.focus();
    handle.setPointerCapture(e.pointerId);
    const move = (m) => { setSize(size + from - m.clientY); sizeList(false); };
    const done = () => {
      handle.removeEventListener("pointermove", move);
      sizeList(true);
      after();
    };
    handle.addEventListener("pointermove", move);
    handle.addEventListener("lostpointercapture", done, { once: true });
  });
  $("strip-size").addEventListener("keydown", (e) => {
    const size = { ArrowUp: list.size + 20, ArrowDown: list.size - 20, Home: LIST_SMALLEST, End: listRoom() }[e.key];
    if (size === undefined) return;
    e.preventDefault();
    const after = holdView();
    setSize(size);
    sizeList(true);
    after();
  });
  window.addEventListener("resize", () => { if (!$("strip").hidden) { sizeList(false); drawLanes(); } });
  window.threatbridge.listing = () => listTimer !== null || Boolean(latest.activity && forMap.has(latest.activity));

  // ---- filters (D17): typed expressions, applied with Enter, each removable -----------------
  const filterInput = $("filter");

  function renderFilters() {
    keepWorking();
    const items = filters.map((f) => el("li", {}, el("span", { textContent: f }),
      button("×", () => removeFilter(f), { title: `Remove the filter ${f}`, ariaLabel: `Remove the filter ${f}` })));
    keepFocus($("filter-list"), () => $("filter-list").replaceChildren(...items));
  }

  async function addFilter(text) {
    const r = await getJSON(`/api/filter?${new URLSearchParams({ filter: text })}`).catch((err) => {
      filterInput.classList.add("invalid");
      throw err;
    });
    const now = filtersAsked();
    if (now.includes(r.filter)) return;
    if (now.length >= maxFilters()) throw new Error(`At most ${maxFilters()} filters at once`);
    await requery([...now, r.filter]);
  }

  const removeFilter = (f) => requery(filtersAsked().filter((x) => x !== f)).catch(fail);

  filterInput.addEventListener("keydown", (e) => {
    if (e.key !== "Enter") return;
    const text = filterInput.value;
    if (!text.trim()) return;
    const added = () => clearForm(["filter"], [text.trim()]);
    // Late: a map asked for since has it too.
    addFilter(text).then(added).catch((err) => { if (err.late) added(); else fail(err); });
  });
  filterInput.addEventListener("input", () => filterInput.classList.remove("invalid"));

  // The protocol previewed, as a filter (INT-6).
  $("apply-protocol").addEventListener("click", () => {
    const want = protocolSelect.value;
    if (!want) return;
    addFilter(protocolName(want)).then(() => {
      if (protocolSelect.value !== want) return;
      protocolSelect.value = "";
      refreshProtocols();
    }).catch(fail);
  });

  // ---- shared exclude list --------------------------------------------------
  // What a domain entry stands for: DNS answers seen in the capture, and a live lookup.
  function resolutionText(r) {
    const parts = [];
    if (r.capture.length) parts.push(`capture: ${r.capture.join(", ")}`);
    if (r.dns.length) parts.push(`DNS: ${r.dns.join(", ")}`);
    if (r.error) parts.push(r.error);
    if (!r.capture.length && !r.dns.length && !r.error) parts.push("no addresses found");
    return parts.join(" · ");
  }

  let excludeList = null;        // as the server last gave it
  const covered = (r) => JSON.stringify([r.entries, r.resolved && Object.entries(r.resolved).map(([name, x]) => [name, x.capture, x.dns])]);

  function renderExcludes(r) {
    excludeList = r;
    count("excludes", r.entries.length);
    const items = r.entries.map((entry) => {
      const resolved = (r.resolved || {})[entry];
      const note = [resolved && resolutionText(resolved), by((r.added || {})[entry] || {}).trim()].filter(Boolean).join(" · ");
      return listEntry(entry, note, "Remove", () => removeExclude(entry));
    });
    keepFocus($("exclude-list"), () => $("exclude-list").replaceChildren(...items));
  }

  // Which of these addresses the exclude list covers. The server says: an entry may be a network or a name.
  async function excludedOf(ips) {
    if (!ips.length || (excludeList && !excludeList.entries.length)) return new Set();
    const found = await machinesOf([...new Set(ips)].map((ip) => ({ ip, time: null })));
    return new Set(found.filter((h) => h.excluded).map((h) => h.ip));
  }

  // The hosts on the exclude list go from the map, and with them those left with no connection. The map's IOC
  // host stays, as do marked hosts left alone. The hosts that were on the list.
  async function dropExcluded(theirs) {
    const off = await excludedOf(hosts().filter((n) => !n.data("root")).map((n) => n.id()));
    drop(off, theirs);
    return [...off];
  }

  function drop(off, theirs) {
    const gone = hosts().filter((n) => off.has(n.id()) && !n.data("root"));
    if (gone.empty()) return [];
    const whole = allInView(), names = gone.map((n) => n.id());
    const beside = gone.neighborhood("node[!clients]").difference(gone);
    gone.remove();
    beside.filter((n) => n.degree() === 0 && !n.data("root") && !compromised.has(n.id())).remove();
    regroup();
    if (!theirs) { settle(); if (whole) fitView(); }
    return names;
  }

  // The exclude list changed (`theirs`: not by this analyst): what is on it goes from the map, and what was
  // worked out without it is worked out again.
  async function excludesChanged(r, theirs) {
    renderExcludes(r);
    const gone = await dropExcluded(theirs);
    refreshPaths(true, false, theirs).catch(fail);   // in the background: the map stays usable meanwhile
    refreshHiding(theirs).catch(fail);
    return gone;
  }

  const some = (names) => names.slice(0, 5).join(", ") + (names.length > 5 ? ` and ${names.length - 5} more` : "");

  // Changes to the shared exclude list ask first (D37): they change every analyst's map, and
  // what an entry hid doesn't come back to a map by itself.
  async function addExclude(entry) {
    if (!agrees(`Add ${entry} to the shared exclude list? It goes from every analyst's map, and threat ` +
                        "lines and paths won't cross it.")) return false;
    const r = await write("/api/excludes", "POST", { entry });
    const gone = await excludesChanged(r);
    const resolved = (r.resolved || {})[r.entry];
    setStatus(`Excluded ${r.entry}${resolved ? ` (${resolved.capture.concat(resolved.dns).length} address(es))` : ""} for everyone` +
              (gone.length ? `: ${some(gone)} left the map` : ""));
    return true;
  }

  async function removeExclude(entry) {
    if (!agrees(`Remove ${entry} from the shared exclude list, for every analyst?`)) return;
    await excludesChanged(await write("/api/excludes", "DELETE", { entry }));
    setStatus(`Removed ${entry} from exclude list`);
  }

  $("exclude-form").addEventListener("submit", (e) => {
    e.preventDefault();
    const v = $("exclude-input").value.trim();
    if (!v) return;
    addExclude(v).then((done) => done && clearForm(["exclude-input"], [v])).catch((err) => fail(err));
  });

  // ---- threat line through a clicked edge (PCAP/NetFlow cases) --------------
  // Earlier hosts that could have led to the edge's source, and later hosts its target could have
  // reached, following time order with at most `window` between hops. A click lights up those on
  // the map; the rest are counted, and added only when asked for (D46).
  async function showThreatLine(e) {
    const q = { op: "threatline", a: e.data("source"), b: e.data("target"), from: e.data("open_from"),
                to: e.data("open_to"), window: $("window").value.trim() };
    const conn = flowsFor;                     // the connection's details, open since the click
    setStatus(`Tracing the threat line through ${q.a} → ${q.b}…`);
    const r = await answerTo(q, (path, fields) => askMap(path, params(fields), "threatline"));
    if (!r.edges.length) { setStatus(`${q.a} → ${q.b} never got through: no threat line`); return; }
    lightLine(q, r);
    showLineTimeline(r, conn, q);
  }

  // The hosts and connections of a threat line that aren't on the map.
  function lineOffMap(r) {
    const off = (id) => cy.getElementById(id).empty();
    return { hosts: r.nodes.filter((n) => off(n.id)).length,
             connections: r.edges.filter((ed) => off(`${ed.source}->${ed.target}`)).length };
  }

  function lightLine(q, r) {
    const ROLES = { up: "up", down: "down", both: "up down", selected: "line-selected" };
    const parts = [...r.nodes.map((n) => [n.id, n.role]),
                   ...r.edges.map((ed) => [`${ed.source}->${ed.target}`, ed.role])]
      .map(([id, role]) => [cy.getElementById(id), role]).filter(([x]) => x.nonempty());
    focus(parts.reduce((all, [x]) => all.union(x), cy.collection()));
    cy.batch(() => { for (const [x, role] of parts) if (ROLES[role]) x.addClass(ROLES[role]); });
    lightGroups();
    shownLine = r;
    const count = (role) => r.nodes.filter((n) => n.role === role || n.role === "both").length;
    const off = lineOffMap(r).hosts;
    setStatus(`Threat line through ${q.a} → ${q.b}: ${count("up")} earlier host(s) (violet), ` +
              `${count("down")} later host(s) (teal)${off ? `, ${off} of them not on the map` : ""}; ` +
              `≤ ${cfg.threat_hops} hops, ≤ ${q.window} at a host nobody marked.` +
              (r.truncated ? " WARNING: stopped at the host limit; the line is incomplete." : ""), false, r.truncated);
  }

  function drawLine(r) {
    for (const n of r.nodes) addNode(n.id, n.time, {});
    for (const ed of r.edges) if (ed.count) mergeEdge(ed.source, ed.target, ed.role === "up" ? "in" : "out", ed);
  }

  // The rest of a threat line onto the map.
  function addLine(q, r) {
    queries.push(q);
    draw(q, r);
    relayout();
    lightLine(q, r);
  }

  // ---- marks (D15): hosts and flows marked compromised, shared or an opened map's own -----
  const flowKey = (f) => [f.src, f.dst, f.start, f.sport, f.dport, f.proto].join("|");

  // A listed flow as a mark names it; null if it lacks what a mark needs.
  function flowOf(conn, f) {
    if (!Number.isInteger(f.sport) || !Number.isInteger(f.dport) || f.proto == null) return null;
    return { src: conn.src, dst: conn.dst, start: f.start, sport: f.sport, dport: f.dport, proto: String(f.proto) };
  }

  // When a mark says the attacker was in by, and active on the host from.
  const markTimes = (time, since, unknown) => (time || unknown) + (since ? `, active from ${since}` : "");

  // Every marked host, as the server works them out (compromised.marked_hosts, and `by` as
  // compromised.reached: the latest a path may reach it, null for any time).
  function markedHosts(hosts, flows) {
    const out = new Map(hosts.map((h) => [h.ip, { ip: h.ip, time: h.time, since: h.since, by: h.time, note: h.note || "",
                                                  direct: true, count: 1 }]));
    for (const f of flows) {
      for (const ip of new Set([f.src, f.dst])) {
        if (!out.has(ip)) out.set(ip, { ip, time: null, since: null, by: f.start, note: "", direct: false, count: 0 });
        const row = out.get(ip);
        row.count += 1;
        if (row.time == null || f.start < row.time) row.time = f.start;
        if (row.since != null && f.start < row.since) row.since = f.start;
        if (row.by != null && f.start > row.by) row.by = f.start;
      }
    }
    const cmp = (x, y) => (x < y ? -1 : x > y ? 1 : 0);
    return [...out.values()].sort((a, b) => cmp(a.time || "", b.time || "") || cmp(a.ip, b.ip));
  }

  function markEdges() {
    links().forEach((e) => { e.toggleClass("marked", markedPairs.has(e.id())); });
  }

  const FLOW_MARK = ["src", "dst", "start", "sport", "dport", "proto", "note"];

  function setMarks(hosts, flows) {
    marks = { hosts: hosts.map((h) => ({ ip: h.ip, time: h.time, since: h.since || null, note: h.note || "" })),
              flows: flows.map((f) => pick(f, FLOW_MARK)) };
    keepWorking();
    const rows = markedHosts(marks.hosts, marks.flows);
    compromised = new Map(rows.map((h) => [h.ip, h]));
    markedFlows = new Map(marks.flows.map((f) => [flowKey(f), f]));
    markedPairs = new Set(marks.flows.map((f) => `${f.src}->${f.dst}`));
    cy.batch(() => {
      cy.nodes("[!clients]").forEach((n) => { n.data("compromised", compromised.has(n.id())); });
      markEdges();
    });
    renderCompromised(rows);
  }

  // The marks changed: show them, and redo what depends on them.
  function marksChanged(hosts, flows, quiet, theirs) {
    const before = new Set(compromised.keys());
    setMarks(hosts, flows);
    if (detailsFor) refreshDetails(detailsFor);
    if (flowsFor && lastFlows) renderFlows(flowsFor, lastFlows);
    if (filters.length) {          // shown only for its mark, a host with no flow left goes (C2)
      cy.nodes("[!clients]").filter((n) => before.has(n.id()) && !compromised.has(n.id()) && n.degree() === 0 &&
                               !n.data("root")).remove();
    }
    refreshPaths(quiet, false, theirs).catch(fail);   // in the background: the map stays usable meanwhile
    refreshHiding(theirs).catch(fail);
  }

  let makers = new Map();        // address or flow key -> the shared mark, with who made it (D56)
  const maker = (key) => (localMap ? "" : by(makers.get(key) || {}).trim());

  function showShared(view, quiet, theirs) {
    shared = view;
    makers = new Map([...view.marked.map((h) => [h.ip, h]), ...view.flows.map((f) => [flowKey(f), f])]);
    marksChanged(view.marked, view.flows, quiet, theirs);
  }

  function renderCompromised(rows) {
    count("compromised-section", rows.length);
    const typing = noting && noting.form.contains(document.activeElement) ? document.activeElement : null;
    const hosts = rows.map((h) => {
      const through = h.count - (h.direct ? 1 : 0);
      const note = [through && `${h.direct ? "marked, and " : ""}through ${through} marked flow(s)`, h.direct && maker(h.ip)];
      return withNote(listEntry(`${h.ip} @ ${markTimes(h.time, h.since, "time unknown")}`, note.filter(Boolean).join(" · "),
                                "Remove", () => confirmUnmark(h.ip)), h.direct ? h.ip : null, h.ip, h.note);
    });
    const flows = marks.flows.map((f) => withNote(listEntry(
      `${f.src} → ${f.dst} @ ${f.start}`, [`${f.proto} ${f.sport} → ${f.dport}`, maker(flowKey(f))].filter(Boolean).join(" · "),
      "Remove", () => confirmUnmarkFlow(f)), flowKey(f), `the flow ${f.src} → ${f.dst} at ${f.start}`, f.note));
    if (noting && !hosts.concat(flows).some((li) => li.contains(noting.form))) noting = null;     // its mark is gone
    keepFocus($("compromised-list"), () => $("compromised-list").replaceChildren(...hosts));
    keepFocus($("marked-flow-list"), () => $("marked-flow-list").replaceChildren(...flows));
    if (typing && typing.isConnected) typing.focus();
  }

  // ---- notes on marks: written in the mark's entry. Drawn again meanwhile, the list keeps what is typed.
  let noting = null;        // {key, form}: the note being written

  // A mark's entry, with its note and a button to write it. key: the address or flow key, null for a host that is
  // marked through its flows only.
  function withNote(li, key, what, note) {
    if (key === null) return li;
    if (noting && noting.key === key) { li.classList.add("noting"); li.append(noting.form); return li; }
    if (note) li.firstChild.append(el("small", { className: "note", textContent: note }));
    li.append(el("span", { className: "buttons" }, li.lastChild,
                 button("Note", () => writeNote(key, what), { ariaLabel: `Note on ${what}` })));
    return li;
  }

  const markOf = (key) => marks.hosts.find((h) => h.ip === key) || marks.flows.find((f) => flowKey(f) === key);
  const drawMarks = () => renderCompromised([...compromised.values()]);

  function writeNote(key, what) {
    const box = el("input", { value: markOf(key).note || "", maxLength: cfg.limits.note, ariaLabel: `Note on ${what}` });
    const form = el("form", { className: "entry-form note-form" }, box, el("button", { type: "submit", textContent: "Save" }));
    const close = () => {
      noting = null;
      drawMarks();
      const again = [...document.querySelectorAll("#compromised-section .buttons button")].find((b) => b.ariaLabel === `Note on ${what}`);
      if (again) again.focus();
    };
    form.addEventListener("submit", (e) => {
      e.preventDefault();
      saveNote(key, what, box.value.trim()).then((done) => done && noting && noting.form === form && close()).catch(fail);
    });
    box.addEventListener("keydown", (e) => { if (e.key === "Escape") { e.stopPropagation(); close(); } });
    noting = { key, form };
    drawMarks();
    box.focus();
  }

  // Asks before another note goes (D37). False if the analyst says no.
  async function saveNote(key, what, note) {
    const was = markOf(key);
    if (!was || (was.note || "") === note) return true;
    if (was.note && !agrees(`${note ? "Replace" : "Remove"} the note on ${what} ${localMap ? "in this map" : "for everyone"}: “${was.note}”?`)) {
      return false;
    }
    const { since: _, ...mark } = was;                 // the mark's own stays, whatever it is by now
    await changeMarks(() => write(`/api/compromised${was.ip ? "" : "/flows"}`, "POST", { ...mark, note }), () => { was.note = note; });
    setStatus(`${note ? "Saved" : "Removed"} the note on ${what}`);
    return true;
  }

  // A change to the marks: written to the shared list, or, with an opened map, to its own.
  async function changeMarks(sharedWrite, localChange) {
    if (localMap) {
      localChange();
      marksChanged(marks.hosts, marks.flows);
    } else {
      showShared(await sharedWrite());
    }
  }

  // A time as it was typed, in ms: UTC unless it says otherwise, as the server reads it (parse_time).
  function instant(text) {
    if (!text) return null;
    if (/^\d{10,13}(\.\d+)?$/.test(text)) return Math.floor(text > 1e11 ? +text : text * 1000);
    const [day, time] = [text.slice(0, 10), text.slice(11)];
    return Date.parse(time ? `${day}T${time}${/Z$|[+-]\d\d(:?\d\d)?$/i.test(time) ? "" : "Z"}` : day);
  }

  // Marking a host marked already keeps its note, and asks before changing its times (D37): the
  // mark may be another analyst's. `since` (active from) left out: the mark's own stays.
  async function markCompromised(ip, time, since, note) {
    const before = marks.hosts.find((h) => h.ip === ip);
    const active = since === undefined ? before && before.since : since;
    const goes = before && note && before.note && before.note !== note;         // its note, for another
    const changes = [];
    if (before && (instant(before.time) !== instant(time) || instant(before.since) !== instant(active))) {
      changes.push(`it to ${markTimes(time, active, "time unknown")}`);
    }
    if (goes) changes.push(`its note to “${note}”`);
    if (changes.length &&
        !agrees(`${ip} is marked compromised ${before.time ? "at " : ""}` +
                        `${markTimes(before.time, before.since, "(time unknown)")} ${localMap ? "in this map" : "for everyone"}` +
                        `${goes ? `, with the note “${before.note}”` : ""}. Change ${changes.join(" and ")}?`)) {
      return false;
    }
    let local = null;
    if (localMap) {      // checked and written as the server would (an IP, times to the ms)
      const resolved = async (ts) => {
        const params = new URLSearchParams({ ip });
        if (ts) params.set("ts", ts);
        const r = await getJSON(`/api/resolve?${params}`);
        return { ip: r.ip, time: ts ? r.anchor : null };
      };
      const [by, from] = [await resolved(time), await resolved(active)];
      local = { ip: by.ip, time: by.time, since: from.time, note: note || (before ? before.note : "") };
    }
    // Not sent, the server keeps what it has, which may be newer than this page's copy.
    await changeMarks(() => write("/api/compromised", "POST", { ip, time, since, note: note || undefined }),
                      () => { marks.hosts = marks.hosts.filter((h) => h.ip !== local.ip).concat([local]); });
    refreshDetails(ip);
    setStatus(`Marked ${ip} compromised${time ? " at" : ""} ${markTimes(time, active, "(time unknown)")}`);
    return true;
  }

  // The side panel's Remove: asks first, naming the marked flows that go with the host (D32).
  async function confirmUnmark(ip) {
    const flows = marks.flows.filter((f) => f.src === ip || f.dst === ip).length;
    const what = flows ? `${ip} and its ${flows} marked flow${flows === 1 ? "" : "s"}` : ip;
    if (!agrees(`Unmark ${what} ${localMap ? "in this map" : "for everyone"}?`)) return;
    await unmarkCompromised(ip);
  }

  async function unmarkCompromised(ip) {
    await changeMarks(() => write("/api/compromised", "DELETE", { ip }), () => {
      marks.hosts = marks.hosts.filter((h) => h.ip !== ip);
      marks.flows = marks.flows.filter((f) => f.src !== ip && f.dst !== ip);
    });
    refreshDetails(ip);
    setStatus(`Unmarked ${ip}`);
  }

  async function markFlow(key) {
    const before = marks.flows.find((f) => flowKey(f) === flowKey(key));
    const { note: _, ...flow } = key;                 // no note: a flow marked already keeps its own
    await changeMarks(() => write("/api/compromised/flows", "POST", flow), () => {
      marks.flows = marks.flows.filter((f) => flowKey(f) !== flowKey(key))
        .concat([Object.assign({}, flow, { note: before ? before.note : "" })]);
    });
    setStatus(`Marked the flow ${key.src} → ${key.dst} at ${key.start} compromised`);
  }

  async function confirmUnmarkFlow(key) {
    if (!agrees(`Unmark the flow ${key.src} → ${key.dst} at ${key.start} ${localMap ? "in this map" : "for everyone"}?`)) return;
    await unmarkFlow(key);
  }

  async function unmarkFlow(key) {
    await changeMarks(() => write("/api/compromised/flows", "DELETE", key), () => {
      marks.flows = marks.flows.filter((f) => flowKey(f) !== flowKey(key));
    });
    setStatus(`Unmarked the flow ${key.src} → ${key.dst} at ${key.start}`);
  }

  $("compromised-form").addEventListener("submit", (e) => {
    e.preventDefault();
    const fields = ["compromised-ip", "compromised-time", "compromised-since", "compromised-note"];
    const values = fields.map((id) => $(id).value.trim());
    if (!values[0]) return;
    markCompromised(...values).then((done) => done && clearForm(fields, values)).catch((err) => fail(err));
  });

  // What other analysts changed appears within a few seconds: marks (D15; an opened map keeps its own) and the
  // exclude list (D55). A server that no longer answers, or no longer knows this browser, is told: the map
  // would go on showing what it last heard.
  const POLL_PATIENCE = 10000;   // ms, to wait for an answer
  let heard = new Date(), polling = false;

  async function pollShared() {
    if (polling) return;
    polling = true;
    const get = async (url) => {
      const r = await fetch(url, { credentials: "same-origin", signal: AbortSignal.timeout(POLL_PATIENCE) });
      if (!r.ok) throw Object.assign(new Error(), { status: r.status });
      return r.json();
    };
    try {
      const before = writes;
      const [view, list] = await Promise.all([get("/api/compromised"), get("/api/excludes")]);
      heard = new Date();
      tellLost();
      if (before !== writes) return;             // asked before this analyst's own change: the next check tells
      if (!shared || view.version !== shared.version || !excludeList || covered(list) !== covered(excludeList)) refreshChanges();
      if (!shared || view.version !== shared.version) {
        if (localMap) shared = view; else showShared(view, true, true);
      }
      if (!excludeList || covered(list) !== covered(excludeList)) {
        const gone = await excludesChanged(list, true);
        if (gone.length) setStatus(`The exclude list changed: ${some(gone)} left the map`);
      } else if (JSON.stringify(list.resolved) !== JSON.stringify(excludeList.resolved)) {
        renderExcludes(list);                    // a name that can't be looked up any more, or can again
      }
    } catch (err) {
      tellLost(err.status || 0);
    } finally {
      polling = false;
    }
  }

  // Over the map: since when it hasn't heard from the server. A lost login at once, no answer after two checks.
  function tellLost(status) {
    const lost = status !== undefined && (status === 401 || new Date() - heard > 2.4 * pollEvery());
    const what = status === 401 ? "Login expired" : status ? `The server answers with an error (HTTP ${status})` : "No answer from the server";
    const text = lost ? `${what}. Marks and excludes are as of ${heard.toISOString().slice(11, 19)} UTC.` : "";
    if ($("lost").textContent !== text) $("lost").textContent = text;       // read out once
    $("lost").hidden = !lost;
  }
  const pollEvery = () => (cfg.marks_poll || 5) * 1000;

  // An answer worked out with other shared marks, or another exclude list, than the page knows: someone changed them since its last check.
  // The next one takes them as changed, even if they were changed back by then.
  function usedMarks(r) {
    if (shared && !localMap && r.made_with.marks !== shared.version) shared = Object.assign({}, shared, { version: null });
    if (excludeList && r.made_with.excludes.join(" ") !== excludeList.entries.join(" ")) {
      excludeList = Object.assign({}, excludeList, { resolved: null });
    }
  }

  // ---- an opened map's own marks, until shared (D19) ------------------------------------------
  function showLocal() {
    $("local-marks").hidden = !localMap;
    $("local-marks-name").textContent = localMap || "";
  }

  function leaveLocal() {
    localMap = null;
    showLocal();
    if (shared) showShared(shared, true);
  }

  // The shared marks as they are now, those that go named (D37). The server refuses if they have changed since
  // (D55): then the question is asked again.
  async function shareMarks() {
    const mine = marks.hosts.length + marks.flows.length;
    let r = null;
    for (let changed = ""; !r; changed = "The shared marks have changed meanwhile. ") {
      const now = await getJSON("/api/compromised");
      const own = new Map(marks.hosts.map((h) => [h.ip, h])), ownFlows = new Set(marks.flows.map(flowKey));
      const gone = [...now.marked.filter((h) => !own.has(h.ip)).map((h) => h.ip),
                    ...now.flows.filter((f) => !ownFlows.has(flowKey(f))).map((f) => `${f.src} → ${f.dst} at ${f.start}`)];
      const others = now.marked.filter((h) => own.has(h.ip) && ["time", "since", "note"].some((k) => (h[k] || "") !== (own.get(h.ip)[k] || "")));
      if (!agrees(`${changed}Replace the ${now.marked.length + now.flows.length} shared mark(s) with this map's ${mine}? ` +
                   `${gone.length ? `Unmarked for everyone: ${some(gone)}. ` : ""}` +
                   `${others.length ? `Times or notes replaced: ${some(others.map((h) => h.ip))}. ` : ""}Every analyst's map will show them.`)) return;
      try {
        r = await write("/api/compromised", "PUT", { hosts: marks.hosts, flows: marks.flows, version: now.version });
      } catch (err) {
        if (err.status !== 409) throw err;
      }
    }
    localMap = null;
    showLocal();
    showShared(r, true);
    setStatus(`Shared this map's ${mine} mark(s) with every analyst`);
  }

  $("share-marks").addEventListener("click", () => shareMarks().catch(fail));

  // ---- hiding by the marks (D16): only marked and suspect connections stay in their part -----
  let hidingAsked = 0, hidingTimer = null, hidingWaiting = false, hidingBusy = 0;
  let hidingOurs = false;        // whether something this analyst did asked for it (D51)
  let drawingTheirs = false;     // while what another analyst's mark brings is drawn

  function hidingDue() {
    if (!drawingTheirs) hidingOurs = true;
    clearTimeout(hidingTimer);
    hidingWaiting = true;
    hidingTimer = setTimeout(() => { hidingWaiting = false; refreshHiding(true).catch(fail); }, 30);
  }

  // Whether the hiding is still being worked out (the map may yet be laid out again).
  window.threatbridge.settling = () => hidingWaiting || hidingBusy > 0 || pathsBusy !== null || coming !== null;

  cy.on("add remove", "edge[!clients]", () => { if (cfg.suspects) hidingDue(); });
  cy.on("add", "edge", (evt) => { evt.target.toggleClass("marked", markedPairs.has(evt.target.id())); });

  let hiddenWith = null;         // the settings that what is hidden was worked out with
  async function refreshHiding(theirs) {
    if (!cfg.suspects) return;
    if (!theirs) hidingOurs = true;
    const asked = ++hidingAsked;
    const edges = links();
    giveUp("suspect"); giveUp("joining");
    const marked = hosts().filter((n) => compromised.has(n.id())).length;
    if (edges.empty() || !marked) { applyHiding(null); hiddenWith = null; applyJoining([]); return; }
    hidingBusy += 1;
    try {
      const sent = { edges: drawn(edges) };
      const r = await askLatest("suspect", "/api/suspect", windowParams(), sent);
      if (asked !== hidingAsked) return;
      applyHiding(r.edges);
      hiddenWith = r.made_with;
      usedMarks(r);
      if (marked > 1) await refreshJoining(sent, () => asked === hidingAsked); else applyJoining([]);
    } catch (err) {
      if (asked === hidingAsked) throw err;            // else a newer request took its place
    } finally {
      hidingBusy -= 1;
      if (asked === hidingAsked) hidingOurs = false;
    }
  }

  // Which of them are on a path between compromised hosts (D45): asked for once the rest is shown, as
  // on a large map it can take longer. Until then those of before stay red, for a second at most.
  async function refreshJoining(sent, wanted) {
    const slow = setTimeout(() => { if (wanted()) applyJoining([]); }, 1000);
    try {
      const r = await askLatest("joining", "/api/joining", windowParams(), sent);
      if (!wanted()) return;
      applyJoining(r.connections);
      usedMarks(r);
    } catch (err) {
      if (wanted()) {
        applyJoining([]);
        $("hidden-note").textContent += " The search for paths between compromised hosts stopped early: none is red.";
      }
      throw err;
    } finally {
      clearTimeout(slow);
    }
  }

  function applyJoining(connections) {
    const joining = new Set(connections.map((c) => `${c.source}->${c.target}`));
    cy.batch(() => { for (const e of links()) e.toggleClass("joining", joining.has(e.id())); });
  }

  // The toolbar's Window and time range, as a query sends them.
  const windowParams = () => withRange(new URLSearchParams({ window: $("window").value.trim() }));

  // Connections as first drawn, before the marks narrowed them.
  const drawn = (edges) => edges.map((e) => ({ source: e.data("source"), target: e.data("target"),
                                               from: e.data("full").open_from, to: e.data("full").open_to }));

  // Show what /api/suspect said of each connection (null: nothing hidden): a hidden one goes, a
  // kept one shows only its marked and suspect flows (dashed if none is marked), and a host
  // left with no connection in a part of the map the marks affect goes too, unless marked.
  function applyHiding(entries) {
    const hiddenNow = () => cy.elements(".mark-hidden").map((x) => x.id()).sort().join(" ");
    const before = hiddenNow(), were = cy.nodes(".mark-hidden"), follow = hidingOurs && allInView();
    cy.batch(() => {
      cy.elements("[!clients]").removeClass("mark-hidden suspect called-back");
      for (const e of links()) if (e.data("kept")) { e.removeData("kept"); e.data(shown(e.data("full"))); }
      if (entries) hideStranded(hideEdges(entries));
    });
    const hidden = cy.edges(".mark-hidden").length;
    $("hidden-note").textContent = hidden ? `${hidden} connection(s) hidden by marks` : "";
    if (hiddenNow() !== before) {
      relayout(!hidingOurs);
      if (follow) fitView(); else tellUnseen(were.not(OFF));
    }
    hidingOurs = false;
    refreshProtocols();
  }

  // Hide or narrow each connection the marks affect; the hosts at their ends.
  function hideEdges(entries) {
    const affected = new Set();
    for (const x of entries) {
      const e = cy.getElementById(`${x.source}->${x.target}`);
      if (e.empty() || x.status === "unaffected") continue;
      affected.add(x.source); affected.add(x.target);
      if (x.status === "hidden") { e.addClass("mark-hidden"); continue; }
      e.data(Object.assign(shown(x), { kept: { marked: x.marked, suspect: x.suspect, within: x.within } }));
      if (!x.marked) e.addClass(x.called_back ? "suspect called-back" : "suspect");
    }
    return affected;
  }

  function hideStranded(affected) {
    for (const n of hosts()) {
      if (affected.has(n.id()) && !compromised.has(n.id()) && !n.data("root") &&
          n.connectedEdges().not(".mark-hidden").empty()) n.addClass("mark-hidden");
    }
  }

  // ---- attack paths between marked hosts -------------------------------------------------
  // The connection a hop goes over: a call back goes over one that its target opened.
  const opened = (h) => (h.called_back ? [h.target, h.source] : [h.source, h.target]);

  function pathElements(p) {
    let els = cy.collection();
    for (const h of p.hops) {
      els = els.union(cy.getElementById(h.source)).union(cy.getElementById(h.target))
        .union(cy.getElementById(opened(h).join("->")));
    }
    return els;
  }

  // Put paths on the map, their connections marked with `cls`.
  // Attack paths are searched again after every change to the marks: they don't bring back a host the
  // analyst took off the map (D51).
  const takenOff = () => new Set(queries.filter((q) => q.op === "remove" && cy.getElementById(q.ip).empty()).map((q) => q.ip));

  function drawPaths(paths, cls) {
    const off = cls === "attack" ? takenOff() : new Set();
    cy.batch(() => {
      cy.edges().removeClass(`${cls} ${cls}-back`);
      for (const p of paths) {
        for (const h of p.hops) {
          if (off.has(h.source) || off.has(h.target)) continue;
          addNode(h.source, h.time, {});
          addNode(h.target, h.time, {});
          const ports = h.proto === "tcp" || h.proto === "udp" ? [h.dport] : [];
          mergeEdge(...opened(h), "out", { count: 1, ports, protocols: h.protocols, first_seen: h.start, last_seen: h.start,
                                           open_from: h.time, open_to: h.time })
            .addClass(h.called_back ? `${cls} ${cls}-back` : cls);
        }
      }
      markEdges();
    });
  }

  // The accounts of each hop of a path (D28), "CORP\\alice → CORP\\admin", a hop whose account
  // differs from the hop before it highlighted; null when no hop's account is known.
  function pathAccounts(p) {
    const names = p.hops.map((h) => accountNames(h.accounts));
    if (!names.some((n) => n.length)) return null;
    const small = el("small", { className: "accounts" });
    let before = null;
    names.forEach((n, i) => {
      if (i) small.append(" → ");
      const changed = before && n.length && !n.some((a) => before.includes(a));
      small.append(el("span", { className: changed ? "changed" : "", textContent: n.length ? n.join("/") : "?" }));
      if (n.length) before = n;
    });
    return small;
  }

  // ---- timelines (D30): a path's hops, or a threat line's connections, in time order ----------
  // Less than 0 where the two times are of clocks that differ (D42).
  const gapText = (from, to) => {
    const seconds = (Date.parse(to) - Date.parse(from)) / 1000;
    return seconds <= -0.5 ? `−${duration(-seconds)}` : `+${duration(Math.max(0, seconds))}`;
  };
  const LINE_PARTS = { up: "earlier", selected: "selected", down: "later" };

  const callBack = (h) => `${h.target} connected to ${h.source}`;

  // {title, columns, rows: [{cells (the copied text), time, gap, hosts, meta, accounts, part}]}.
  function pathTimeline(p, what) {
    const columns = ["Time", "Gap", "From", "To", "Opened by", "Opened", "Proto", "Src port", "Dst port", "Protocol", "Packets", "Bytes",
                     "Bytes sent", "Bytes received"];
    if (hasLogons()) columns.push("Accounts");
    const rows = p.hops.map((h, i) => {
      const gap = i ? gapText(p.hops[i - 1].time, h.time) : "";
      const accounts = accountNames(h.accounts);
      const cells = [h.time, gap, h.source, h.target, opened(h)[0], h.start, h.proto, h.sport, h.dport,
                     h.protocols.map(protocolName).join("/"), h.packets, h.bytes, h.bytes_sent, h.bytes_received];
      if (hasLogons()) cells.push(accounts.join(", "));
      const meta = [h.called_back && callBack(h), h.start < h.time && `open since ${h.start}`, flowMeta(h)]
        .filter((x) => x).join(" · ");
      return { cells, time: h.time, gap, hosts: `${h.source} → ${h.target}`, meta, accounts };
    });
    const hosts = [p.hops[0].source, ...p.hops.map((h) => h.target)];
    return { title: `${what} ${hosts.join(" → ")}`, columns, rows };
  }

  function lineTimeline(r) {
    const columns = ["First flow", "Last flow", "Gap", "From", "To", "Part", "Flows", "Dst ports", "Protocols"];
    const labelled = r.edges.some((e) => e.accounts);
    if (labelled) columns.push("Accounts");
    const edges = r.edges.filter((e) => e.count && e.first_seen)
      .sort((x, y) => x.first_seen.localeCompare(y.first_seen) || x.source.localeCompare(y.source));
    const rows = edges.map((e, i) => {
      const gap = i ? gapText(edges[i - 1].first_seen, e.first_seen) : "";
      const accounts = e.accounts || [];
      const protocols = e.protocols.map(protocolName).join("/");
      const cells = [e.first_seen, e.last_seen, gap, e.source, e.target, LINE_PARTS[e.role], e.count,
                     e.ports.join(", "), protocols];
      if (labelled) cells.push(accounts.join(", "));
      const meta = [`${e.count.toLocaleString("en-US")} flow${e.count === 1 ? "" : "s"}`, e.ports.join(", "), protocols]
        .filter((x) => x).join(" · ");
      return { cells, time: e.first_seen, gap, hosts: `${e.source} → ${e.target}`, meta, accounts, part: e.role };
    });
    return { title: `Threat line through ${r.a} → ${r.b}`, columns, rows };
  }

  // Tab-separated, a header line first: pastes into a spreadsheet or a report. A spreadsheet takes the quotes off
  // a cell that starts with one, so that is never the first character either. The gaps ("+10 min") stay as shown.
  function timelineText(t) {
    const cell = (v, gap) => (v === gap ? v : cellText(String(v ?? "").replace(/[\t\r\n]+/g, " ")).replace(/^\s*"/, "'$&"));
    return [t.columns.join("\t"), ...t.rows.map((r) => r.cells.map((v) => cell(v, r.gap)).join("\t"))].join("\n") + "\n";
  }

  function timelineList(t) {
    const copy = button("Copy", () => navigator.clipboard.writeText(timelineText(t))
      .then(() => setStatus(`${t.title}: timeline copied to clipboard`)).catch(fail), { className: "copy" });
    const list = el("ol", { className: "timeline" }, ...t.rows.map((r) => {
      const li = el("li", { className: r.part || "" },
                    el("span", { className: "time", textContent: r.time }),
                    r.gap ? el("span", { className: "gap", textContent: r.gap }) : "",
                    el("div", { textContent: r.hosts }), el("small", { textContent: r.meta }));
      if (r.accounts.length) li.append(el("small", { className: "accounts", textContent: `Account: ${r.accounts.join(", ")}` }));
      return li;
    }));
    return [list, copy];
  }

  // A path's timeline in the details panel.
  function showPathTimeline(p, what) {
    const t = pathTimeline(p, what);
    detailsFor = null;
    flowsFor = null;
    lastFlows = null;
    $("detail-body").replaceChildren(el("h3", { className: "timeline-title", textContent: t.title }), ...timelineList(t));
  }

  // A threat line's timeline under its connection's details, folded.
  function showLineTimeline(r, conn, q) {
    const section = $("line-timeline");
    if (!section || flowsFor !== conn) return;          // another element was clicked meanwhile
    const t = lineTimeline(r);
    section.replaceChildren(el("details", {}, el("summary", { textContent: `Threat line timeline (${t.rows.length})` }),
                                ...timelineList(t)));
    const off = lineOffMap(r), few = (n, what) => (n ? [`${n} ${what}${n === 1 ? "" : "s"}`] : []);
    const rest = [...few(off.hosts, "host"), ...few(off.connections, "connection")].join(" and ");
    if (!rest) return;
    const add = button(`Add ${rest} to the map`, () => {
      add.remove();
      addLine(q, r);
    }, { className: "add-line" });
    section.prepend(add);
  }

  // "a → b → c", and below it the first and last hop's times; click to focus on the path.
  function pathItem(p, what) {
    const hosts = [p.hops[0].source, ...p.hops.map((h) => h.target)];
    // In spans: a timestamp wraps as a whole.
    const [first, last] = [p.hops[0], p.hops[p.hops.length - 1]].map((h) => el("span", { textContent: h.time }));
    const entry = el("div", { textContent: hosts.join(" → ") }, el("small", {}, first, " → ", last));
    const li = el("li", { className: "path" }, entry);
    if (p.hops[0].called_back) entry.append(el("small", { textContent: callBack(p.hops[0]) }));
    const accounts = pathAccounts(p);
    if (accounts) {
      entry.append(accounts);
      if (accounts.querySelector(".changed")) li.classList.add("account-change");
    }
    clickable(entry, () => {
      focus(pathElements(p));
      setStatus(`${what} ${hosts[0]} → ${hosts[hosts.length - 1]}, ${p.hops.length} hop(s)`);
      showPathTimeline(p, what);
    });
    return li;
  }

  // Re-run after every change to compromised hosts or excludes, in the background; draws the
  // paths in red. The server sends the first few paths per pair of hosts; "Show all" lists the rest.
  let pathsBusy = null;     // the search under way (a promise), until its answer is shown
  let pathsMissing = null;  // why the list isn't the answer; null if it is
  let pathsWith = null;     // the settings it was worked out with
  let pathsOurs = false;    // whether something this analyst did asked for it (D51)
  async function refreshPaths(quiet, goOn, theirs) {
    if (!cfg.analysis) return;
    if (!theirs) pathsOurs = true;
    giveUp("paths");
    const mine = pathsBusy = searchPaths(quiet, goOn, () => mine === pathsBusy);
    try { await mine; } finally { if (mine === pathsBusy) { pathsBusy = null; pathsOurs = false; } }
  }

  async function searchPaths(quiet, goOn, wanted) {
    await sleep(100);                    // marks made in quick succession are searched once
    if (!wanted()) return;
    const slow = setTimeout(() => { if (wanted()) noPaths("Searching…"); }, 1000);
    const params = windowParams();
    if (goOn) params.set("go_on", "true");
    let r;
    try {
      r = await askLatest("paths", "/api/paths", params);
    } catch (err) {
      if (!wanted()) return;             // a newer search took its place
      if (err.seconds) {
        noPaths(`The search would take about ${duration(err.seconds)}.`, "Search anyway");
        setStatus(`Attack paths not searched: that would take about ${duration(err.seconds)}`);
        return;
      }
      noPaths("The search stopped early.", "Search again");
      throw err;
    } finally {
      clearTimeout(slow);
    }
    if (wanted()) showPaths(r, quiet);
  }

  // No list of paths, and why; with a button that searches, however long it takes.
  function noPaths(why, again) {
    shownPaths = pathsWith = null;
    pathsMissing = why;
    drawPaths([], "attack");
    count("paths", "");
    const li = hintItem(why);
    if (again) li.append(" ", button(again, () => refreshPaths(false, true)));
    keepFocus($("path-list"), () => $("path-list").replaceChildren(li));
  }

  const PATHS_SHOWN = 3;            // of each pair of hosts, until the analyst asks for the rest
  const openPairs = new Set();      // the pairs asked for: "from->to"
  const absentText = (hosts) => `Not in the evidence: ${hosts.join(", ")}`;

  function showPaths(r, quiet) {
    shownPaths = r.pairs;
    pathsWith = r.made_with;
    usedMarks(r);
    pathsMissing = null;
    const paths = r.pairs.flatMap((pair) => pair.paths);
    drawingTheirs = !pathsOurs;
    try { drawPaths(paths, "attack"); } finally { drawingTheirs = false; }
    if (paths.length) relayout(!pathsOurs);
    const entries = r.pairs.flatMap((pair) => {
      const head = el("li", { className: "pair" }, el("span", { textContent: `${pair.from} → ${pair.to}: ` +
        (pair.truncated ? `first ${pair.paths.length} paths` : `${pair.paths.length} path(s)`) }));
      if (pair.truncated) head.append(button("Show all", () => findRoutesBetween(pair.from, pair.to)));
      const id = `${pair.from}->${pair.to}`, items = pair.paths.map((p) => pathItem(p, "Attack path"));
      if (items.length <= PATHS_SHOWN + 1 || openPairs.has(id)) return [head, ...items];
      const rest = items.splice(PATHS_SHOWN), more = el("li", { className: "more" });
      more.append(button(`${rest.length} more`, () => { openPairs.add(id); more.replaceWith(...rest); rest[0].firstChild.focus(); }));
      return [head, ...items, more];
    });
    if (!r.pairs.length && compromised.size > 1) entries.push(hintItem("No time-consistent path between the marked hosts."));
    if (r.absent.length) entries.push(hintItem(absentText(r.absent)));
    keepFocus($("path-list"), () => $("path-list").replaceChildren(...entries));
    const more = r.pairs.some((pair) => pair.truncated) ? "+" : "";
    count("paths", compromised.size > 1 ? `${paths.length.toLocaleString("en-US")}${more}` : "");
    if (!quiet) setStatus(`${paths.length}${more} attack path(s) between ${compromised.size} compromised host(s)`);
  }

  // ---- every path between two hosts -----------------------------------------
  // The attacker leaves the first host once active on it, and is in on the second by its time.
  function compromiseTime(ip, end) {
    const h = compromised.get(ip);
    return (h && (end === "src" ? h.since : h.by)) || "";
  }

  // From the host menu: set one end (with its compromise time, if marked); search once both are set.
  function routeEnd(ip, end) {
    const other = end === "src" ? "dst" : "src";
    $(`route-${end}`).value = ip;
    $(`route-${end}-time`).value = compromiseTime(ip, end);
    const otherIp = $(`route-${other}`).value.trim();
    if (otherIp && otherIp !== ip) return findRoutes();
    unfold("routes");
    $(`route-${other}`).focus();
    setStatus(`Now enter the host to find paths ${end === "src" ? "to" : "from"} (side panel)`);
    return null;
  }

  async function findRoutesBetween(src, dst) {
    for (const [end, ip] of [["src", src], ["dst", dst]]) {
      $(`route-${end}`).value = ip;
      $(`route-${end}-time`).value = compromiseTime(ip, end);
    }
    await findRoutes();
  }

  async function findRoutes() {
    unfold("routes");
    const src = $("route-src").value.trim(), dst = $("route-dst").value.trim();
    if (!src || !dst) { setStatus("Enter both hosts to find the paths between them", true); return; }
    const q = { op: "routes", src, dst, src_time: $("route-src-time").value.trim(),
                dst_time: $("route-dst-time").value.trim(), window: $("window").value.trim() };
    setStatus(`Finding every path from ${src} to ${dst}…`);
    shownRoutes = null;
    drawPaths([], "route");
    $("route-list").replaceChildren();
    $("route-summary").textContent = "";
    let r;
    try {
      r = await logged(q, "routes");
    } catch (err) {
      if (!err.late) $("route-summary").textContent = `${src} to ${dst}: the search stopped early.`;
      throw err;
    }
    draw(q, r);
    relayout();
    if (r.paths.length) {
      const edges = cy.edges(".route");
      focus(edges.union(edges.connectedNodes()));
    }
    setStatus(`${$("route-summary").textContent} At most ${cfg.threat_hops} hops, ${q.window} at a host nobody marked.`,
              false, r.truncated);
  }

  // Every path between two hosts, drawn and listed.
  function showRoutes(r) {
    drawPaths(r.paths, "route");
    shownRoutes = r;
    $("route-list").replaceChildren(...r.paths.map((p) => pathItem(p, "Path")));
    if (!r.paths.length) $("route-list").append(hintItem("No time-consistent path."));
    if (r.absent.length) $("route-list").append(hintItem(absentText(r.absent)));
    $("route-summary").textContent = r.truncated
      ? `First ${r.paths.length} paths from ${r.src} to ${r.dst}, shortest first. There are more: ` +
        "narrow them with the Window, the time range or the exclude list."
      : `${r.paths.length} path(s) from ${r.src} to ${r.dst}.`;
  }

  $("route-form").addEventListener("submit", (e) => {
    e.preventDefault();
    findRoutes().catch((err) => fail(err));
  });

  // ---- beacons and long connections (ATK-12): listed in the side panel, and marked on the
  // connections drawn. Loaded with each map and each change of filters or time range.
  function duration(seconds) {
    if (seconds < 90) return `${Math.round(seconds)} s`;
    if (seconds < 5400) return `${Math.round(seconds / 60)} min`;
    const h = Math.floor(seconds / 3600), m = Math.round((seconds % 3600) / 60);
    return m ? `${h} h ${m} min` : `${h} h`;
  }

  const beaconText = (b) => `every ${duration(b.interval)} (±${Math.round(b.jitter * 100)}%) to ` +
    `${b.dport == null ? b.proto : `${b.dport}/${b.proto}`}, ${b.flows} flows, score ${b.score.toFixed(2)}`;

  const FLAGGED_SHOWN = 20;      // of each list, until the analyst asks for all

  // One of the two lists, as sent: those to outside addresses, then those to inside hosts (D44).
  // `note(row)` says why it is listed.
  function flaggedList(id, rows, total, note, all) {
    const shown = all ? rows : rows.slice(0, FLAGGED_SHOWN);
    const n = (v) => v.toLocaleString("en-US");
    const part = (name, outside) => {
      const mine = shown.filter((r) => r.outside === outside);
      return mine.length ? [el("li", { className: "pair", textContent: name }), ...mine.map((r) => listEntry(
        `${r.src} → ${r.dst}`, note(r), "Add", () => addFlaggedConnection(r.src, r.dst, r.first_seen, r.last_seen)))] : [];
    };
    const items = [...part("To outside addresses", true), ...part("To inside hosts", false)];
    if (!total) items.push(hintItem("None"));
    if (shown.length < total) {
      const li = hintItem(`${n(shown.length)} of ${n(total)}`);
      if (shown.length < rows.length) li.append(button("Show all", () => flaggedList(id, rows, total, note, true)));
      items.push(li);
    }
    keepFocus($(id), () => $(id).replaceChildren(...items));
  }

  async function loadFlagged() {
    if (!cfg.flagged) return;
    const r = await askMap("/api/flagged", params({ limit: cfg.limits.flagged }), "flagged");
    flagged = { beacons: new Map(), long: new Map() };
    for (const b of r.beacons) if (!flagged.beacons.has(`${b.src}->${b.dst}`)) flagged.beacons.set(`${b.src}->${b.dst}`, b);
    for (const p of r.long) flagged.long.set(`${p.src}->${p.dst}`, p);
    count("flagged", [[r.beacons_total, "beacon(s)"], [r.long_total, "long"]].map(([k, what]) => `${k.toLocaleString("en-US")} ${what}`).join(", "));
    flaggedList("beacon-list", r.beacons, r.beacons_total, beaconText);
    flaggedList("long-list", r.long, r.long_total, (p) => `${p.flows} long flow(s), the longest ${duration(p.longest)}`);
    markFlags();
  }

  function markFlags() {
    cy.batch(() => links().forEach((e) => {
      e.data("beacon", flagged.beacons.has(e.id()));
      e.data("long", flagged.long.has(e.id()));
    }));
  }

  async function addFlaggedConnection(source, target, from, to) {
    const q = { op: "edge", source, target, direction: "out", from, to };
    draw(q, await logged(q));
    relayout();
    setStatus(`Added ${source} → ${target}`);
  }

  // ---- who talked to it (ATK-11): the inside hosts that exchanged flows with an address, a
  // network or a domain name. The first N (the toolbar's) go on the map; the rest are listed.
  async function findContacts(target) {
    unfold("contacts");
    const q = { op: "contacts", target, limit: settingsNow().limit };
    setStatus(`Looking for inside hosts that talked to ${target}…`);
    const r = await logged(q);
    draw(q, r);
    const onMap = new Set(r.connections.filter((e) => e.count).flatMap((e) => [e.source, e.target]));
    const rest = r.hosts.filter((h) => !onMap.has(h.ip));
    renderContacts(r, rest);
    relayout();
    setStatus(contactsText(r, r.hosts.length - rest.length, rest.length), false, r.truncated);
  }

  function drawContacts(r) {
    const hosts = new Set(r.hosts.map((h) => h.ip));
    for (const e of r.connections) {
      if (!e.count) continue;
      const inside = hosts.has(e.source) ? e.source : e.target;
      for (const ip of [inside === e.source ? e.target : e.source, inside]) {
        addNode(ip, e.open_from || e.first_seen, {}, e.open_to || e.last_seen);
      }
      mergeEdge(e.source, e.target, inside === e.source ? "out" : "in", e, [r.start || "", r.end || "\uffff"]);
    }
  }

  function contactsText(r, drawn, rest) {
    if (!r.distinct_hosts) {
      return `${r.target}: no inside host talked to it` +
             (r.kind === "domain" && !r.addresses.length ? " (no address for it in the capture's DNS answers)" : "");
    }
    let msg = `${r.target}: ${r.distinct_hosts} inside host(s) talked to it, the first at ${r.hosts[0].first_seen}`;
    if (rest) msg += `; ${drawn} on the map, ${rest} listed`;
    if (r.truncated) msg += ` (the first ${r.hosts.length} only)`;
    return msg;
  }

  function renderContacts(r, rest) {
    $("contact-summary").textContent = r.distinct_hosts
      ? `${r.target}: ${r.distinct_hosts} inside host(s)` + (rest.length ? `, ${rest.length} not on the map:` : "")
      : `${r.target}: none`;
    $("contact-list").replaceChildren(...rest.map((h) => listEntry(
      h.ip, `first ${h.first_seen} · ${h.flows} flow(s): ${h.out} out, ${h.in} in`, "Add", () => addContact(h))));
  }

  // A listed host onto the map: its connections with the target's addresses, each way.
  async function addContact(h) {
    if (h.peers.length > cfg.limits.contact_connections &&
        !agrees(`Draw ${h.ip}'s connections with ${h.peers.length} addresses?`)) return;
    for (const peer of h.peers) {
      for (const [source, target, direction] of [[h.ip, peer, "out"], [peer, h.ip, "in"]]) {
        const q = { op: "edge", source, target, direction, from: h.first_seen, to: h.last_seen };
        draw(q, await logged(q));
      }
    }
    relayout();
    for (const li of $("contact-list").children) {
      if (li.firstChild.firstChild.textContent === h.ip) li.remove();
    }
    setStatus(`Added ${h.ip}`);
  }

  $("contact-form").addEventListener("submit", (e) => {
    e.preventDefault();
    const target = $("contact-target").value.trim();
    if (!target) { setStatus("Enter an address, a network or a domain name", true); return; }
    findContacts(target).catch((err) => fail(err));
  });

  // ---- export: the marked hosts, and the marked and suspect flows on the map, as CSV -------
  // A cell's text, never read as a formula by a spreadsheet: names in it come from the evidence.
  const cellText = (v) => String(v ?? "").replace(/^(\s*[=+\-@＝＋－＠]|[\t\r\n])/, "'$&");

  // A CSV cell: quoted when it must be.
  function csvCell(v) {
    const s = cellText(Array.isArray(v) ? v.join("/") : v);
    return /[",\r\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
  }

  function csv(columns, rows) {
    return [columns.join(","), ...rows.map((r) => columns.map((c) => csvCell(r[c])).join(","))].join("\r\n") + "\r\n";
  }

  // What exported files are named after: the map's name, else its IOC host.
  const fileStem = () => ($("session-name").value.trim() || cy.nodes("[?root]").map((n) => n.id())[0] || "map")
    .replace(/[^\w.-]+/g, "_");

  async function exportCsv() {
    const r = await ask("/api/export", windowParams(), { edges: drawn(links()) });
    const name = fileStem();
    saveFile(new Blob([csv(["ip", "time", "since", "note", "marked", "count"], r.hosts)], { type: "text/csv" }),
             `threatbridge-${name}-hosts.csv`);
    saveFile(new Blob([csv(["start", "end", "src", "sport", "dst", "dport", "proto", "protocols", "packets", "bytes",
                            "bytes_sent", "bytes_received", "community_id", "accounts", "status"], r.flows)], { type: "text/csv" }),
             `threatbridge-${name}-flows.csv`);
    setStatus(`Exported ${r.hosts.length} marked host(s) and ${r.flows.length} marked or suspect flow(s)` +
              (r.truncated ? " (the first ones only)" : ""), false, r.truncated);
  }

  $("export-csv").addEventListener("click", () => exportCsv().catch(fail));

  // ---- the report (D31): the analysis as a self-contained HTML file, the same in Markdown, and
  // the map as an image. Built here from what the map holds; the server adds the evidence files'
  // digests (hashed when asked) and the marked and suspect flows (as Export CSV).
  const REPORT_CSP = "default-src 'none'; img-src data:; style-src 'unsafe-inline'";
  const REPORT_STYLE = `body { font: 13px/1.45 system-ui, sans-serif; color: #111; margin: 24px; }
h1 { font-size: 22px; } h2 { font-size: 17px; margin-top: 28px; border-bottom: 1px solid #ccc; }
h3 { font-size: 14px; margin: 18px 0 6px; } h4 { font-size: 13px; margin: 12px 0 4px; }
table { border-collapse: collapse; margin: 6px 0 12px; } th, td { border: 1px solid #bbb; padding: 3px 6px;
text-align: left; vertical-align: top; } th { background: #eee; } td { overflow-wrap: break-word; }
td.whole { white-space: nowrap; } td.long { overflow-wrap: anywhere; }
code { font-size: 12px; } img { max-width: 100%; border: 1px solid #bbb; }
@media print { body { margin: 0; } table { font-size: 10px; } h2, h3 { break-after: avoid; } .appendix { break-before: page; } tr { break-inside: avoid; } }`;
  const sleep = (ms) => new Promise((done) => setTimeout(done, ms));
  const LONG_TASK = 300;     // seconds: a task projected to take longer asks first (D37)
  const sizeText = (n) => (n >= 1e9 ? `${(n / 1e9).toFixed(1)} GB` : n >= 1e6 ? `${(n / 1e6).toFixed(1)} MB`
    : `${Math.ceil(n / 1e3)} kB`);

  // The evidence files with their digests, once the server has hashed them all.
  async function hashedEvidence() {
    for (;;) {
      const r = await getJSON("/api/evidence");
      if (r.done) return r;
      setStatus(`Hashing the evidence files: ${r.total ? Math.floor((100 * r.hashed) / r.total) : 0}% of ` +
                `${sizeText(r.total)}${r.left != null ? `, about ${duration(r.left)} left` : ""}…`);
      await sleep(700);
    }
  }

  // The map as a picture, its legend below it, at most PICTURE pixels a side: {blob, url}.
  const PICTURE = 4000, LEGEND_ROOM = 440;
  async function mapPicture() {
    const box = cy.elements().boundingBox(), scale = Math.min(2, (PICTURE - 40) / box.w, (PICTURE - LEGEND_ROOM) / box.h);
    const map = await createImageBitmap(cy.png({ full: true, scale, output: "blob" }));
    const legend = await createImageBitmap(legendPicture(Math.max(map.width, 1360) / 2));
    const canvas = document.createElement("canvas"), g = canvas.getContext("2d");
    canvas.width = Math.min(PICTURE, Math.max(map.width, legend.width) + 40);
    canvas.height = Math.min(PICTURE, map.height + legend.height + 60);
    g.fillStyle = "#11151c";
    g.fillRect(0, 0, canvas.width, canvas.height);
    g.drawImage(map, Math.round((canvas.width - map.width) / 2), 20);
    g.drawImage(legend, 20, map.height + 40);
    return { url: canvas.toDataURL("image/png"), blob: await new Promise((done) => canvas.toBlob(done, "image/png")) };
  }

  // What the page's legend explains: which elements of the map it is there for, and the sample drawn
  // for it, a host's or a connection's [data, classes]. A path's or a threat line's colour covers the marks'.
  const COVERED = ".attack, .route, .up, .down, .line-selected";
  const LEGEND = {
    root: ["node[?root]", "node", { root: true }], clients: ["node[?clients]", "node", { clients: [""] }], outside: ["node[?outside][!root][!compromised]", "node", { outside: true }],
    compromised: ["node[?compromised]", "node", { compromised: true }], shared: ["node[?shared]", "node", { shared: true }],
    wider: ["edge", "edge", { logBytes: 9 }], "marked-line": ["edge.marked", "edge", {}, "marked"],
    "joining-line": ["edge.joining", "edge", {}, "joining suspect"], "suspect-line": ["edge.suspect", "edge", {}, "suspect"],
    "called-line": ["edge.called-back", "edge", {}, "suspect called-back"], attack: ["edge.attack", "edge", {}, "attack"],
    route: ["edge.route", "edge", {}, "route"], beacon: ["edge[?beacon]", "edge", { beacon: true }],
    long: ["edge[?long]", "edge", { long: true }], up: ["edge.up", "edge", {}, "up"], down: ["edge.down", "edge", {}, "down"],
  };

  // What on the map an entry explains.
  const explained = (kind) => cy.elements(LEGEND[kind][0]).not(OFF).not(kind.endsWith("-line") ? COVERED : null);

  // The page's legend has what is on the map, once it stops changing.
  let legendTimer = null;
  function showLegend() {
    legendTimer = null;
    for (const sample of document.querySelectorAll(".legend > span > .sw")) sample.parentNode.hidden = explained(sample.classList[1]).empty();
  }
  cy.on("add remove data class", () => { legendTimer = legendTimer || setTimeout(showLegend, 100); });
  showLegend();

  // The legend of what is on the map, `width` wide: drawn as the map is, by the same styles.
  function legendPicture(width) {
    const elements = [], pen = document.createElement("canvas").getContext("2d"), LINE = 26, SAMPLE = 44;
    pen.font = "12px sans-serif";
    let x = 0, y = 0;
    const put = (id, at, data, classes) => elements.push({ data: Object.assign({ id, label: "" }, data), classes, position: { x: at, y } });
    for (const entry of document.querySelectorAll(".legend > span")) {
      const kind = entry.querySelector(".sw").classList[1], text = entry.textContent.trim();
      const [, group, data, classes] = LEGEND[kind], wide = SAMPLE + pen.measureText(text).width + 24;
      const there = explained(kind);
      if (there.empty()) continue;
      if (kind === "root") data.compromised = there[0].data("compromised");
      if (x && x + wide > width) { x = 0; y += LINE; }
      if (group === "node") put(kind, x + SAMPLE / 2, data, classes);
      else {
        put(`${kind}-from`, x, {}, "end");
        put(`${kind}-to`, x + SAMPLE - 8, {}, "end");
        elements.push({ data: Object.assign({ id: kind, source: `${kind}-from`, target: `${kind}-to`, label: "", logBytes: 5 }, data), classes });
      }
      put(`${kind}-text`, x + SAMPLE, { label: text }, "text");
      x += wide;
    }
    const container = el("div", { className: "legend-picture" });
    document.body.append(container);
    const key = cytoscape({ container, elements, layout: { name: "preset" }, style: [...STYLE,
      { selector: "node[?root]", style: { width: 22, height: 22 } },
      { selector: "node[?clients]", style: { width: 20, height: 20, "border-width": 5 } },
      { selector: ".end, .text", style: { "background-opacity": 0, width: 1, height: 1 } },
      { selector: ".text", style: { "text-halign": "right", "text-valign": "center", "text-margin-y": 0 } }] });
    const picture = key.png({ full: true, scale: 2, output: "blob" });
    key.destroy();
    container.remove();
    return picture;
  }

  // The settings a result was worked out with; `excludes`: the exclude list as the report prints it.
  function withText(w, excludes) {
    const range = w.range_from || w.range_to;
    return [`Window ${w.window}`, `at most ${w.hops} hops`, range && `${w.range_from || "…"} → ${w.range_to || "…"}`,
            w.filters.length && `filters: ${w.filters.join(" AND ")}`,
            JSON.stringify(w.excludes) !== JSON.stringify(excludes) ? `excluded then: ${w.excludes.join(", ") || "nothing"}`
              : excludes.length && "without what the exclude list names"].filter((t) => t).join(" · ");
  }

  // A query the map was built from: [what was asked, its Window, the time searched, what it found].
  function queryRow(q) {
    const r = answered.get(q) || {}, span = (from, to) => (from ? `${from} → ${to || from}` : null);
    switch (q.op) {
      case "root": case "expand": {
        const found = r.peers && (r.distinct_peers == null ? `${r.peers.length} peer(s)` : `${r.peers.length} of ${r.distinct_peers} peer(s)`);
        const order = `${{ bottom: "rarest", bytes: "most bytes" }[q.order] || "most connections"} first`;
        return [`${q.ip}: ${q.direction === "in" ? "inbound" : "outbound"}, ${(q.time || defaultTime(q.direction)) === "before" ? "past" : "future"}`,
                q.window, span(r.start, r.end),
                found && (r.peers.length ? `${found}, ${order}${r.truncated ? "; others may belong here" : ""}` : r.nothing && !r.nothing.seen ? "not in the evidence" : nobodyText(r, ""))];
      }
      case "threatline": return [`Threat line through ${q.a} → ${q.b}`, q.window, span(q.from, q.to), r.nodes && `${r.nodes.length} host(s)`];
      case "routes": return [`Paths ${q.src} → ${q.dst}`, q.window,
                             q.src_time || q.dst_time ? span(q.src_time || "…", q.dst_time || "…") : null, r.paths && `${r.paths.length} path(s)`];
      case "contacts": return [`Who talked to ${q.target}`, null, null, r.hosts && `${r.hosts.length} host(s)`];
      case "edge": return [`Connection ${q.source} → ${q.target}`, null, span(q.from, q.to), r.count != null ? `${r.count} flow(s)` : null];
      case "remove": return [`${q.ip} removed from the map`, null, null, null];
      default: return null;
    }
  }

  // The report's sections: [{title, parts: [{text} | {table: {columns, rows}} | {heading} | {image}], appendix}].
  // The findings come first; what they rest on is in the appendix.
  function reportSections({ evidence, exported, excludes, names, image }) {
    const dash = (v) => (v == null || v === "" ? "—" : v);
    const table = (columns, rows) => ({ table: { columns, rows } });
    const none = { text: "None." };
    const c = cfg.case, sections = [], appendix = [];
    const host = (ip) => (names.get(ip) ? `${ip} (${names.get(ip)})` : ip);
    const made = (w) => (w ? [{ text: withText(w, excludes) }] : []);

    sections.push({ title: "Marked hosts", parts: [exported.hosts.length
      ? table(["Host", "Name", "In by", "Active from", "Note", "Marked itself", "Marked flows"],
              exported.hosts.map((h) => [h.ip, dash(names.get(h.ip)), dash(h.time), dash(h.since), h.note,
                                         h.marked === "flows" ? "no" : "yes", h.marked === "flows" ? h.count : h.count - 1]))
      : none] });
    // Each path in one row; hop by hop in the appendix, under its number.
    const hops = [];
    const pathTable = (paths, letter, what) => {
      const labelled = paths.some((p) => p.hops.some((h) => accountNames(h.accounts).length));
      const over = (h) => [h.protocols.map(protocolName).join("/") || h.proto, h.dport, h.called_back && "called back"].filter((t) => t).join(" ");
      return table(["", "Path", "First hop", "Last hop", "Over", ...(labelled ? ["Accounts"] : [])], paths.map((p, i) => {
        const t = pathTimeline(p, what), id = `${letter}${i + 1}`;
        hops.push({ heading: `${id}. ${t.title}` }, table(t.columns, t.rows.map((r) => r.cells)));
        return [id, [p.hops[0].source, ...p.hops.map((h) => h.target)].map(host).join(" → "), p.hops[0].time, p.hops[p.hops.length - 1].time,
                p.hops.map(over).join(" → "),
                ...(labelled ? [p.hops.map((h) => accountNames(h.accounts).join("/") || "?").join(" → ")] : [])];
      }));
    };
    const attack = (shownPaths || []).filter((pair) => pair.paths.length);
    if (cfg.analysis) {
      sections.push({ title: "Attack paths", parts: attack.length ? [...attack.flatMap((pair, i) => [
        { heading: `${host(pair.from)} → ${host(pair.to)}: ${pair.truncated ? `the first ${pair.paths.length} paths` : `${pair.paths.length} path(s)`}` },
        pathTable(pair.paths, attack.length > 1 ? `A${i + 1}.` : "A", "Attack path")]), ...made(pathsWith)]
        : [pathsMissing ? { text: pathsMissing } : none, ...made(pathsWith)] });
    }
    if (shownRoutes && shownRoutes.paths.length) {
      sections.push({ title: "Paths between two hosts", parts: [
        { heading: `${host(shownRoutes.src)} → ${host(shownRoutes.dst)}: ` + (shownRoutes.truncated
          ? `the first ${shownRoutes.paths.length} paths` : `${shownRoutes.paths.length} path(s)`) },
        pathTable(shownRoutes.paths, "B", "Path"), ...made(shownRoutes.made_with)] });
    }
    if (shownLine) {
      const t = lineTimeline(shownLine);
      sections.push({ title: "Threat line", parts: [{ heading: t.title }, table(t.columns, t.rows.map((r) => r.cells)),
        ...(shownLine.truncated ? [{ text: "Stopped at the host limit: the line is incomplete." }] : []), ...made(shownLine.made_with)] });
    }

    const shown = hosts().union(links()).not(".mark-hidden"), hidden = cy.edges(".mark-hidden").length, drawnCut = queries.flatMap((q) => {
      const r = answered.get(q);
      return r && r.peers && r.distinct_peers > r.peers.length ? [`${queryRow(q)[0]}: ${queryRow(q)[3]}.`] : [];
    });
    const root = cy.nodes("[?root]").map((n) => n.id())[0];
    sections.push({ title: "Map", parts: [{ image },
      { text: `${shown.nodes().length} host(s), ${shown.edges().length} connection(s).${root ? ` IOC host ${host(root)}${iocTime ? `, ${iocTime}` : ""}.` : ""}` },
      ...cy.nodes("[?clients]").map((n) => ({ text: `Drawn as one: ${groupText(n)} of ${host(n.data("host"))}` +
        `, which did what most of its clients did.` })),
      ...(ofOther() ? [{ text: "This map was made from other evidence than this report's." }] : []),
      ...(lacking().length ? [{ text: incompleteText("The map", lacking()) }] : []),
      ...(hidden ? [{ text: `${hidden} connection(s) hidden: on no line in time to or from a marked host. ${withText(hiddenWith, excludes)}` }] : []),
      ...drawnCut.map((text) => ({ text }))] });

    const caseRows = [["Source", cfg.backend === "case" ? "Evidence files (post-mortem mode)" : "Security Onion"]];
    if (c) {
      caseRows.push(["First flow", dash(c.start)], ["Last flow", dash(c.end)], ["Flows", c.flows],
                    ["Refused connections, not counted", c.refused], ["Denied connections, not counted", c.denied],
                    ["Hosts", c.hosts],
                    ["Names in DNS answers", c.dns_names], ["DHCP holdings", c.leases], ["Flows with an account", c.logons],
                    ["Files not read, whole or in part", c.unread.total]);
      if (c.dhcp_read_as_utc.length) {
        caseRows.push(["DHCP logs whose local times were read as UTC", c.dhcp_read_as_utc.join(", ")]);
      }
    }
    sections.push({ title: "Case", parts: [table(["", ""], caseRows)] });
    sections.push({ title: "Filters and excludes", parts: [
      { heading: "Filters" }, filters.length ? table(["Filter"], filters.map((f) => [f])) : none,
      { heading: "Shared exclude list" }, excludes.length ? table(["Entry"], excludes.map((e) => [e])) : none] });

    if (hops.length) appendix.push({ title: "Paths, hop by hop", parts: hops });
    const flowColumns = ["start", "end", "src", "sport", "dst", "dport", "proto", "protocols", "packets", "bytes",
                         "bytes_sent", "bytes_received", "community_id", "accounts", "status"];
    const flowParts = [exported.flows.length
      ? table(["Start", "End", "Source", "Src port", "Destination", "Dst port", "Proto", "Protocols", "Packets", "Bytes",
               "Bytes sent", "Bytes received", "Community ID", "Accounts", "Status"],
              exported.flows.slice().sort((x, y) => x.start.localeCompare(y.start))
                .map((f) => flowColumns.map((k) => (k === "protocols" ? f[k].map(protocolName).join("/")
                  : Array.isArray(f[k]) ? f[k].join(", ") : f[k]))))
      : none];
    if (exported.truncated) flowParts.push({ text: `The first ${exported.flows.length} only.` });
    appendix.push({ title: "Marked and suspect flows", parts: [...flowParts, ...made(exported.made_with)] });
    const grouped = cy.nodes("[?clients]").nonempty();
    appendix.push({ title: "Hosts on the map", parts: shown.nodes().empty() ? [none] : [table(
      ["Host", "Names", "Outside", "First contact", ...(hasLeases() ? ["Machine"] : []), ...(grouped ? ["Drawn as one with"] : [])],
      shown.nodes().sort((a, b) => a.id().localeCompare(b.id(), "en", { numeric: true })).map((n) => [
        n.id(), dash((n.data("names") || []).map((x) => `${x.name} (${x.source})`).join(", ")), n.data("outside") ? "yes" : "no",
        dash(n.data("anchor")), ...(hasLeases() ? [machineText(n.data("machine"))] : []),
        ...(grouped ? [n.hasClass("grouped") ? `clients of ${groupWith(n.id()).data("host")}` : "—"] : [])]))] });
    const asked = [];
    for (const [i, q] of queries.entries()) {
      const row = queryRow(q);
      if (row && q.op === "remove" && i && queries[i - 1].op === "remove") asked[asked.length - 1][0] = asked[asked.length - 1][0].replace(" removed", `, ${q.ip} removed`);
      else if (row) asked.push(row);
    }
    appendix.push({ title: "Queries the map was built from", parts: asked.length
      ? [table(["Query", "Window", "Time searched", "Found"], asked.map((row) => row.map(dash)))] : [none] });
    if (evidence) {
      appendix.push({ title: "Evidence files", parts: [evidence.files.length
        ? table(["File", "Bytes", "Modified (UTC)", "SHA-256", "Since the case was built"],
                evidence.files.map((f) => [f.path, f.size, f.modified, dash(f.sha256), f.state]))
        : { text: "None: the flows were given directly." }] });
    }
    if (c && c.clocks.total) {
      appendix.push({ title: "Clocks", parts: [
        table(["Source", "Clock"], c.clocks.list.map((k) => [clockName(k), dash(clockText(k, c.clocks.list))])),
        ...(c.clocks.total > c.clocks.list.length ? [{ text: `${c.clocks.total - c.clocks.list.length} more.` }] : []),
        { text: `Tolerance: ${c.clocks.tolerance} s.` }] });
    }
    if (c) {
      appendix.push({ title: "Not read", parts: c.unread.total
        ? [table(["File", "What"], c.unread.list.map((i) => [i.file, notReadReason(i)])),
           ...(c.unread.total > c.unread.list.length ? [{ text: `${c.unread.total - c.unread.list.length} more.` }] : [])]
        : [none] });
    }
    const server = [["Inside networks (TB_INTERNAL_NETS)", (cfg.internal_nets || []).join(", ")],
                    ["Beacon score (TB_BEACON_SCORE)", cfg.beacon_score], ["Beacon flows (TB_BEACON_MIN)", cfg.beacon_min],
                    ["Long connection, seconds (TB_LONG_CONNECTION)", cfg.long_connection],
                    ...Object.entries((evidence && evidence.settings) || {})];
    appendix.push({ title: "Settings", parts: [table(["", ""], server.map(([k, v]) => [k, dash(v)]))] });
    return [...sections, ...appendix.map((s) => Object.assign(s, { appendix: true }))];
  }

  function reportHtml(title, generated, sections) {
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

  function reportMarkdown(title, generated, sections, imageFile) {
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

  let reporting = false;
  async function saveReport() {
    if (reporting) return;
    reporting = true;
    $("report").disabled = true;
    try {
      if (cfg.backend === "case") {
        const guess = await getJSON("/api/evidence/estimate");
        if (guess.seconds > LONG_TASK && !agrees(
          `Hashing the evidence files (${sizeText(guess.total)}) for the report will take about ` +
          `${duration(guess.seconds)}. Continue?`)) {
          setStatus("No report saved");
          return;
        }
      }
      const evidence = cfg.backend === "case" ? await hashedEvidence() : null;
      if (pathsBusy) setStatus("Finding the attack paths for the report…");
      while (pathsBusy) await pathsBusy.catch(() => {});
      setStatus("Writing the report…");
      // The flows of what is shown: with the settings that was worked out with, if the toolbar's changed since.
      const as = new URLSearchParams(hiddenWith ? Object.entries(hiddenWith).filter(([k, v]) => v && ["window", "range_from", "range_to"].includes(k))
        : windowParams());
      const exported = await ask("/api/export", as, { edges: drawn(links()) });
      const { entries: excludes } = await getJSON("/api/excludes");
      const names = new Map(hosts().map((n) => [n.id(), shortName(n)]));
      const elsewhere = exported.hosts.filter((h) => !names.has(h.ip)).map((h) => ({ ip: h.ip, time: h.time }));     // marked, not on the map
      if (elsewhere.length) for (const h of await machinesOf(elsewhere)) names.set(h.ip, shorten(h));
      const stem = fileStem();
      const { url: image, blob: png } = cy.elements().not(".mark-hidden").nonempty() ? await mapPicture() : { url: "", blob: null };
      const title = `ThreatBridge report: ${$("session-name").value.trim() || $("ip").value.trim() || "map"}`;
      const generated = `Generated ${new Date().toISOString()} by ThreatBridge ${cfg.version || "?"}.`;
      const sections = reportSections({ evidence, exported, excludes, names, image });
      const imageFile = `threatbridge-${stem}-map.png`;
      saveFile(new Blob([reportHtml(title, generated, sections)], { type: "text/html" }), `threatbridge-${stem}-report.html`);
      saveFile(new Blob([reportMarkdown(title, generated, sections, imageFile)], { type: "text/markdown" }),
               `threatbridge-${stem}-report.md`);
      if (png) saveFile(png, imageFile);
      setStatus(`Saved the report: threatbridge-${stem}-report.html, threatbridge-${stem}-report.md` +
                (png ? ` and ${imageFile}` : ""));
    } finally {
      reporting = false;
      $("report").disabled = false;
    }
  }

  $("report").addEventListener("click", () => saveReport().catch(fail));

  // ---- saved maps: shared on the server, or as a file -----------------------
  // A map document (version 2) keeps the hosts and their positions, the connections, the
  // highlights, the view and the toolbar, and the filters, the marks and the queries the map
  // was built from (D19). Opening one takes only the fields below from it; version 1 too.
  const MAP_VERSION = 2;
  const NODE_FIELDS = ["anchor", "last", "root", "depth", "expandedIn", "expandedOut", "outside"];
  const EDGE_FIELDS = ["first_seen", "last_seen", "open_from", "open_to", "bytes"];
  const HIGHLIGHTS = ["up", "down", "line-selected", "faded", "attack", "attack-back", "route", "route-back"];
  const SETTINGS = ["ip", "ts", "direction", "window", "range-from", "range-to", "order", "limit",
                    "route-src", "route-src-time", "route-dst", "route-dst-time"];
  const QUERY_FIELDS = ["op", "ip", "ts", "direction", "time", "anchor", "last", "window", "limit", "order", "a", "b", "from", "to",
                        "src", "dst", "src_time", "dst_time", "id", "source", "target"];

  function pick(from, fields) {
    const out = {};
    for (const k of fields) {
      const v = from[k];
      if (typeof v === "string" || typeof v === "boolean" || Number.isFinite(v)) out[k] = v;
    }
    return out;
  }

  const kept = (x) => x.classes().filter((c) => c !== "pointed" && c !== "grouped");

  function mapDocument() {
    return {
      version: MAP_VERSION, iocTime,
      settings: Object.fromEntries(SETTINGS.map((id) => [id, $(id).value])),
      // A host in a group has no place of its own.
      nodes: hosts().map((n) => Object.assign({ id: n.id(), classes: kept(n) }, isPlaced(n) ? { position: n.position() } : {},
                                              pick(n.data(), NODE_FIELDS), isPinned(n) ? { pinned: true } : {})),
      groups: [...groupSeats()].map(([id, seat]) => Object.assign(groupNamed(id), seat)),
      edges: links().map((e) => Object.assign({ source: e.data("source"), target: e.data("target"),
                                                   direction: e.data("direction"), count: e.data("full").count,
                                                   ports: e.data("full").ports, protocols: e.data("full").protocols,
                                                   classes: kept(e) },
                                                 e.data("full").sensors.length ? { sensors: e.data("full").sensors } : {},
                                                 pick(e.data("full"), EDGE_FIELDS), pick(e.data(), ["client"]),
                                                 e.data("full").whole ? {} : { partial: true },
                                                 e.data("full").within ? { within: e.data("full").within } : {})),
      view: { zoom: cy.zoom(), pan: cy.pan() },
      filters: filters.slice(),
      marks: { hosts: marks.hosts, flows: marks.flows },
      queries, evidence: madeFrom,
    };
  }

  function highlight(element, classes) {
    if (Array.isArray(classes)) element.addClass(classes.filter((c) => HIGHLIGHTS.includes(c)).join(" "));
  }

  const isText = (v) => typeof v === "string";
  const isMap = (doc) => doc && (doc.version === 1 || doc.version === MAP_VERSION) &&
    Array.isArray(doc.nodes) && Array.isArray(doc.edges);
  const maxFilters = () => cfg.max_filters || 20;     // 20: the server's, if /api/config failed

  // Open a map document: draw it as saved, with its toolbar, filters and queries, and its own
  // marks, shown until shared (D19).
  async function openMap(doc, what, restoring) {
    if (!isMap(doc)) throw new Error(`${what} is not a ThreatBridge map`);
    clearMap();
    clearLists();
    const settings = doc.settings || {};
    for (const id of SETTINGS) if (isText(settings[id])) $(id).value = settings[id];
    showBlankTime();
    iocTime = isText(doc.iocTime) ? doc.iocTime : null;
    madeFrom = isText(doc.evidence) ? doc.evidence : undefined;
    drawSaved(doc);
    filters = doc.version !== 1 && Array.isArray(doc.filters) ? doc.filters.filter(isText).slice(0, maxFilters()) : [];
    renderFilters();
    queries = savedQueries(doc);
    if (!restoring || restoring.local) {       // a restored map shows the shared marks, unless it had its own
      localMap = restoring ? restoring.local : what;
      showLocal();
      setMarks(...savedMarks(doc));
    }
    for (const g of Array.isArray(doc.groups) ? doc.groups : []) savedSeat(g);
    regroup();
    placeNew(cy.nodes().not(OFF).filter((n) => !isPlaced(n)));   // hosts saved without a place
    showStrip();
    restoreView(doc.view || {});
    const root = cy.nodes("[?root]");
    if (root.nonempty() && !restoring) rememberInUrl(root.id());
    const gone = await refreshMachines().catch(() => []);
    refreshPaths(true).catch(fail);
    await refreshHiding();
    await loadFlagged();
    setStatus(`${restoring ? "Restored the map" : `Opened ${what}`}: ${hosts().length} host(s), ` +
              `${links().length} connection(s)${ofOther() ? ", from other evidence" : ""}` +
              (gone.length ? `. On the exclude list, and left out: ${some(gone)}` : ""));
  }

  // Whether the map was made from other evidence than the server has now (D50); not known of a map
  // saved before maps kept this.
  const ofOther = () => !!(madeFrom && cfg.evidence && madeFrom !== cfg.evidence);

  // ---- the working map, kept for a reload (D32): in this tab's session storage, with the
  // page's address, and the evidence it was last worked on over. Reloading the same address restores
  // it; another address starts afresh. Over other evidence it is only offered.
  const WORKING = "threatbridge-working-map";
  let offered = false;
  let keepTimer = null;
  function keepWorking() {
    clearTimeout(keepTimer);
    keepTimer = setTimeout(() => {
      try {
        if (cy.nodes().nonempty()) {
          offered = false;
          sessionStorage.setItem(WORKING, JSON.stringify({ url: location.search, local: localMap, over: cfg.evidence, map: mapDocument() }));
        } else if (!offered) sessionStorage.removeItem(WORKING);
      } catch (_) { /* storage full or blocked: a reload starts afresh */ }
    }, 300);
  }
  cy.on("add remove position viewport", keepWorking);

  async function restoreWorking() {
    let saved = null;
    try { saved = JSON.parse(sessionStorage.getItem(WORKING) || "null"); } catch (_) { return false; }
    if (!saved || !isMap(saved.map) || !(location.search ? saved.url === location.search : saved.offered)) return false;
    const open = () => {
      history.replaceState(null, "", saved.url);
      return openMap(saved.map, "the working map", { local: isText(saved.local) ? saved.local : null });
    };
    if (saved.over === cfg.evidence || !cfg.evidence) { await open(); return true; }
    offered = true;
    try { sessionStorage.setItem(WORKING, JSON.stringify(Object.assign(saved, { offered }))); } catch (_) { /* as in keepWorking */ }
    history.replaceState(null, "", location.pathname);        // its address would ask for its host
    setStatus(`${statusEl.textContent ? `${statusEl.textContent}. ` : ""}The map open here before is from other evidence. `);
    statusEl.append(button("Open it", open));
    return true;
  }

  // A saved map's hosts, where they were, and its connections, with their highlights; what
  // isn't well formed is left out.
  function drawSaved(doc) {
    const onMap = (id) => isText(id) && cy.getElementById(id).nonempty();
    cy.batch(() => {
      for (const n of doc.nodes) if (isText(n.id) && n.id && !onMap(n.id)) savedHost(n);
      for (const e of doc.edges) if (onMap(e.source) && onMap(e.target)) highlight(savedEdge(e), e.classes);
    });
  }

  function savedHost(n) {
    const data = pick(n, NODE_FIELDS);
    const place = savedPlace(n.position);
    const node = addNode(n.id, data.anchor || null, data);
    if (place) {
      node.position(place);
      setPlaced(node);
      node.scratch("_pinned", n.pinned === true);     // dragged by the analyst: Fit leaves it there
    }
    highlight(node, n.classes);
  }

  function savedEdge(e) {
    const ports = Array.isArray(e.ports) ? e.ports.filter(Number.isInteger) : [];
    const protocols = Array.isArray(e.protocols)
      ? [...new Set(e.protocols.filter((p) => isText(p) && p.length > 0 && p.length <= 40)
        .map((p) => PROTOCOL_ALIASES[p] || p))] : [];
    const sensors = Array.isArray(e.sensors) ? [...new Set(e.sensors.filter(isText))] : [];
    const within = Array.isArray(e.within) && e.within.every((w) => Array.isArray(w) && w.length === 2 && w.every(isText)) ? e.within : null;
    const edge = mergeEdge(e.source, e.target, e.direction === "in" ? "in" : "out",
                           Object.assign(pick(e, EDGE_FIELDS), { count: Number.isFinite(e.count) ? e.count : 0, ports, protocols, sensors, within }),
                           e.partial === true ? null : ["", "\uffff"]);
    if (typeof e.client === "boolean") edge.data("client", e.client);
    return edge;
  }

  // A place in a saved map, null if there is none, or it is further out than any map reaches: so far that numbers
  // are too coarse to put another host beside it.
  const FARTHEST = 1e6;
  function savedPlace(p) {
    const { x, y } = p || {};
    return [x, y].every((v) => Number.isFinite(v) && Math.abs(v) <= FARTHEST) ? { x, y } : null;
  }

  // A saved view, if well formed; else the whole map.
  function restoreView(view) {
    const pan = savedPlace(view.pan);
    if (Number.isFinite(view.zoom) && pan) {
      cy.viewport({ zoom: view.zoom, pan });
    } else {
      cy.fit(undefined, 40);
    }
  }

  // The queries a map was built from; for a map saved before them (version 1), its hosts and
  // connections as drawn.
  function savedQueries(doc) {
    if (doc.version !== 1 && Array.isArray(doc.queries)) {
      const lacks = (q) => (Array.isArray(q.incomplete) ? q.incomplete.filter(isText) : []);
      return doc.queries.filter((q) => q && typeof q === "object" && isText(q.op) && (q.op !== "node" || isText(q.id)))
        .map((q) => Object.assign(pick(q, QUERY_FIELDS), q.op === "node" ? { data: pick(q.data || {}, NODE_FIELDS) } : {},
                                  lacks(q).length ? { incomplete: lacks(q) } : {}));
    }
    return [...hosts().map((n) => ({ op: "node", id: n.id(), data: pick(n.data(), NODE_FIELDS) })),
            ...links().map((e) => ({ op: "edge", source: e.data("source"), target: e.data("target"),
                                        direction: e.data("direction"), from: e.data("open_from"), to: e.data("open_to") }))
              .filter((q) => q.from)];
  }

  // A map's own marks, [hosts, flows], those well formed.
  function savedMarks(doc) {
    const saved = (doc.version !== 1 && doc.marks) || {};
    const list = (v) => (Array.isArray(v) ? v : []);
    const isFlow = (f) => f && isText(f.src) && isText(f.dst) && isText(f.start) && Number.isInteger(f.sport) &&
      Number.isInteger(f.dport) && isText(f.proto);
    return [list(saved.hosts).filter((h) => h && isText(h.ip))
              .map((h) => ({ ip: h.ip, time: isText(h.time) ? h.time : null,
                             since: isText(h.since) ? h.since : null, note: isText(h.note) ? h.note : "" })),
            list(saved.flows).filter(isFlow).map((f) => pick(f, FLOW_MARK))];
  }

  function renderSessions(list) {
    count("sessions", list.length);
    const ul = $("session-list");
    const items = list.map((saved) => {
      const li = listEntry(saved.name, savedText(saved), "Delete", () => deleteSession(saved));
      li.firstChild.className = "session";     // click the name to open it
      clickable(li.firstChild, () => openSession(saved.name).catch(fail));
      return li;
    });
    keepFocus(ul, () => ul.replaceChildren(...items));
  }

  const by = (made) => (made.by ? ` by ${made.by}` : "");
  const savedText = (map) => `saved ${map.saved}${by(map)}`;

  // Saved for everyone; a name already taken is replaced only once the analyst agrees. If someone saves under it
  // meanwhile, the question comes again (D56).
  async function saveSession(name, there) {
    try {
      const r = await write("/api/sessions", "POST", Object.assign({ name, map: mapDocument() }, there ? { replaces: there.saved } : {}));
      renderSessions(r.sessions);
      setStatus(`${there ? "Replaced" : "Saved"} the map "${r.name}" for everyone`);
    } catch (err) {
      if (err.status !== 409 || !err.there) throw err;
      if (!agrees(`Replace the saved map "${name}", ${savedText(err.there)}?`)) throw err;
      await saveSession(name, err.there);
    }
  }

  async function openSession(name) {
    if (!mayDiscard(`open "${name}"`)) return;
    const r = await getJSON(`/api/sessions?${new URLSearchParams({ name })}`);
    $("session-name").value = r.name;
    await openMap(r.map, `"${r.name}" (saved ${r.saved})`);
  }

  async function deleteSession(map, again = "") {
    const { name, saved } = map;
    if (!agrees(`${again}Delete the saved map "${name}", ${savedText(map)}, for everyone?`)) return;
    try {
      const r = await write("/api/sessions", "DELETE", { name, saved });
      renderSessions(r.sessions);
      setStatus(`Deleted the saved map "${name}"`);
    } catch (err) {
      if (err.status !== 409) throw err;
      await deleteSession(err.there, "It has been saved again meanwhile. ");
    }
  }

  $("session-form").addEventListener("submit", (e) => {
    e.preventDefault();
    const name = $("session-name").value.trim();
    if (!name) { setStatus("Enter a name for the map", true); return; }
    saveSession(name).catch(fail);
  });

  $("session-download").addEventListener("click", () => {
    const name = $("session-name").value.trim() || cy.nodes("[?root]").map((n) => n.id())[0] || "map";
    saveFile(new Blob([JSON.stringify(mapDocument(), null, 1)], { type: "application/json" }),
             `threatbridge-${name}.json`.replace(/[^\w.-]+/g, "_"));
    setStatus("Saved the map to a file");
  });

  $("session-open").addEventListener("click", () => $("session-file").click());
  $("session-file").addEventListener("change", async (e) => {
    const file = e.target.files[0];
    e.target.value = "";
    if (!file || !mayDiscard(`open ${file.name}`)) return;
    let doc = null;
    try { doc = JSON.parse(await file.text()); } catch (_) { /* reported below */ }
    openMap(doc, file.name).catch(fail);
  });

  // ---- bootstrap from URL (Security Onion action link) ----------------------
  (async function init() {
    try { applyConfig(await getJSON("/api/config")); } catch (_) { /* keep HTML defaults */ }
    getJSON("/api/excludes").then(renderExcludes).catch(() => {});
    $("paths").hidden = !cfg.analysis;
    $("routes").hidden = !cfg.analysis;
    $("contacts").hidden = !cfg.contacts;
    $("flagged").hidden = !cfg.flagged;
    loadFlagged().catch(() => {});
    try { showShared(await getJSON("/api/compromised"), true); } catch (_) { /* none */ }
    setInterval(pollShared, pollEvery());
    getJSON("/api/sessions").then((r) => renderSessions(r.sessions)).catch(() => {});
    refreshChanges();
    if (!(await restoreWorking().catch((e) => { fail(e); return false; }))) openLinked();
  })();

  function applyConfig(config) {
    cfg = config;
    $("window").value = cfg.default_window;
    $("limit").value = cfg.default_limit;
    $("compromised-note").maxLength = cfg.limits.note;
    if (!cfg.case) return;
    showBlankTime();
    $("range-from").placeholder = "blank = start of data";
    $("range-to").placeholder = "blank = end of data";
    const stopped = ["refused", "denied"].filter((s) => cfg.case[s]).map((s) => `${cfg.case[s].toLocaleString("en-US")} ${s}`);
    setStatus(`Case: ${cfg.case.flows} flows between ${cfg.case.hosts} hosts, ${cfg.case.start} → ${cfg.case.end}` +
              (stopped.length ? `. Not shown: ${stopped.join(" and ")} connection(s)` : "") +
              (cfg.case.clocks.corrected ? `. Clocks: ${clocksText(cfg.case.clocks)}` : "") +
              (cfg.case.unread.total ? `. Not read: ${notReadText(cfg.case.unread)}` : ""));
    showClocks(cfg.case.clocks);
    showNotRead(cfg.case.unread);
  }

  // The clocks of the evidence's sources (D42): what was corrected, and which couldn't be compared. In
  // the status line, the side panel and the report.
  const clocksText = (k) => [k.corrected && `${k.corrected} of ${k.total} corrected`,
                             k.groups > 1 && `up to ${duration(k.tolerance)} apart`].filter(Boolean).join(", ");
  const offText = (s) => `${Math.abs(s).toLocaleString("en-US", { minimumFractionDigits: 1, maximumFractionDigits: 1 })} s`;
  function clockText(c, all) {
    if (c.reference) {
      return all.some((o) => o !== c && o.group === c.group) ? "the reference" : all.length > 1 ? "not compared: no connections in common" : "";
    }
    const side = c.behind + c.behind_last < 0 ? "ahead" : "behind";
    const off = offText(c.behind) === offText(c.behind_last) ? `${offText(c.behind)} ${side}`
      : `${offText(c.behind)} ${side} at first, ${offText(c.behind_last)} at last`;
    return `${c.corrected ? `${off}, corrected` : "agrees"}; ${c.agreeing.toLocaleString("en-US")} connection(s) in common`;
  }
  const clockName = (c) => c.name + (c.files > 1 ? ` and ${(c.files - 1).toLocaleString("en-US")} more` : "");

  function showClocks(k) {
    $("clocks").hidden = !k.corrected && k.groups < 2;
    count("clocks", clocksText(k));
    $("clocks-list").replaceChildren(
      ...k.list.map((c) => el("li", {}, el("span", {}, clockName(c), el("small", { className: "resolved", textContent: clockText(c, k.list) })))),
      ...(k.total > k.list.length ? [el("li", { textContent: `${(k.total - k.list.length).toLocaleString("en-US")} more` })] : []));
  }

  // What of the evidence wasn't read (D39): in the status line, the side panel and the report.
  const notReadText = (u) => [u.files && `${u.files.toLocaleString("en-US")} file(s)`,
                              u.in_part && `parts of ${u.in_part.toLocaleString("en-US")} file(s)`].filter(Boolean).join(" and ");
  const notReadReason = (i) => (i.count == null ? i.reason : `${i.count.toLocaleString("en-US")} ${i.reason}`);

  function showNotRead(u) {
    $("not-read").hidden = !u.total;
    count("not-read", notReadText(u));
    $("not-read-list").replaceChildren(
      ...u.list.map((i) => el("li", {}, el("span", {}, i.file, el("small", { className: "resolved", textContent: notReadReason(i) })))),
      ...(u.total > u.list.length ? [el("li", { textContent: `${(u.total - u.list.length).toLocaleString("en-US")} more` })] : []));
  }

  // The map a link names (rememberInUrl): its fields, and a choice only if it is one.
  function openLinked() {
    const q = new URLSearchParams(location.search);
    const fields = { ip: "ip", ts: "ts", window: "window", range_from: "range-from", range_to: "range-to" };
    for (const [param, id] of Object.entries(fields)) if (q.get(param)) $(id).value = q.get(param);
    if (["both", "in", "out"].includes(q.get("dir"))) $("direction").value = q.get("dir");
    showBlankTime();
    if (["top", "bottom", "bytes"].includes(q.get("order"))) $("order").value = q.get("order");
    // Looking back both ways from the end of what there was: no time was typed, so none is shown.
    const back = q.get("dir") === "both" && q.get("time") === "before" && q.get("ts");
    if (back) $("ts").value = "";
    if (q.get("ip")) start(back ? { ts: back, time: "before" } : undefined);
    else refreshPaths(true).catch((e) => fail(e));
  }
})();
