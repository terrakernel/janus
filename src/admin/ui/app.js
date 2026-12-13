// Janus dashboard. Plain JS, no dependencies: everything is built into the binary.
// Names from the server (sites, log messages) go into the page as text only.
"use strict";

const SPAN = { "1h": 3600, "24h": 86400 };
const COLORS = ["var(--series-1)", "var(--series-2)", "var(--series-3)", "var(--series-4)", "var(--series-5)"];
const NS = "http://www.w3.org/2000/svg";

const ui = {
  range: "1h",
  site: "",
  history: null, // { step, points }
  state: null,
  source: null,
  charts: {},
  editing: null, // site whose "start maintenance" form is open
  draft: "",
};

const $ = (id) => document.getElementById(id);

// ---------- formatting ----------

function fmtNum(v, digits = 0) {
  return v.toLocaleString(undefined, { minimumFractionDigits: digits, maximumFractionDigits: digits });
}
function fmtCompact(v) {
  if (v >= 10000) return v.toLocaleString(undefined, { notation: "compact", maximumFractionDigits: 1 });
  return fmtNum(v, 0);
}
function fmtRate(v) {
  if (v == null) return "–";
  if (v === 0) return "0";
  if (v < 0.1) return fmtNum(v, 2);
  if (v < 10) return fmtNum(v, 1);
  return fmtCompact(Math.round(v));
}
function fmtSecs(v) {
  if (v == null) return "–";
  if (v >= 300) return "≥ 5 min";
  if (v === 0) return "0";
  if (v < 1) return fmtNum(v * 1000, 0) + " ms";
  if (v < 10 && v !== Math.round(v)) return fmtNum(v, 1) + " s";
  return fmtNum(v, 0) + " s";
}
function fmtPct(v) {
  if (v == null) return "–";
  const p = v * 100;
  if (p > 0 && p < 0.1) return "< 0.1%";
  if (p < 10 && p !== Math.round(p)) return fmtNum(p, 1) + "%";
  return fmtNum(p, 0) + "%";
}
function fmtBytes(n) {
  const units = ["B", "KB", "MB", "GB", "TB"];
  let i = 0;
  while (n >= 1024 && i < units.length - 1) { n /= 1024; i++; }
  return (i === 0 ? fmtNum(n) : fmtNum(n, n < 10 ? 1 : 0)) + " " + units[i];
}
function fmtTime(t, withSeconds) {
  const d = new Date(t * 1000);
  return d.toLocaleTimeString([], withSeconds
    ? { hour: "2-digit", minute: "2-digit", second: "2-digit" }
    : { hour: "2-digit", minute: "2-digit" });
}
function fmtAgo(ms) {
  const s = Math.max(0, (Date.now() - ms) / 1000);
  if (s < 60) return "just now";
  if (s < 3600) return Math.floor(s / 60) + " min ago";
  if (s < 86400) return Math.floor(s / 3600) + " h ago";
  return new Date(ms).toLocaleDateString([], { month: "short", day: "numeric" });
}
function fmtDuration(secs) {
  const d = Math.floor(secs / 86400), h = Math.floor((secs % 86400) / 3600), m = Math.floor((secs % 3600) / 60);
  if (d > 0) return d + (d === 1 ? " day " : " days ") + h + " h";
  if (h > 0) return h + " h " + m + " min";
  return Math.max(m, 0) + " min";
}

// ---------- DOM helpers ----------

function svg(tag, attrs, parent) {
  const e = document.createElementNS(NS, tag);
  for (const [k, v] of Object.entries(attrs || {})) e.setAttribute(k, v);
  if (parent) parent.appendChild(e);
  return e;
}
function html(tag, cls, text, parent) {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text != null) e.textContent = text;
  if (parent) parent.appendChild(e);
  return e;
}
function status(kind, label, icon) {
  const s = html("span", "status " + kind);
  html("span", "icon", icon, s).setAttribute("aria-hidden", "true");
  html("span", null, label, s);
  return s;
}

// ---------- scales ----------

// Decimals a tick step needs (0.25 → 2, 2.5 → 1, 5 → 0).
function stepDecimals(step) {
  for (let d = 0; d < 4; d++) if (Math.abs(Math.round(step * 10 ** d) - step * 10 ** d) < 1e-9) return d;
  return 3;
}

// Round ticks from 0: a step of 1, 2, 2.5 or 5 × 10ⁿ, at most 5 steps to the top.
function niceTicks(max, whole) {
  if (!(max > 0)) max = 1;
  const rough = max / 5;
  const exp = Math.pow(10, Math.floor(Math.log10(rough)));
  const f = rough / exp;
  const step = (f <= 1 ? 1 : f <= 2 ? 2 : f <= 2.5 && !whole ? 2.5 : f <= 5 ? 5 : 10) * exp;
  const n = Math.max(1, Math.ceil(max / step - 1e-9));
  return { step, top: step * n, n };
}

function timeTicks(start, end, span) {
  const every = span <= 3600 ? 600 : 3 * 3600;
  const offset = new Date().getTimezoneOffset() * 60; // ticks on local round times
  const out = [];
  for (let t = Math.ceil((start - offset) / every) * every + offset; t <= end; t += every) out.push(t);
  return out;
}

// ---------- tooltip ----------

const tip = {
  show(x, y, when, rows) {
    const t = $("tooltip");
    t.replaceChildren();
    html("div", "when", when, t);
    for (const r of rows) {
      const row = html("div", "row", null, t);
      const key = html("span", r.bar ? "key-rect" : "key-line", null, row);
      key.style.background = r.color;
      html("strong", null, r.value, row);
      html("span", null, r.label, row);
    }
    t.hidden = false;
    const w = t.offsetWidth, h = t.offsetHeight;
    let left = x + 14, top = y - h / 2;
    if (left + w > window.innerWidth - 8) left = x - w - 14;
    top = Math.max(8, Math.min(top, window.innerHeight - h - 8));
    t.style.left = left + "px";
    t.style.top = top + "px";
  },
  hide() { $("tooltip").hidden = true; },
};

// ---------- charts ----------

const M = { top: 10, right: 72, bottom: 24, left: 48 };
const HEIGHT = 220;

// A card with a chart and a table view of the same data.
class Card {
  constructor(id, spec) {
    this.root = $(id);
    this.plot = this.root.querySelector(".plot");
    this.toggle = this.root.querySelector(".toggle");
    this.spec = spec;
    this.table = false;
    this.toggle.addEventListener("click", () => {
      this.table = !this.table;
      this.toggle.setAttribute("aria-pressed", String(this.table));
      this.toggle.textContent = this.table ? "Chart" : "Table";
      this.render();
    });
  }

  render() {
    const h = ui.history;
    if (!h) return;
    const span = SPAN[ui.range];
    const pts = h.points;
    const end = pts.length ? pts[pts.length - 1].t : Math.floor(Date.now() / 1000);
    const start = end - span;
    const rows = this.spec.rows(pts.filter((p) => p.t > start), h.step);
    this.plot.replaceChildren();
    if (this.table) return this.renderTable(rows);
    const empty = this.spec.empty(rows);
    if (pts.length === 0) {
      this.renderEmpty("Collecting data: the first points appear within 10 seconds of Janus starting.");
      return;
    }
    if (this.spec.kind === "bars") this.renderBars(rows, start, end, span);
    else this.renderLines(rows, start, end, span);
    if (empty) html("div", "empty", empty, this.plot);
    this.renderLegend();
  }

  renderEmpty(text) {
    html("div", "empty", text, this.plot);
  }

  renderLegend() {
    const series = this.spec.series;
    if (series.length < 2) return;
    const ul = html("ul", "legend", null, this.plot);
    series.forEach((s, i) => {
      const li = html("li", null, null, ul);
      html("span", this.spec.kind === "bars" ? "key-rect" : "key-line", null, li).style.background = COLORS[i];
      html("span", null, s.label, li);
    });
  }

  renderTable(rows) {
    const wrap = html("div", "scroll", null, this.plot);
    const table = html("table", "data", null, wrap);
    const head = html("tr", null, null, html("thead", null, null, table));
    html("th", null, "Time", head).scope = "col";
    for (const s of this.spec.series) {
      const th = html("th", "num", s.label, head);
      th.scope = "col";
    }
    const body = html("tbody", null, null, table);
    const withSeconds = ui.range === "1h" && this.spec.kind !== "bars";
    for (const r of rows.slice().reverse()) {
      const tr = html("tr", null, null, body);
      html("td", null, fmtTime(r.t, withSeconds), tr);
      for (const s of this.spec.series) html("td", "num", this.spec.fmt(r[s.key]), tr);
    }
    if (!rows.length) html("p", "muted empty", "No data yet.", this.plot);
  }

  frame(maxValue) {
    const width = Math.max(this.plot.clientWidth, 280);
    const w = width - M.left - M.right, h = HEIGHT - M.top - M.bottom;
    const root = svg("svg", { viewBox: `0 0 ${width} ${HEIGHT}`, role: "img", "aria-label": this.spec.title }, this.plot);
    const { step, top, n } = niceTicks(Math.max(maxValue, this.spec.minTop || 0), Boolean(this.spec.minTop));
    const y = (v) => M.top + h - (Math.min(v, top) / top) * h;
    for (let i = 0; i <= n; i++) {
      const v = step * i;
      const yy = Math.round(y(v)) + 0.5;
      svg("line", { x1: M.left, x2: M.left + w, y1: yy, y2: yy, class: i === 0 ? "baseline" : "grid" }, root);
      const label = svg("text", { x: M.left - 8, y: yy + 4, "text-anchor": "end" }, root);
      label.textContent = this.spec.fmtAxis(v, step);
    }
    return { root, w, h, y, width };
  }

  axisX(f, start, end, span) {
    const x = (t) => M.left + ((t - start) / (end - start)) * f.w;
    for (const t of timeTicks(start, end, span)) {
      const label = svg("text", { x: x(t), y: HEIGHT - 6, "text-anchor": "middle" }, f.root);
      label.textContent = fmtTime(t, false);
    }
    return x;
  }

  renderLines(rows, start, end, span) {
    const series = this.spec.series;
    let max = 0;
    for (const r of rows) for (const s of series) if (r[s.key] != null) max = Math.max(max, r[s.key]);
    const f = this.frame(max);
    const x = this.axisX(f, start, end, span);
    const step = ui.history.step;

    series.forEach((s, i) => {
      // One path per run of values: a missing value breaks the line.
      let d = "", area = "", run = [];
      const flush = () => {
        if (run.length) {
          d += run.map((p, j) => (j ? "L" : "M") + p[0].toFixed(1) + " " + p[1].toFixed(1)).join("");
          if (this.spec.area) {
            area += `M${run[0][0].toFixed(1)} ${f.y(0)}` + run.map((p) => `L${p[0].toFixed(1)} ${p[1].toFixed(1)}`).join("") + `L${run[run.length - 1][0].toFixed(1)} ${f.y(0)}Z`;
          }
        }
        run = [];
      };
      let lastT = null;
      for (const r of rows) {
        const v = r[s.key];
        if (v == null || (lastT != null && r.t - lastT > step * 2)) flush();
        if (v != null) run.push([x(r.t), f.y(v)]);
        lastT = r.t;
      }
      flush();
      if (area) svg("path", { d: area, class: "area" }, f.root).style.fill = COLORS[i];
      const path = svg("path", { d, class: "line" }, f.root);
      path.style.stroke = COLORS[i];
    });

    // Direct labels at the line ends, when they don't collide.
    const ends = [];
    series.forEach((s, i) => {
      for (let j = rows.length - 1; j >= 0; j--) {
        if (rows[j][s.key] != null) { ends.push({ i, s, y: f.y(rows[j][s.key]), v: rows[j][s.key], x: x(rows[j].t) }); break; }
      }
    });
    const sorted = ends.slice().sort((a, b) => a.y - b.y);
    const apart = sorted.every((e, j) => j === 0 || e.y - sorted[j - 1].y >= 14);
    if (apart) {
      for (const e of ends) {
        svg("circle", { cx: e.x, cy: e.y, r: 4, class: "marker" }, f.root).style.fill = COLORS[e.i];
        const t = svg("text", { x: e.x + 8, y: e.y + 4, class: "label-end" }, f.root);
        t.textContent = (series.length > 1 ? e.s.short + " " : "") + this.spec.fmt(e.v);
      }
    }

    this.hover(f, rows, x, (r) => series.map((s, i) => ({ color: COLORS[i], value: this.spec.fmt(r[s.key]), label: s.label })),
      (layer, r) => {
        series.forEach((s, i) => {
          if (r[s.key] == null) return;
          svg("circle", { cx: x(r.t), cy: f.y(r[s.key]), r: 4, class: "marker" }, layer).style.fill = COLORS[i];
        });
      }, true);
  }

  renderBars(rows, start, end, span) {
    const series = this.spec.series;
    let max = 0;
    for (const r of rows) max = Math.max(max, series.reduce((a, s) => a + r[s.key], 0));
    const f = this.frame(max);
    const x = this.axisX(f, start, end, span);
    const slot = (this.spec.bucket(span) / span) * f.w;
    const bw = Math.max(1, Math.min(24, slot - 2));
    const GAP = 2;
    for (const r of rows) {
      let base = f.y(0);
      const visible = series.filter((s) => r[s.key] > 0);
      visible.forEach((s, j) => {
        const i = series.indexOf(s);
        const top = f.y(series.slice(0, i + 1).reduce((a, q) => a + r[q.key], 0));
        let hgt = base - top - (j > 0 ? GAP : 0);
        if (hgt < 1) hgt = 1;
        const yTop = base - (j > 0 ? GAP : 0) - hgt;
        const cx = x(r.t) - slot / 2;
        const last = j === visible.length - 1;
        const rad = last ? Math.min(4, hgt, bw / 2) : 0;
        const left = cx - bw / 2, right = cx + bw / 2, bottom = yTop + hgt;
        // Rounded data end (top), square at the baseline.
        const d = `M${left} ${bottom}V${yTop + rad}` + (rad ? `Q${left} ${yTop} ${left + rad} ${yTop}H${right - rad}Q${right} ${yTop} ${right} ${yTop + rad}` : `H${right}`) + `V${bottom}Z`;
        svg("path", { d }, f.root).style.fill = COLORS[i];
        base = yTop;
      });
    }
    this.hover(f, rows, (t) => x(t) - slot / 2, (r) => series.map((s, i) => ({ color: COLORS[i], value: fmtNum(r[s.key]), label: s.label, bar: true })),
      (layer, r) => {
        const cx = x(r.t) - slot / 2;
        const b = svg("rect", { x: cx - slot / 2, y: M.top, width: slot, height: f.h, class: "bar-hover" }, layer);
        layer.insertBefore(b, layer.firstChild);
      }, false, (r) => `${fmtTime(r.t - this.spec.bucket(span), false)}–${fmtTime(r.t, false)}`);
  }

  // Crosshair (lines) or column highlight (bars); tooltip with every series; keyboard too.
  hover(f, rows, x, readout, mark, cross, when) {
    if (!rows.length) return;
    const layer = svg("g", {}, f.root);
    const overlay = svg("rect", { x: M.left, y: M.top, width: f.w, height: f.h, class: "overlay", tabindex: "0" }, f.root);
    overlay.setAttribute("aria-label", this.spec.title + ": use the arrow keys to read values");
    const label = when || ((r) => fmtTime(r.t, ui.range === "1h"));
    let index = rows.length - 1;
    const show = (i, cx, cy) => {
      index = i;
      const r = rows[i];
      layer.replaceChildren();
      if (cross) svg("line", { x1: x(r.t), x2: x(r.t), y1: M.top, y2: M.top + f.h, class: "cross" }, layer);
      mark(layer, r);
      const box = f.root.getBoundingClientRect();
      const scale = box.width / f.width;
      tip.show(cx ?? box.left + x(r.t) * scale, cy ?? box.top + (M.top + f.h / 2) * scale, label(r), readout(r));
    };
    const nearest = (px) => {
      let best = 0, dist = Infinity;
      rows.forEach((r, i) => { const d = Math.abs(x(r.t) - px); if (d < dist) { dist = d; best = i; } });
      return best;
    };
    overlay.addEventListener("pointermove", (e) => {
      const box = f.root.getBoundingClientRect();
      const px = (e.clientX - box.left) * (f.width / box.width);
      show(nearest(px), e.clientX, e.clientY);
    });
    const clear = () => { layer.replaceChildren(); tip.hide(); };
    overlay.addEventListener("pointerleave", clear);
    overlay.addEventListener("blur", clear);
    overlay.addEventListener("focus", () => show(index));
    overlay.addEventListener("keydown", (e) => {
      if (e.key === "ArrowLeft") { show(Math.max(0, index - 1)); e.preventDefault(); }
      if (e.key === "ArrowRight") { show(Math.min(rows.length - 1, index + 1)); e.preventDefault(); }
      if (e.key === "Escape") clear();
    });
  }
}

function sumRows(points, bucket) {
  const out = new Map();
  for (const p of points) {
    const key = Math.ceil(p.t / bucket) * bucket;
    const r = out.get(key) || { t: key, logins: 0, limits: 0, scanners: 0, other: 0, maintenance: 0 };
    for (const k of ["logins", "limits", "scanners", "other", "maintenance"]) r[k] += p.refused[k] || 0;
    out.set(key, r);
  }
  return [...out.values()].sort((a, b) => a.t - b.t);
}

function setupCharts() {
  ui.charts.rps = new Card("c-rps", {
    title: "Requests per second",
    series: [{ key: "rps", label: "Requests per second", short: "" }],
    area: true,
    rows: (pts) => pts,
    fmt: fmtRate, fmtAxis: (v, step) => fmtNum(v, stepDecimals(step)),
    empty: (rows) => (rows.every((r) => !r.rps) ? "No requests in this period." : null),
  });
  ui.charts.err = new Card("c-err", {
    title: "Errors per second",
    series: [{ key: "e4", label: "Client errors (4xx)", short: "4xx" }, { key: "e5", label: "Server errors (5xx)", short: "5xx" }],
    rows: (pts) => pts,
    fmt: fmtRate, fmtAxis: (v, step) => fmtNum(v, stepDecimals(step)),
    empty: (rows) => (rows.every((r) => !r.e4 && !r.e5) ? "No errors in this period." : null),
  });
  ui.charts.lat = new Card("c-lat", {
    title: "Odoo response time",
    series: [{ key: "p50", label: "Median (p50)", short: "p50" }, { key: "p95", label: "95th percentile", short: "p95" }, { key: "p99", label: "99th percentile", short: "p99" }],
    rows: (pts) => pts,
    fmt: fmtSecs, fmtAxis: fmtSecs,
    empty: (rows) => (rows.every((r) => r.p50 == null) ? "No requests went to Odoo in this period." : null),
  });
  ui.charts.ref = new Card("c-ref", {
    title: "Refused by Janus",
    kind: "bars",
    series: [
      { key: "logins", label: "Logins (throttled)" },
      { key: "limits", label: "Per-address limits" },
      { key: "scanners", label: "Scanners" },
      { key: "other", label: "Other (database manager, not Cloudflare)" },
      { key: "maintenance", label: "Maintenance mode" },
    ],
    bucket: (span) => (span <= 3600 ? 60 : 1800),
    rows: (pts) => sumRows(pts, ui.range === "1h" ? 60 : 1800),
    minTop: 5, // counts: whole ticks
    fmt: (v) => fmtNum(v), fmtAxis: (v) => fmtCompact(v),
    empty: (rows) => (rows.every((r) => !r.logins && !r.limits && !r.scanners && !r.other && !r.maintenance) ? "Nothing refused in this period." : null),
  });
}

function renderCharts() {
  for (const c of Object.values(ui.charts)) c.render();
}

// ---------- state: tiles, sites, events ----------

function renderState() {
  const s = ui.state;
  if (!s) return;
  $("version").textContent = `${s.version} · up ${fmtDuration(s.now - s.started)}`;

  // Site filter options (kept in config order).
  const sel = $("site");
  const want = ["", ...s.sites.map((x) => x.name)];
  const have = [...sel.options].map((o) => o.value);
  if (want.join("\n") !== have.join("\n")) {
    sel.replaceChildren();
    for (const v of want) { const o = html("option", null, v || "All sites", sel); o.value = v; }
  }
  sel.value = ui.site;

  const r = s.recent;
  const minutes = Math.max(1, Math.round(r.seconds / 60));
  $("kpi-note").textContent = r.seconds >= 300 ? "Tiles: the last 5 minutes." : `Tiles: the last ${r.seconds < 60 ? r.seconds + " seconds" : minutes + " min"} (since Janus started).`;
  $("k-rps").textContent = fmtRate(r.rps);
  $("k-rps-sub").textContent = `${fmtNum(r.requests)} requests`;
  $("k-err").textContent = r.requests ? fmtPct(r.errors_5xx / r.requests) : "–";
  $("k-err-sub").textContent = r.requests ? `${fmtNum(r.errors_5xx)} of ${fmtNum(r.requests)} requests` : "No requests";
  $("k-p95").textContent = fmtSecs(r.odoo_p95);
  $("k-p95-sub").textContent = r.odoo_p50 == null ? "No requests went to Odoo" : `median ${fmtSecs(r.odoo_p50)}`;
  $("k-cache").textContent = fmtPct(r.cache_hit);
  $("k-cache-sub").textContent = r.cache_hit == null ? "No cacheable requests" : "of assets and static files";
  const tls = s.tls_hour;
  $("k-pqc").textContent = fmtPct(tls.pqc_share);
  $("k-pqc-sub").textContent = tls.handshakes ? `of ${fmtNum(tls.handshakes)} TLS handshakes, last hour` : "No TLS handshakes in the last hour";
  const ws = s.sites.reduce((a, x) => a + (ui.site && x.name !== ui.site ? 0 : x.websockets), 0);
  const conns = ui.history && ui.history.points.length ? ui.history.points[ui.history.points.length - 1].connections : null;
  $("k-conn").textContent = conns == null ? "–" : fmtNum(conns);
  $("k-conn-sub").textContent = `${fmtNum(ws)} websocket${ws === 1 ? "" : "s"}${ui.site ? " on this site" : ""}`;

  $("c-ref-sub").textContent = ui.site
    ? "Requests and connections, all sites (Janus refuses some before it knows the site)"
    : "Requests and connections, all sites";

  renderBanner(s);
  if (!ui.editing) renderSites(s); // don't redraw under someone typing a message
  renderEvents(s.events);

  const f = $("facts");
  f.replaceChildren();
  html("span", null, `Started ${new Date(s.started * 1000).toLocaleString()}`, f);
  html("span", null, `Cache ${fmtBytes(s.cache.bytes)} of ${fmtBytes(s.cache.capacity)}, ${fmtNum(s.cache.entries)} entries`, f);
  html("span", null, `Client addresses tracked ${fmtNum(s.addresses.tracked)}, blocked as scanners ${fmtNum(s.addresses.blocked)}`, f);
  html("span", null, `Offices recognised (shared addresses with raised login limits) ${fmtNum(s.addresses.shared)}`, f);
}

function renderSites(s) {
  const body = $("sites").tBodies[0];
  body.replaceChildren();
  for (const site of s.sites) {
    const tr = html("tr", null, null, body);
    const name = html("td", null, null, tr);
    html("div", null, site.name, name);
    if (site.domains.length > 1) html("div", "domains", site.domains.slice(1).join(", "), name);
    const odoo = html("td", null, null, tr);
    odoo.appendChild(site.odoo_up ? status("good", "Up", "✓") : status("critical", "Down", "!"));
    html("div", "domains", site.odoo_version ? `Odoo ${site.odoo_version} · ${site.odoo}` : site.odoo, odoo);
    const gevent = html("td", null, null, tr);
    gevent.appendChild(site.gevent_up ? status("good", "Up", "✓") : status("neutral", "Not reachable", "–"));
    html("div", "domains", site.gevent_up ? site.gevent : "websockets go to the main port", gevent);
    const r = site.recent;
    html("td", "num", fmtRate(r.rps), tr);
    html("td", "num", r.requests ? fmtPct(r.errors_5xx / r.requests) : "–", tr);
    html("td", "num", fmtSecs(r.odoo_p95), tr);
    html("td", "num", fmtPct(r.cache_hit), tr);
    html("td", "num", fmtNum(site.websockets), tr);
    const cert = html("td", null, null, tr);
    if (site.cert_expiry == null) {
      cert.appendChild(status("neutral", "Pending", "…"));
      html("div", "domains", "waiting for Let's Encrypt", cert);
    } else {
      const days = Math.floor((site.cert_expiry - s.now) / 86400);
      const kind = days < 7 ? "critical" : days < 21 ? "warning" : "good";
      const icon = kind === "good" ? "✓" : "!";
      cert.appendChild(status(kind, days < 0 ? "Expired" : `${days} day${days === 1 ? "" : "s"} left`, icon));
      html("div", "domains", new Date(site.cert_expiry * 1000).toLocaleDateString(), cert);
    }
    maintenanceCell(site, html("td", null, null, tr));
    if (ui.editing === site.name) maintenanceForm(site, body, tr.children.length);
  }
}

// ---------- maintenance ----------

function renderBanner(s) {
  const b = $("banner");
  const down = s.sites.filter((x) => x.maintenance);
  b.replaceChildren();
  b.hidden = down.length === 0;
  for (const site of down) {
    const p = html("p", null, null, b);
    html("strong", null, site.name, p);
    p.appendChild(document.createTextNode(` is in maintenance (switched on ${fmtAgo(site.maintenance.since * 1000)}): visitors get the maintenance page.`));
    const end = html("button", "btn", "End maintenance", b);
    end.type = "button";
    end.addEventListener("click", () => setMaintenance(site.name, false, null, end));
  }
}

async function setMaintenance(site, on, message, button, errorEl) {
  if (button) button.disabled = true;
  try {
    const r = await fetch("/api/maintenance", {
      method: "POST",
      headers: { "content-type": "application/json", "x-janus": "1" },
      body: JSON.stringify({ site, on, message: message || null }),
    });
    if (!r.ok) throw new Error((await r.text()).trim() || r.status);
    ui.editing = null;
    ui.draft = "";
    ui.state = await getJSON("/api/state?" + query());
    renderState();
  } catch (e) {
    if (errorEl) errorEl.textContent = "Couldn't change it: " + e.message;
    if (button) button.disabled = false;
  }
}

function maintenanceCell(site, td) {
  const m = site.maintenance;
  if (m) {
    td.appendChild(status("serious", "On", "!"));
    html("div", "domains", `switched on ${fmtAgo(m.since * 1000)}`, td);
    if (m.message) html("div", "domains", m.message, td);
    const end = html("button", "btn", "End", td);
    end.type = "button";
    end.addEventListener("click", () => setMaintenance(site.name, false, null, end));
  } else {
    const start = html("button", "btn", "Start…", td);
    start.type = "button";
    start.setAttribute("aria-expanded", String(ui.editing === site.name));
    start.addEventListener("click", () => {
      ui.editing = ui.editing === site.name ? null : site.name;
      ui.draft = "";
      renderSites(ui.state);
      const input = document.querySelector("#sites tr.form input");
      if (input) input.focus();
    });
  }
}

function maintenanceForm(site, body, columns) {
  const tr = html("tr", "form", null, body);
  const td = html("td", null, null, tr);
  td.colSpan = columns;
  const row = html("div", "form-row", null, td);
  const label = html("label", null, null, row);
  label.htmlFor = "maint-msg";
  label.textContent = `Message for visitors of ${site.name} (optional)`;
  const input = html("input", null, null, row);
  input.id = "maint-msg";
  input.maxLength = 500;
  input.placeholder = "e.g. Upgrading to Odoo 19, back at 14:00";
  input.value = ui.draft;
  input.addEventListener("input", () => { ui.draft = input.value; });
  const go = html("button", "btn primary", "Start maintenance", row);
  go.type = "button";
  const cancel = html("button", "btn", "Cancel", row);
  cancel.type = "button";
  const err = html("div", "error-text", null, td);
  const who = [...site.admin_allow, ...((site.maintenance && site.maintenance.allow) || [])];
  html("div", "domains", who.length
    ? `Still let through: ${who.join(", ")} (the site's admin addresses).`
    : "Nobody gets through to Odoo. To check the upgrade yourself, use `janus maintenance " + site.name + " on --allow <your IP>` on the server.", td);
  go.addEventListener("click", () => setMaintenance(site.name, true, input.value.trim(), go, err));
  input.addEventListener("keydown", (e) => { if (e.key === "Enter") go.click(); if (e.key === "Escape") cancel.click(); });
  cancel.addEventListener("click", () => { ui.editing = null; ui.draft = ""; renderSites(ui.state); });
}

function renderEvents(events) {
  const ol = $("events");
  ol.replaceChildren();
  $("events-empty").hidden = events.length > 0;
  for (const e of events) {
    const li = html("li", null, null, ol);
    const time = html("time", null, fmtAgo(e.last), li);
    time.dateTime = new Date(e.last).toISOString();
    time.title = new Date(e.last).toLocaleString();
    const level = html("div", null, null, li);
    level.appendChild(
      e.level === "error" ? status("critical", "Error", "!")
        : e.level === "warn" ? status("warning", "Warning", "!")
        : status("neutral", "Info", "i"),
    );
    const msg = html("div", "msg", null, li);
    if (e.site) html("strong", null, e.site + ": ", msg);
    msg.appendChild(document.createTextNode(e.message));
    if (e.count > 1) html("span", "count", `×${fmtNum(e.count)} since ${new Date(e.first).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })}`, msg);
    if (e.fields.length) html("div", "fields", e.fields.map(([k, v]) => `${k}=${v}`).join("  "), msg);
  }
}

// ---------- data ----------

function query() {
  const p = new URLSearchParams();
  if (ui.site) p.set("site", ui.site);
  return p;
}

async function getJSON(url) {
  const r = await fetch(url, { cache: "no-store" });
  if (!r.ok) throw new Error(`${url}: ${r.status}`);
  return r.json();
}

async function load() {
  $("main").classList.add("loading"); // keeps the previous frame until the new data is in
  try {
    const q = query();
    const hq = new URLSearchParams(q);
    hq.set("range", ui.range);
    const [state, history] = await Promise.all([getJSON("/api/state?" + q), getJSON("/api/history?" + hq)]);
    ui.state = state;
    ui.history = history;
    renderState();
    renderCharts();
  } catch (e) {
    setLive(false, "Can't reach Janus");
  } finally {
    $("main").classList.remove("loading");
  }
  connect();
}

function setLive(ok, text) {
  $("live").className = "live " + (ok ? "ok" : "bad");
  $("live-text").textContent = text;
}

function connect() {
  if (ui.source) ui.source.close();
  const src = new EventSource("/api/live?" + query());
  ui.source = src;
  src.addEventListener("open", () => setLive(true, "Live"));
  src.addEventListener("error", () => setLive(false, "Reconnecting…"));
  src.addEventListener("tick", async (ev) => {
    if (src !== ui.source) return;
    setLive(true, "Live");
    const d = JSON.parse(ev.data);
    ui.state = d.state;
    if (ui.range === "1h" && d.point && ui.history) {
      const pts = ui.history.points;
      if (!pts.length || d.point.t > pts[pts.length - 1].t) pts.push(d.point);
      const start = d.point.t - SPAN["1h"];
      while (pts.length && pts[0].t <= start) pts.shift();
      renderCharts();
    } else if (ui.range === "24h" && d.minute) {
      const hq = query();
      hq.set("range", "24h");
      try { ui.history = await getJSON("/api/history?" + hq); renderCharts(); } catch (_) { /* next minute */ }
    }
    renderState();
  });
}

// ---------- filters ----------

function readHash() {
  const p = new URLSearchParams(location.hash.slice(1));
  ui.range = p.get("range") === "24h" ? "24h" : "1h";
  ui.site = p.get("site") || "";
}

function writeHash() {
  const p = new URLSearchParams();
  if (ui.range !== "1h") p.set("range", ui.range);
  if (ui.site) p.set("site", ui.site);
  history.replaceState(null, "", p.toString() ? "#" + p : location.pathname);
}

function syncRangeButtons() {
  for (const b of document.querySelectorAll("[data-range]")) b.setAttribute("aria-checked", String(b.dataset.range === ui.range));
}

function init() {
  readHash();
  setupCharts();
  syncRangeButtons();
  for (const b of document.querySelectorAll("[data-range]")) {
    b.addEventListener("click", () => {
      if (ui.range === b.dataset.range) return;
      ui.range = b.dataset.range;
      syncRangeButtons();
      writeHash();
      load();
    });
  }
  $("site").addEventListener("change", (e) => {
    ui.site = e.target.value;
    writeHash();
    load();
  });
  let resize;
  window.addEventListener("resize", () => { clearTimeout(resize); resize = setTimeout(renderCharts, 150); });
  setInterval(() => { if (ui.state) renderEvents(ui.state.events); }, 30000); // "3 min ago"
  load();
}

document.addEventListener("DOMContentLoaded", init);
