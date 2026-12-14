// Core of the control panel: helpers, job runner, settings forms, charts and the network graph renderer.
// Page renderers live in pages.js. No framework, no build step: plain DOM and inline SVG.
"use strict";

const $ = (sel, el = document) => el.querySelector(sel);
const esc = (v) => String(v ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const fmt = (v, d = 2) => v == null ? "–" : typeof v === "number" ? (Number.isInteger(v) ? v.toLocaleString() : v.toFixed(d)) : esc(v);
const pct = (v, d = 1) => v == null ? "–" : (100 * v).toFixed(d) + "%";
const SERIES = ["--s1", "--s2", "--s3", "--s4", "--s5", "--s6", "--s7", "--s8"].map((v) => `var(${v})`);
const SEV = { CRITICAL: "var(--critical)", HIGH: "var(--serious)", MEDIUM: "var(--warning)", LOW: "var(--good)", POSSIBLE: "var(--axis)", NONE: "var(--axis)" };
const SEV_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "POSSIBLE"];
const PIPELINE = ["m4", "m5", "m6", "m7", "m8", "m9", "m10"];
const STATUS_ICON = { good: "✓", warn: "!", bad: "✗", info: "i" };

const App = { reg: null, zones: [], page: "start", cache: {}, job: null, next: 0, timer: null, lastDone: 0, ds: localStorage.getItem("dataset") || "lab" };
// a step or preset without a "datasets" list works on every dataset
const allowed = (item) => !item.datasets || item.datasets.includes(App.ds);
const dsq = (sep = "?") => `${sep}ds=${encodeURIComponent(App.ds)}`;

async function api(path, body) {
  const res = await fetch(path, body ? { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) } : {});
  const data = await res.json();
  if (!res.ok) throw new Error(data.error || res.statusText);
  return data;
}
async function view(name, fresh = false, query = "") {
  const key = name + query + dsq(query ? "&" : "?");
  if (fresh || !App.cache[key]) App.cache[key] = await api(`/api/view/${key}`);
  return App.cache[key];
}

// ---------- tooltips: any element with data-tip ----------
document.addEventListener("mousemove", (e) => {
  const tip = $("#tooltip"), el = e.target.closest?.("[data-tip]");
  if (!el) { tip.hidden = true; return; }
  tip.textContent = el.getAttribute("data-tip");
  tip.hidden = false;
  const x = Math.min(e.clientX + 14, innerWidth - tip.offsetWidth - 8);
  tip.style.left = x + "px";
  tip.style.top = (e.clientY + 16 + tip.offsetHeight > innerHeight ? e.clientY - tip.offsetHeight - 8 : e.clientY + 16) + "px";
});

// ---------- settings (kept per step in localStorage, so a developer's choices survive a reload) ----------
function saved(stepId) {
  const step = App.reg.steps[stepId], out = {};
  let stored = {};
  try { stored = JSON.parse(localStorage.getItem("settings:" + stepId) || "{}"); } catch { /* bad JSON: defaults */ }
  for (const s of step.settings) out[s.key] = s.key in stored ? stored[s.key] : s.default;
  return out;
}
function settingsForm(stepId) {
  const step = App.reg.steps[stepId], values = saved(stepId);
  if (!step.settings.length) return `<p class="small muted">No settings: this step always does the same thing.</p>`;
  const fields = step.settings.map((s) => {
    const id = `set-${stepId}-${s.key}`, v = values[s.key];
    const help = s.help ? `<span class="help">${esc(s.help)}</span>` : "";
    if (s.type === "bool") return `<label class="check"><input type="checkbox" id="${id}" data-step="${stepId}" data-key="${s.key}" ${v ? "checked" : ""}> ${esc(s.label)} ${help}</label>`;
    if (s.type === "choice") return `<label for="${id}">${esc(s.label)}<select id="${id}" data-step="${stepId}" data-key="${s.key}">${s.choices.map((c) => `<option ${c === v ? "selected" : ""}>${esc(c)}</option>`).join("")}</select>${help}</label>`;
    const type = s.type === "text" ? "text" : "number", stepAttr = s.type === "float" ? 'step="any"' : "";
    return `<label for="${id}">${esc(s.label)}<input id="${id}" type="${type}" ${stepAttr} min="0" value="${esc(v)}" data-step="${stepId}" data-key="${s.key}">${help}</label>`;
  }).join("");
  return `<div class="settings">${fields}</div><button data-reset="${stepId}" class="small">Reset to defaults</button>`;
}
document.addEventListener("change", (e) => {
  const el = e.target;
  if (!el.dataset?.step || !el.dataset.key) return;
  const all = saved(el.dataset.step);
  all[el.dataset.key] = el.type === "checkbox" ? el.checked : el.type === "number" ? Number(el.value) : el.value;
  localStorage.setItem("settings:" + el.dataset.step, JSON.stringify(all));
});

function stepCard(stepId, { fromHere = false } = {}) {
  const step = App.reg.steps[stepId];
  if (!allowed(step)) return `<p class="small muted">"${esc(step.title)}" is for the lab only: this dataset is a recording.</p>`;
  const sudo = step.sudo ? ` <span class="badge st-warn" data-tip="Type your sudo password at the top first">needs sudo</span>` : "";
  const later = fromHere ? `<button data-run-from="${stepId}" data-tip="Run this step, then every later module with your saved settings">Run this and all later steps</button>` : "";
  return `<div class="runbar"><button class="primary" data-run="${stepId}" data-tip="${esc(step.explain)}">▶ ${esc(step.title)}</button>${later}${sudo}
    <details><summary>Settings</summary>${settingsForm(stepId)}</details></div>`;
}

// ---------- jobs ----------
async function run(steps, title) {
  const body = { steps: steps.map((id) => [id, saved(id)]), title, dataset: App.ds, password: $("#password").value || undefined };
  return startJob(body);
}
async function runPreset(id) { return startJob({ preset: id, dataset: App.ds, password: $("#password").value || undefined }); }
async function startJob(body) {
  try {
    const state = await api("/api/run", body);
    App.next = 0; $("#log").textContent = "";
    openConsole(true); showJob(state); poll();
  } catch (err) { alert(err.message); }
}
function openConsole(open) {
  $("#console").classList.toggle("collapsed", !open);
  $("#consoletoggle").setAttribute("aria-expanded", String(open));
}
function showJob(job) {
  App.job = job;
  const pill = $("#jobpill");
  pill.className = "pill " + (job ? job.status : "idle");
  pill.textContent = job ? `${job.status}: ${job.title} (${Math.round(job.elapsed)} s)` : "idle";
  $("#stop").disabled = !job || job.status !== "running";
  $("#statusline").textContent = jobStatus(job);
  $("#progress").innerHTML = job ? job.steps.map((s) => `<span class="${s.status}" data-tip="${esc(s.status)}${s.seconds != null ? `, ${s.seconds} s` : ""}">${esc(s.title.split(":")[0])}</span>`).join("") : "";
}
// one plain sentence for the console head; the raw lines stay in the technical log
function jobStatus(job) {
  if (!job) return "Nothing running. Start a run from Home.";
  const n = job.steps.length, i = job.steps.findIndex((s) => s.status === "running" || s.status === "failed" || s.status === "stopped");
  const t = (x) => x.title.split(":")[0], time = job.elapsed >= 90 ? `${fmt(job.elapsed / 60, 1)} min` : `${Math.round(job.elapsed)} s`;
  if (job.status === "running") return `Step ${i + 1} of ${n}: ${t(job.steps[i] || job.steps[0])} (${time} so far)`;
  if (job.status === "done") return `Finished "${job.title}": ${n} of ${n} steps in ${time}. The pages now show the new results.`;
  return `Stopped at step ${i + 1} of ${n} (${t(job.steps[i] || job.steps[0])}, ${job.status}). Open the technical log for the reason.`;
}
async function poll() {
  clearTimeout(App.timer);
  let data;
  try { data = await api(`/api/job?since=${App.next}`); } catch { App.timer = setTimeout(poll, 3000); return; }
  App.history = data.history;
  const job = data.job;
  if (job) {
    if (job.lines.length) {
      const log = $("#log"), atEnd = log.scrollTop + log.clientHeight >= log.scrollHeight - 30;
      log.textContent += job.lines.join("\n") + "\n";
      if (atEnd) log.scrollTop = log.scrollHeight;
      App.jobLines = (App.jobLines || []).concat(job.lines);
    }
    if (App.next === 0) App.jobLines = job.lines.slice();
    App.next = job.next;
    const done = job.steps.filter((s) => s.status === "done").length;
    showJob(job);
    if (done !== App.lastDone || job.status !== "running") { // a step finished: its results changed
      App.lastDone = done; App.cache = {}; renderPage(false);
    }
  }
  if (job && job.status === "running") App.timer = setTimeout(poll, 1000);
}
document.addEventListener("click", (e) => {
  const b = e.target.closest("button");
  if (!b) return;
  if (b.dataset.run) run([b.dataset.run]);
  if (b.dataset.runFrom) run(PIPELINE.slice(PIPELINE.indexOf(b.dataset.runFrom)), "Pipeline from " + App.reg.steps[b.dataset.runFrom].title);
  if (b.dataset.preset) runPreset(b.dataset.preset);
  if (b.dataset.reset) { localStorage.removeItem("settings:" + b.dataset.reset); renderPage(false); }
  if (b.dataset.go) go(b.dataset.go);
});


// ---------- small components ----------
const kpi = (label, value, sub = "", tip = "") => `<div class="kpi" ${tip ? `data-tip="${esc(tip)}"` : ""}><div class="v">${value}</div><div class="l">${esc(label)}</div>${sub ? `<div class="s">${sub}</div>` : ""}</div>`;
const kpis = (items) => `<div class="kpis">${items.join("")}</div>`;
const badge = (text, cls, tip = "") => `<span class="badge ${cls}" ${tip ? `data-tip="${esc(tip)}"` : ""}>${esc(text)}</span>`;
const sevBadge = (sev) => badge(sev || "NONE", "sev-" + (sev || "NONE"));
const missing = (v) => `<div class="empty">No result yet (${esc(v.missing || v.error)}). Run the step above, or a preset on the Start page.</div>`;
const legend = (items) => `<div class="legend">${items.map(([label, color, cls]) => `<span><i class="${cls || ""}" style="${cls ? "" : `background:${color}`}"></i>${esc(label)}</span>`).join("")}</div>`;
const more = (html, title = "More details") => `<details class="more"><summary>${esc(title)}</summary>${html}</details>`;
const raw = (obj) => `<details class="dev"><summary>Raw data (JSON)</summary><pre class="raw">${esc(JSON.stringify(obj, null, 1).slice(0, 200000))}</pre></details>`;
const insightList = (items) => `<ul class="insights">${items.map((i) => `<li class="st-${i.level}"><span class="icon" aria-label="${i.level}">${STATUS_ICON[i.level]}</span><span>${esc(i.text)}</span></li>`).join("")}</ul>`;

// Horizontal bars. rows: {label, value, tip?, color?} or {label, segs:[{value,color,tip}]}; one scale for all rows.
function bars(rows, { max, format = (v) => fmt(v), total } = {}) {
  if (!rows.length) return `<p class="small muted">nothing to show</p>`;
  const sum = (r) => r.segs ? r.segs.reduce((a, s) => a + s.value, 0) : r.value;
  const top = max ?? Math.max(...rows.map(sum), 1e-9);
  return `<div class="bars">${rows.map((r) => {
    const segs = r.segs || [{ value: r.value, color: r.color || "var(--s1)", tip: r.tip }];
    return `<div class="lab" title="${esc(r.label)}">${esc(r.label)}</div><div class="track">${segs.filter((s) => s.value > 0).map((s) => `<div class="seg" style="width:${(100 * s.value) / top}%;background:${s.color}" data-tip="${esc(s.tip || `${r.label}: ${format(s.value)}`)}"></div>`).join("")}</div><div class="val">${total ? total(r) : format(sum(r))}</div>`;
  }).join("")}</div>`;
}

// Sortable, filterable table. cols: {key, label, num?, html?(row)}; expand?(row) gives extra HTML on click.
let tableSeq = 0;
function table(cols, rows, { filter = false, expand, limit = 2000, id } = {}) {
  const tid = id || "t" + (++tableSeq);
  App.tables = App.tables || {};
  App.tables[tid] = { cols, rows, expand, limit, sort: null, dir: 1, q: "" };
  const box = `<div class="tablewrap" id="${tid}">${tableBody(tid)}</div>`;
  return (filter ? `<input class="filter" placeholder="filter…" data-filter="${tid}" aria-label="filter rows"> ` : "") + box;
}
function tableBody(tid) {
  const t = App.tables[tid];
  let rows = t.rows;
  if (t.q) rows = rows.filter((r) => JSON.stringify(r).toLowerCase().includes(t.q));
  if (t.sort) {
    const k = t.sort;
    rows = [...rows].sort((a, b) => (a[k] > b[k] ? 1 : a[k] < b[k] ? -1 : 0) * t.dir);
  }
  const head = t.cols.map((c) => `<th class="${c.num ? "num" : ""}" data-sort="${tid}:${c.key}" scope="col">${esc(c.label)}${t.sort === c.key ? (t.dir > 0 ? " ▲" : " ▼") : ""}</th>`).join("");
  const body = rows.slice(0, t.limit).map((r, i) => `<tr ${t.expand ? `data-expand="${tid}:${t.rows.indexOf(r)}" style="cursor:pointer"` : ""}>${t.cols.map((c) => `<td class="${c.num ? "num" : ""}">${c.html ? c.html(r) : c.num ? fmt(r[c.key]) : esc(r[c.key])}</td>`).join("")}</tr>`).join("");
  const more = rows.length > t.limit ? `<tr><td colspan="${t.cols.length}" class="muted">… ${rows.length - t.limit} more rows (filter to narrow)</td></tr>` : "";
  return `<table><thead><tr>${head}</tr></thead><tbody>${body}${more}</tbody></table>`;
}
document.addEventListener("click", (e) => {
  const th = e.target.closest("th[data-sort]");
  if (th) {
    const [tid, key] = th.dataset.sort.split(":"), t = App.tables[tid];
    t.dir = t.sort === key ? -t.dir : 1; t.sort = key;
    $("#" + tid).innerHTML = tableBody(tid);
  }
  const tr = e.target.closest("tr[data-expand]");
  if (tr && !e.target.closest("a")) {
    const [tid, i] = tr.dataset.expand.split(":"), t = App.tables[tid];
    if (tr.nextElementSibling?.classList.contains("expand")) tr.nextElementSibling.remove();
    else tr.insertAdjacentHTML("afterend", `<tr class="expand"><td colspan="${t.cols.length}">${t.expand(t.rows[+i])}</td></tr>`);
  }
});
document.addEventListener("input", (e) => {
  const tid = e.target.dataset?.filter;
  if (tid) { App.tables[tid].q = e.target.value.toLowerCase(); $("#" + tid).innerHTML = tableBody(tid); }
});

// Wilson 95% interval: honest bounds for a rate, also when it is 0 or 1.
function wilson(successes, n, z = 1.96) {
  if (!n) return [0, 1];
  const p = successes / n, d = 1 + (z * z) / n, c = (p + (z * z) / (2 * n)) / d;
  const h = (z * Math.sqrt((p * (1 - p)) / n + (z * z) / (4 * n * n))) / d;
  return [Math.max(0, c - h), Math.min(1, c + h)];
}

// Dot + whisker chart for rates with intervals. rows: {label, value, lo, hi, color}
function ciChart(rows, { width = 560 } = {}) {
  const left = 110, right = 70, rowH = 30, w = width - left - right, top = Math.max(...rows.map((r) => r.hi), 0.001) * 1.1;
  const x = (v) => left + (v / top) * w, height = rows.length * rowH + 30;
  const ticks = [0, top / 4, top / 2, (3 * top) / 4, top];
  return `<svg viewBox="0 0 ${width} ${height}" width="100%" role="img" aria-label="success rate with 95% interval per strategy">
    <g class="grid">${ticks.map((t) => `<line x1="${x(t)}" x2="${x(t)}" y1="0" y2="${height - 20}"/><text x="${x(t)}" y="${height - 6}" text-anchor="middle" class="muted">${pct(t, 1)}</text>`).join("")}</g>
    ${rows.map((r, i) => {
      const y = i * rowH + 16;
      return `<g data-tip="${esc(`${r.label}: ${pct(r.value, 2)} (95% interval ${pct(r.lo, 2)} to ${pct(r.hi, 2)})`)}">
        <text x="${left - 8}" y="${y + 4}" text-anchor="end">${esc(r.label)}</text>
        <line x1="${x(r.lo)}" x2="${x(r.hi)}" y1="${y}" y2="${y}" stroke="${r.color}" stroke-width="2"/>
        <line x1="${x(r.lo)}" x2="${x(r.lo)}" y1="${y - 5}" y2="${y + 5}" stroke="${r.color}" stroke-width="2"/>
        <line x1="${x(r.hi)}" x2="${x(r.hi)}" y1="${y - 5}" y2="${y + 5}" stroke="${r.color}" stroke-width="2"/>
        <circle cx="${x(r.value)}" cy="${y}" r="5" fill="${r.color}" stroke="var(--surface)" stroke-width="2"/>
        <text x="${width - right + 6}" y="${y + 4}">${pct(r.value, 2)}</text>
        <rect x="0" y="${y - 12}" width="${width}" height="24" fill="transparent"/></g>`;
    }).join("")}</svg>`;
}

// Stacked columns over time. series: ordered names; points: [{t, values:{name: n}}]
function stackedColumns(points, series, { width = 900, height = 200, label = (t) => t } = {}) {
  if (!points.length) return `<p class="small muted">nothing to show</p>`;
  const left = 40, bottom = 22, w = width - left - 10, h = height - bottom - 8;
  const max = Math.max(...points.map((p) => Object.values(p.values).reduce((a, b) => a + b, 0)), 1);
  const bw = Math.max(2, w / points.length - 2);
  const yTicks = [0, Math.round(max / 2), max];
  let out = `<g class="grid">${yTicks.map((t) => `<line x1="${left}" x2="${width - 10}" y1="${8 + h - (t / max) * h}" y2="${8 + h - (t / max) * h}"/><text x="${left - 4}" y="${12 + h - (t / max) * h}" text-anchor="end">${t}</text>`).join("")}</g>`;
  points.forEach((p, i) => {
    let y = 8 + h;
    const x = left + i * (w / points.length);
    series.forEach((s, si) => {
      const v = p.values[s] || 0;
      if (!v) return;
      const bh = (v / max) * h;
      y -= bh;
      out += `<rect x="${x}" y="${y}" width="${bw}" height="${Math.max(bh - 1, 1)}" fill="${SERIES[si % 8]}" data-tip="${esc(`${label(p.t)}\n${s}: ${v}`)}"/>`;
    });
  });
  const every = Math.ceil(points.length / 8);
  points.forEach((p, i) => { if (i % every === 0) out += `<text x="${left + i * (w / points.length)}" y="${height - 6}">${esc(label(p.t))}</text>`; });
  return `<svg viewBox="0 0 ${width} ${height}" width="100%" role="img" aria-label="events over time">${out}</svg>`;
}

// ---------- IPv4 helpers (to place an address in its zone) ----------
const ip2n = (ip) => ip.split(".").reduce((a, b) => a * 256 + +b, 0);
function zoneOf(ip) {
  if (!ip || ip.includes(":")) return "other";
  for (const z of App.zones) for (const c of z.cidrs) {
    const [net, bits] = c.split("/"), size = 2 ** (32 - +bits);
    if (Math.floor(ip2n(ip) / size) === Math.floor(ip2n(net) / size)) return z.name;
  }
  return "other";
}

// ---------- the network graph (Neo4j Browser style) ----------
// nodes: {id, label, zones[], ghost, ring (css color), fill, badges:[{color, n, tip}], tip, dim, info}
// edges: {source, target, cls ('observed'|'blocked'|'attack'|'cred'|'path'), label (shown on the arrow), width, tip}
// Circles are coloured by zone (zones.json order), laid out by a small force simulation; drag a circle,
// drag the background to pan, scroll to zoom, click a circle for its properties.
const EDGE_COLOR = { observed: "var(--axis)", blocked: "var(--critical)", attack: "var(--s2)", cred: "var(--s1)", path: "var(--critical)" };
const caption = (s) => trim(String(s).replace(/\.enterprise\.local$|\.local$/, ""), 11);
function graph(container, { nodes, edges = [], onSelect } = {}) {
  const R = 32, zoneNames = App.zones.map((z) => z.name), byId = new Map(nodes.map((n) => [String(n.id), n]));
  const zoneOfNode = (n) => ((n.zones || []).length === 1 ? n.zones[0] : null);
  const color = (n) => { const i = zoneNames.indexOf(zoneOfNode(n)); return i < 0 ? "var(--axis)" : SERIES[i % 8]; };
  // one arrow per (source, target, kind); parallel facts join into its label and tooltip
  const merged = new Map();
  for (const e of edges) {
    if (!byId.has(String(e.source)) || !byId.has(String(e.target))) continue;
    const key = `${e.source}|${e.target}|${e.cls || "observed"}`, m = merged.get(key);
    if (m) { if (e.label && !m.labels.includes(e.label)) m.labels.push(e.label); m.tips.push(e.tip || ""); m.width = Math.max(m.width, e.width || 1.5); if (e.first != null) m.first = Math.min(m.first ?? Infinity, e.first); }
    else merged.set(key, { key, s: String(e.source), t: String(e.target), cls: e.cls || "observed", dim: e.dim, labels: e.label ? [e.label] : [], tips: [e.tip || ""], width: e.width || 1.5, first: e.first ?? null });
  }
  const links = [...merged.values()], pairs = {};
  for (const l of links) (pairs[[l.s, l.t].sort().join("|")] ||= []).push(l);
  for (const list of Object.values(pairs)) list.forEach((l, i) => { l.bend = (i - (list.length - 1) / 2) * 34 * (l.s < l.t ? 1 : -1); });

  // layout: start each zone on its own spot of a ring, then let forces settle (deterministic, no randomness)
  const zonesHere = [...new Set(nodes.map(zoneOfNode).filter(Boolean))], centre = {}, pos = {};
  zonesHere.forEach((z, i) => { const a = (2 * Math.PI * i) / zonesHere.length; centre[z] = { x: 240 * Math.cos(a), y: 170 * Math.sin(a) }; });
  const home = (n) => centre[zoneOfNode(n)] || { x: 0, y: 0 };
  nodes.forEach((n, i) => { const h = home(n), a = i * 2.39996; pos[n.id] = { x: h.x + 40 * Math.cos(a) * Math.sqrt(i % 7 + 1), y: h.y + 40 * Math.sin(a) * Math.sqrt(i % 7 + 1) }; });
  const ITER = 300; // shortcut: O(n²) per step, fine for tens of machines; swap for Barnes-Hut past ~200
  for (let it = 0; it < ITER; it++) {
    const f = Object.fromEntries(nodes.map((n) => [n.id, { x: 0, y: 0 }])), cool = 25 * (1 - it / ITER) + 1;
    for (let i = 0; i < nodes.length; i++) for (let j = i + 1; j < nodes.length; j++) {
      const a = pos[nodes[i].id], b = pos[nodes[j].id], dx = a.x - b.x, dy = a.y - b.y, d2 = Math.max(dx * dx + dy * dy, 100), k = 9000 / d2, d = Math.sqrt(d2);
      f[nodes[i].id].x += (k * dx) / d; f[nodes[i].id].y += (k * dy) / d; f[nodes[j].id].x -= (k * dx) / d; f[nodes[j].id].y -= (k * dy) / d;
    }
    for (const l of links) {
      if (l.s === l.t) continue;
      const a = pos[l.s], b = pos[l.t], dx = b.x - a.x, dy = b.y - a.y, d = Math.max(Math.hypot(dx, dy), 1), k = (d - 220) * 0.03;
      f[l.s].x += (k * dx) / d; f[l.s].y += (k * dy) / d; f[l.t].x -= (k * dx) / d; f[l.t].y -= (k * dy) / d;
    }
    for (const n of nodes) {
      const h = home(n), p = pos[n.id];
      f[n.id].x += (h.x - p.x) * 0.06; f[n.id].y += (h.y - p.y) * 0.06;
      const m = Math.hypot(f[n.id].x, f[n.id].y), s = m > cool ? cool / m : 1;
      p.x += f[n.id].x * s; p.y += f[n.id].y * s;
    }
  }
  const xs = nodes.map((n) => pos[n.id].x), ys = nodes.map((n) => pos[n.id].y), pad = R + 40;
  const box = nodes.length ? [Math.min(...xs) - pad, Math.min(...ys) - pad, Math.max(...xs) - Math.min(...xs) + 2 * pad, Math.max(...ys) - Math.min(...ys) + 2 * pad] : [0, 0, 400, 200];

  const markers = Object.entries(EDGE_COLOR).map(([k, c]) => `<marker id="arrow-${k}" viewBox="0 0 10 10" refX="10" refY="5" markerWidth="6" markerHeight="6" orient="auto"><path d="M0,0 L10,5 L0,10 z" style="fill:${c}"/></marker>`).join("");
  const edgeSvg = links.map((l, i) => `<g class="edge ${l.cls}${l.dim ? " dim" : ""}" data-edge="${esc(l.key)}" data-tip="${esc(l.tips.filter(Boolean).join("\n"))}"><path id="e${i}" style="stroke-width:${l.width}" marker-end="url(#arrow-${l.cls})"/>
      <text class="elabel" text-anchor="middle" dy="-4">${esc(trim(l.labels.join(", "), 26))}</text></g>`).join("");
  const nodeSvg = nodes.map((n) => {
    const fill = n.fill || color(n), badges = (n.badges || []).map((b, i) => { const a = -Math.PI / 4 - i * 0.7, x = (R * Math.cos(a)).toFixed(1), y = (R * Math.sin(a)).toFixed(1);
      return `<g data-tip="${esc(b.tip)}"><circle class="badge" cx="${x}" cy="${y}" r="9" style="fill:${b.color}"/><text class="bnum" x="${x}" y="${(+y + 3.5).toFixed(1)}" text-anchor="middle">${b.n > 99 ? "99+" : esc(b.n)}</text></g>`; }).join("");
    return `<g class="node${n.ghost ? " ghost" : ""}${n.dim ? " dim" : ""}" data-node="${esc(n.id)}" data-tip="${esc(n.tip || n.label)}" tabindex="0" role="button" aria-label="${esc(n.label)}">
      ${n.ring ? `<circle r="${R + 6}" class="ring" style="stroke:${n.ring}"/>` : ""}<circle r="${R}" class="disc" style="fill:${fill}"/>
      <text class="cap${n.fill ? " ink" : ""}" text-anchor="middle" dy="4">${esc(caption(n.label))}</text>${n.sub ? `<text class="sub" text-anchor="middle" dy="${R + 16}">${esc(trim(n.sub, 30))}</text>` : ""}<g class="nb">${badges}</g></g>`;
  }).join("");
  const zl = zonesHere.map((z) => [z, SERIES[zoneNames.indexOf(z) % 8]]);
  if (nodes.some((n) => !zoneOfNode(n) || zoneNames.indexOf(zoneOfNode(n)) < 0)) zl.push(["router / several zones", "var(--axis)"]);
  container.innerHTML = `<div class="neo"><div class="canvas">${legend(zl.map(([z, c]) => [z, c]))}
      <svg viewBox="${box.join(" ")}" role="img" aria-label="network graph: ${nodes.length} machines, ${links.length} links"><defs>${markers}</defs><g class="vp"><g class="edges">${edgeSvg}</g><g class="nodes">${nodeSvg}</g></g></svg>
      <div class="hint small muted">Drag a circle to move it · drag the background to pan · scroll to zoom · <button class="small" data-fit>reset view</button></div></div>
    <aside class="detail card"><span class="muted small">Click a circle to see its properties.</span></aside></div>`;
  const svg = container.querySelector("svg"), vp = svg.querySelector(".vp"), view = { k: 1, x: 0, y: 0 };
  const gOf = Object.fromEntries([...svg.querySelectorAll(".node")].map((g) => [g.dataset.node, g]));
  const edgeEls = [...svg.querySelectorAll(".edge")];
  function draw() {
    vp.setAttribute("transform", `translate(${view.x},${view.y}) scale(${view.k})`);
    for (const n of nodes) gOf[n.id].setAttribute("transform", `translate(${pos[n.id].x.toFixed(1)},${pos[n.id].y.toFixed(1)})`);
    links.forEach((l, i) => {
      const a = pos[l.s], b = pos[l.t], path = edgeEls[i].firstElementChild, text = edgeEls[i].lastElementChild;
      if (l.s === l.t) { path.setAttribute("d", `M${a.x - 10},${a.y - R} C${a.x - 40},${a.y - R - 60} ${a.x + 40},${a.y - R - 60} ${a.x + 10},${a.y - R}`); text.setAttribute("x", a.x); text.setAttribute("y", a.y - R - 44); text.removeAttribute("transform"); return; }
      const dx = b.x - a.x, dy = b.y - a.y, d = Math.max(Math.hypot(dx, dy), 1), nx = -dy / d, ny = dx / d;
      const cx = (a.x + b.x) / 2 + nx * l.bend * 2, cy = (a.y + b.y) / 2 + ny * l.bend * 2;
      const u = (px, py, qx, qy, r) => { const m = Math.max(Math.hypot(qx - px, qy - py), 1); return [px + ((qx - px) * r) / m, py + ((qy - py) * r) / m]; };
      const [x1, y1] = u(a.x, a.y, cx, cy, R + 1), [x2, y2] = u(b.x, b.y, cx, cy, R + (gOf[l.t].querySelector(".ring") ? 8 : 2));
      path.setAttribute("d", `M${x1.toFixed(1)},${y1.toFixed(1)} Q${cx.toFixed(1)},${cy.toFixed(1)} ${x2.toFixed(1)},${y2.toFixed(1)}`);
      const mx = (a.x + 2 * cx + b.x) / 4, my = (a.y + 2 * cy + b.y) / 4;
      let ang = (Math.atan2(dy, dx) * 180) / Math.PI; if (ang > 90 || ang < -90) ang += 180; // keep labels upright
      text.setAttribute("x", mx.toFixed(1)); text.setAttribute("y", my.toFixed(1)); text.setAttribute("transform", `rotate(${ang.toFixed(1)} ${mx.toFixed(1)} ${my.toFixed(1)})`);
    });
  }
  draw();
  let current = null;
  const pick = (id) => {
    if (!gOf[id]) return;
    current = id;
    container.querySelectorAll(".node.sel").forEach((x) => x.classList.remove("sel"));
    gOf[id].classList.add("sel");
    const n = byId.get(id), zone = zoneOfNode(n) || (n.zones || []).join(", ") || "unknown zone";
    container.querySelector(".detail").innerHTML = `<div class="chip" style="background:${color(n)}">${esc(zone)}</div><h3>${esc(n.label)}</h3>${onSelect ? onSelect(n) : details(n.info || {})}`;
  };
  // pointer → graph coordinates (viewBox, then pan/zoom); jsdom has no getScreenCTM, so fall back to client coords
  const toGraph = (e) => {
    const m = svg.getScreenCTM?.(); let x = e.clientX, y = e.clientY;
    if (m) { const p = svg.createSVGPoint(); p.x = x; p.y = y; ({ x, y } = p.matrixTransform(m.inverse())); }
    return { x: (x - view.x) / view.k, y: (y - view.y) / view.k, sx: x, sy: y };
  };
  let drag = null;
  svg.addEventListener("pointerdown", (e) => {
    const g = e.target.closest(".node"), p = toGraph(e);
    drag = g ? { id: g.dataset.node, moved: false } : { pan: true, sx: p.sx - view.x, sy: p.sy - view.y };
    svg.setPointerCapture?.(e.pointerId);
  });
  svg.addEventListener("pointermove", (e) => {
    if (!drag) return;
    const p = toGraph(e);
    if (drag.pan) { view.x = p.sx - drag.sx; view.y = p.sy - drag.sy; } else { pos[drag.id].x = p.x; pos[drag.id].y = p.y; drag.moved = true; }
    draw();
  });
  svg.addEventListener("pointerup", () => { if (drag && drag.id && !drag.moved) pick(drag.id); drag = null; });
  svg.addEventListener("wheel", (e) => {
    e.preventDefault();
    const p = toGraph(e), k = Math.min(4, Math.max(0.3, view.k * (e.deltaY < 0 ? 1.15 : 1 / 1.15)));
    view.x = p.sx - p.x * k; view.y = p.sy - p.y * k; view.k = k; draw();
  }, { passive: false });
  container.querySelector("[data-fit]").onclick = () => { Object.assign(view, { k: 1, x: 0, y: 0 }); draw(); };
  container.querySelectorAll(".node").forEach((g) => {
    g.addEventListener("click", () => { if (!svg.setPointerCapture) pick(g.dataset.node); }); // jsdom/keyboardless fallback
    g.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); pick(g.dataset.node); } });
  });
  // a controller, so a page can show, hide and colour parts of one fixed layout (frames, a selected route)
  return { root: container.querySelector(".neo"), gOf, links, edgeOf: Object.fromEntries(links.map((l, i) => [l.key, edgeEls[i]])), pick, selected: () => current, colorOf: (id) => color(byId.get(id)) };
}
const trim = (s, n) => (s.length > n ? s.slice(0, n - 1) + "…" : s);
function details(obj) {
  return `<dl>${Object.entries(obj).filter(([, v]) => v != null && v !== "" && !(Array.isArray(v) && !v.length)).map(([k, v]) => `<dt>${esc(k)}</dt><dd>${Array.isArray(v) ? v.map(esc).join("<br>") : typeof v === "object" ? esc(JSON.stringify(v)) : esc(v)}</dd>`).join("")}</dl>`;
}

// ---------- navigation ----------
function go(page) {
  App.page = page;
  location.hash = page;
  renderNav();
  renderPage(true);
  $("#main").focus();
}
function renderNav() {
  let group = "";
  $("#nav").innerHTML = PAGES.map((p) => {
    const head = p.group !== group ? `<div class="group">${esc((group = p.group))}</div>` : "";
    return `${head}<button data-go="${p.id}" ${p.id === App.page ? 'aria-current="page"' : ""}><span>${p.num ? `<span class="num">${p.num}</span>` : ""}${esc(p.title)}</span><span class="dot ${App.ran?.[p.id] ? "ok" : ""}" aria-hidden="true"></span></button>`;
  }).join("");
}
async function renderPage(scrollTop) {
  const page = PAGES.find((p) => p.id === App.page) || PAGES[0];
  const main = $("#main"), y = scrollY;
  try {
    const stages = await view("stages");
    App.ran = Object.fromEntries(stages.stages.map((s) => [s.id, s.ran]));
    renderNav();
    await page.render(main);
  } catch (err) {
    main.innerHTML = `<div class="empty">Could not show this page: ${esc(err.message)}</div>`;
  }
  if (!scrollTop) scrollTo(0, y);
}
function pageHead(id) {
  const g = GUIDE[id];
  if (!g) return "";
  const n = PAGES.findIndex((p) => p.id === id), num = PAGES[n]?.num;
  const short = PAGES[n]?.title || g.title, mod = /^M\d+/.exec(g.title)?.[0];
  return `<h1>${num ? `<span class="num">${num}</span>` : ""}${esc(short)}${mod ? ` <span class="badge st-info" data-tip="NotLine pipeline module">${mod}</span>` : ""}</h1><p class="lead">${esc(g.does)}</p>
    <div class="flowstrip"><span><b>Adds</b> ${esc(g.adds)}</span><span><b>Why</b> ${esc(g.goal)}</span></div>
    ${g.files ? `<p class="dev small mono">${esc(g.files)}</p>` : ""}`;
}

async function init() {
  const reg = await api("/api/registry");
  App.reg = reg;
  if (!reg.datasets[App.ds]) App.ds = "lab";
  App.zones = reg.datasets[App.ds].zones;
  $("#dataset").innerHTML = Object.entries(reg.datasets).map(([id, d]) => `<option value="${esc(id)}" ${id === App.ds ? "selected" : ""}>${esc(d.title)}</option>`).join("");
  $("#dataset").addEventListener("change", (e) => {
    App.ds = e.target.value; localStorage.setItem("dataset", App.ds);
    App.zones = reg.datasets[App.ds].zones; App.cache = {};
    renderPage(true);
  });
  const dev = localStorage.getItem("devmode") === "1";
  $("#devmode").checked = dev;
  document.body.classList.toggle("devmode", dev);
  $("#devmode").addEventListener("change", (e) => {
    localStorage.setItem("devmode", e.target.checked ? "1" : "0");
    document.body.classList.toggle("devmode", e.target.checked);
    renderPage(false);
  });
  $("#stop").addEventListener("click", () => api("/api/stop", {}).then(poll));
  $("#consoletoggle").addEventListener("click", () => openConsole($("#console").classList.contains("collapsed")));
  App.page = PAGES.some((p) => p.id === location.hash.slice(1)) ? location.hash.slice(1) : "start";
  await poll();
  renderPage(true);
}
window.addEventListener("load", init);
