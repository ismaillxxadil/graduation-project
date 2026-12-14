// One render function per page. Every page reads top-down: what this is, the run controls, the picture,
// then the details (tables, raw data in developer mode). Helpers come from app.js.
"use strict";

// ---------- plain-language guide shown at the top of each page ----------
const GUIDE = {
  lab: { title: "The real network (lab)", does: "Starts 11 Docker containers wired like a small company: users' PCs, a web shop (web → app → database), a file server, IoT devices, two routers with a firewall, and two Zeek sensors that copy traffic.",
    adds: "The ground truth: what really exists. Only used to score the twin, never fed to it.", goal: "The twin must rebuild this picture by listening only. Comparing the two tells us how good it is.", files: "network/enterprise.clab.yml → containers; truth → control-panel/data/truth.json" },
  traffic: { title: "Network traffic", does: "Makes the lab's people and machines talk: web browsing, API calls, DNS lookups, file shares, SSH logins, IoT chatter, and some blocked attempts that the firewall must stop.",
    adds: "Real packets on the wire for the Zeek sensors to see, plus a ledger of what was sent (for scoring only).", goal: "A twin built from passive listening is only as good as the traffic it hears.", files: "traffic-generator/scenarios/*.yaml → traffic-generator/runs/<id>/ledger.jsonl" },
  m4: { title: "M4 Log ingestion", does: "Reads the Zeek logs of both sensors, checks every line and stores it as one normalised observation (who talked to whom, when, which protocol).",
    adds: "Clean, de-duplicated events with provenance. Bad lines are kept aside with a reason, never silently dropped.", goal: "Everything later is built from these facts, so they must be complete and traceable.", files: "network/probe*-logs/*.log → log-ingestion/data/notline.db" },
  m5: { title: "M5 Asset discovery", does: "Groups addresses into machines (assets), names them from DHCP/DNS/HTTP, finds the services they offer, the software versions they reveal and their OS from TCP fingerprints.",
    adds: "Assets with IPs, names, MACs, services, software and OS, each claim backed by evidence ids.", goal: "Turns 'IP 10.10.25.30 talked' into 'app1 runs Express on port 3000'.", files: "notline.db → asset-discovery/data/snapshot.json" },
  m6: { title: "M6 Twin graph", does: "Builds the graph G(t): one node per asset, one edge per real conversation, placed in network zones. Failed attempts become 'blocked' edges.",
    adds: "Topology: who can reach whom on which port, how often (flows per hour) and through which sensors.", goal: "This is the digital twin itself: the map attackers would walk.", files: "snapshot.json (+ vulnerability_evidence.json) → twin-graph/data/graph_snapshot.json (+ Neo4j)" },
  m7: { title: "M7 Vulnerability enrichment", does: "For every service with a known product and version, looks up known vulnerabilities (CVEs) in NVD and OSV and scores them with CVSS.",
    adds: "CVEs per service: 'verified' when the exact version was seen on the wire, 'possible' when only the product is known.", goal: "Says which doors are weak. A CVE alone is not an attack yet: it also needs a way in.", files: "graph_snapshot.json → vuln-enrichment/data/vulnerability_evidence.json" },
  m8: { title: "M8 Attack model", does: "Combines reachability (who can talk to whom) with CVEs and logins into attacker actions: 'from pc1, exploit nginx on frontend over port 80 and become a user there'.",
    adds: "Actions with preconditions, effects and an assumed success probability; and why other services give no action.", goal: "Answers 'what could an attacker actually do from where they start?'", files: "graph_snapshot.json → attack-model/data/attack_model.json (+ .worst_case.json)" },
  m9: { title: "M9 Monte Carlo simulation", does: "Plays the attack many thousands of times with four attacker styles (NotLine Algorithm 1): MaxProb (easiest step), Stealth (quietest), MaxPriv (most valuable machine), Random.",
    adds: "For each style: how often the target falls, with a 95% interval, which machines get compromised, and the choke points.", goal: "Turns 'possible' into 'how likely', with honest uncertainty.", files: "attack_model.json → monte-carlo/data/simulation.json" },
  m10: { title: "M10 Risk report", does: "Checks the twin is complete enough to trust (readiness C(t)), ranks the attack paths, scores risk per machine and tests what-if fixes by re-simulating.",
    adds: "The final answer: how exposed the target is, along which route, and which fix helps most.", goal: "This is what a security team acts on.", files: "simulation.json → risk-report/data/risk_report.json + .md" },
  evaluation: { title: "Evaluation against the real network", does: "Compares every twin claim with the ground truth: machines, names, OS, services, traffic, software versions, CVEs (against an inside-the-box audit) and attack steps.",
    adds: "Precision and recall for each layer.", goal: "Proves whether the twin is right, and where it is blind.", files: "all outputs + lab → documents/results/evaluation.json" },
  tests: { title: "Tests and job history", does: "Runs each module's unit tests and keeps the history of runs started from this panel.",
    adds: "Confidence that the code does what the documents say.", goal: "For developers: check nothing broke after a change.", files: "<module>/tests → control-panel/data/logs/<job>.log" },
};

const GLOSSARY = [
  ["Asset", "One machine the twin believes exists (a PC, server, router interface or phone)."],
  ["Edge", "A real conversation seen on the wire: source → target on a port."],
  ["Zone", "A part of the network behind the same firewall rules (users, DMZ, application, data, IoT)."],
  ["CVE", "A public ID for one known software flaw, for example CVE-2023-28531 in OpenSSH 9.0."],
  ["CVSS", "A 0–10 severity score for a CVE, plus a vector that says how it is used (over the network? login needed?)."],
  ["Verified / possible", "Verified: the exact vulnerable version was seen. Possible: only the product is known, so it may or may not apply."],
  ["Attack action", "One attacker step with a precondition (be on A, reach B:port) and an effect (control B)."],
  ["Monte Carlo", "Repeat a random experiment many times and count how often something happens."],
  ["Strategy", "How the simulated attacker chooses the next step: easiest, quietest, most valuable, or random."],
  ["Choke point", "A machine most successful attacks pass through. Protecting it blocks many routes at once."],
  ["Readiness C(t)", "An estimate of how much of the network the twin has discovered. Above τ = 0.95 the results can be trusted."],
  ["Observed / worst case", "Observed trusts only proven CVEs. Worst case also counts 'possible' ones, as a defender planning for the worst would."],
];

const REASONS = {
  "unknown_product": "the traffic never names the software (DNS, DHCP, SMB do not announce it)",
  "unknown_version": "the product is named but its version is hidden",
  "no_cpe_mapping": "no official product name (CPE) to look it up with",
  "no_qualifying_cve": "its CVEs cannot be used remotely without login or user action",
  "no_remote_cve": "its CVEs need local access",
  "requires_privileges": "its CVEs need an account first",
  "requires_user_interaction": "its CVEs need a victim to click something",
  "possible_only": "only 'possible' CVEs; counted in worst case",
  "unreachable": "no proven way to reach this port from an attacker position",
  "no_cve": "no known CVE for this version",
  "no_control_impact": "its CVEs leak or crash but do not give control",
  "unknown_vector": "the CVE has no CVSS vector to judge it",
};
const reason = (r) => { if (!r) return ""; const key = r.replace(/^unresolved:/, ""); return REASONS[key] ? `${r}: ${REASONS[key]}` : r; };

const LOGS = {
  conn: "every connection (who, whom, port, bytes)", dns: "name lookups", http: "web requests, server banners",
  ssl: "TLS handshakes (server names)", dhcp: "address leases, hostnames, MACs", smb_files: "file share access",
  smb_mapping: "share mounts", ntlm: "Windows logins", kerberos: "Kerberos logins", ssh: "SSH sessions and banners",
  software: "software and versions seen in banners", known_services: "ports that answered", weird: "protocol oddities",
  notice: "Zeek alerts", dce_rpc: "Windows RPC calls", syn_fp: "TCP SYN fingerprints (for OS detection)",
};
const STRATEGIES = {
  maxprob: "MaxProb: always takes the step most likely to succeed.", stealth: "Stealth: prefers busy, normal-looking links so it is not noticed.",
  maxpriv: "MaxPriv: heads for the most valuable machine it can reach.", random: "Random: picks any possible step; a baseline.",
};

// ---------- shared builders: one graph vocabulary for every stage ----------
function cveBadges(c = {}) {
  return SEV_ORDER.filter((s) => c[s]).slice(0, 3).map((s) => ({ color: SEV[s], n: c[s], tip: `${c[s]} ${s.toLowerCase()} CVEs` }));
}
function twinNodes(g, { cves = false } = {}) {
  return g.nodes.map((n) => ({
    id: n.id, label: n.label, zones: n.zones, ghost: n.ghost, badges: cves ? cveBadges(n.cves) : [],
    sub: [n.ips.join(", "), n.os].filter(Boolean).join(" · "),
    tip: `${n.label}${n.ghost ? " (ghost: seen only as a target, never speaking)" : ""}\n${n.services.length} services`,
    info: { name: n.label, "IP addresses": n.ips, hostnames: n.hostnames, OS: [n.os, n.os_flavor].filter(Boolean).join(" "),
      services: n.services, MACs: n.macs, "software ids (CPE)": n.cpe, state: n.lifecycle,
      "known vulnerabilities": Object.entries(n.cves || {}).map(([s, k]) => `${k} ${s}`) },
  }));
}
function twinEdges(g) {
  return g.edges.map((e) => e.kind === "blocked"
    ? { source: e.source, target: e.target, first: e.first_seen, cls: "blocked", label: `blocked :${e.port}`, tip: `BLOCKED: ${e.attempts} attempt(s) to port ${e.port} got no answer (firewall works)` }
    : { source: e.source, target: e.target, first: e.first_seen, cls: "observed", label: `${(e.protocol || e.transport || "").split(",")[0]} :${e.port}`, width: Math.min(4, 1 + Math.log10(1 + e.rate)),
        tip: `${e.port}/${e.transport} ${e.protocol || ""}: ${fmt(e.rate, 1)} flows/hour, seen by ${(e.probes || []).join(", ")}` });
}
function attackGraph(g, m) {
  const entry = new Set(m.scenario_ids.entry), target = new Set(m.scenario_ids.targets);
  const root = new Set(m.actions.filter((a) => a.kind === "exploit_local").map((a) => a.tid));
  const nodes = twinNodes(g).map((n) => ({ ...n, ring: entry.has(n.id) ? "var(--good)" : target.has(n.id) ? "var(--critical)" : null,
    dim: !(n.id in (m.reachable_ids || {})) && !entry.has(n.id) && !target.has(n.id),
    badges: root.has(n.id) ? [{ color: "var(--critical)", n: "R", tip: "a local exploit gives root here" }] : [] }));
  const dimmed = new Set(nodes.filter((n) => n.dim).map((n) => n.id));
  const edges = m.actions.filter((a) => a.kind !== "exploit_local").map((a) => ({ source: a.sid, target: a.tid, dim: dimmed.has(a.sid),
    cls: a.kind === "valid_account" ? "cred" : "attack", label: dimmed.has(a.sid) ? "" : a.kind === "valid_account" ? `login :${a.port}` : a.cves[0]?.cve || `:${a.port}`,
    tip: `${a.kind === "valid_account" ? "reuse a login" : a.kind === "exploit_client" ? "victim fetches from" : "exploit"} ${a.source} → ${a.target}:${a.port}, p = ${fmt(a.p)}${a.n_cves ? `, ${a.n_cves} CVEs, best ${a.cves[0].cve}` : ""} (reach: ${a.reach})` }));
  return { nodes, edges };
}
function withReachIds(m) { // m8 view gives reachable by name; graph needs ids
  const byName = Object.fromEntries(m.assets.map((a) => [a.label, a.asset_id]));
  m.reachable_ids = Object.fromEntries(Object.keys(m.reachable).map((k) => [byName[k] || k, 1]));
  return m;
}
const GRAPH_LEGEND = legend([["real conversation (thicker = more often)", "", "line"], ["blocked attempt", "", "dash"], ["ghost: only seen as a target", "var(--axis)"]]);
const ATTACK_LEGEND = legend([["attacker start", "var(--good)"], ["target", "var(--critical)"], ["exploit a CVE", "var(--s2)"], ["reuse a login", "var(--s1)"], ["R = root via local exploit", "var(--critical)"]]);

// ---------- shared page pieces ----------
const MODE_NAME = { observed: "Proven facts only", worst_case: "Worst case" };
const MODE_TIP = { observed: "Only CVEs whose exact version was seen on the wire.", worst_case: "Also CVEs that might apply (product seen, version unknown): what a cautious defender plans for." };
const modeName = (m) => MODE_NAME[m] || m;
const head = (title, lead = "") => `<h1>${esc(title)}</h1>${lead ? `<p class="lead">${lead}</p>` : ""}`;
const modeButtons = (modes, current, attr) => modes.length < 2 ? "" : `<div class="stepper" role="group" aria-label="view">${modes.map((k) => `<button ${attr}="${k}" aria-pressed="${k === current}" data-tip="${esc(MODE_TIP[k] || "")}">${esc(modeName(k))}</button>`).join("")}</div>`;
const callout = (level, html) => `<div class="callout st-${level}"><span class="icon" aria-label="${level}">${STATUS_ICON[level]}</span><div>${html}</div></div>`;
const when = (us) => us ? new Date(us / 1000).toISOString().replace("T", " ").slice(0, 19) : "–";

// ---------- Home ----------
const STAGES = [
  { title: "Listen", text: "Record who talks to whom on the network, without touching any machine.", pages: ["lab", "traffic", "m4"] },
  { title: "Map", text: "Group addresses into machines and draw the network as a graph: the digital twin.", pages: ["m5", "m6"] },
  { title: "Find weak spots", text: "Look up known flaws (CVEs) for the software seen, and turn them into attacker steps.", pages: ["m7", "m8"] },
  { title: "Simulate", text: "Play thousands of attacks on the twin, then rank the routes and the fixes.", pages: ["m9", "m10"] },
];
const NEXT = [
  ["insights", "Summary", "The answer on one screen: can the attacker reach the target, how, and what to fix first."],
  ["paths", "Attack paths", "Every route from the start to the target: which machines, which CVEs, and which ones the simulation tried."],
  ["coverage", "Found vs. real", "How much of the real network the twin found: machines, names, OS, services, software, CVEs."],
  ["graph", "Graph explorer", "Watch the twin being built node by node, then watch simulated attackers walk it."],
  ["findings", "Findings & checks", "Every automatic check in plain words, problems first."],
];
async function pageStart(main) {
  const r = await view("m10");
  const page = (id) => PAGES.find((p) => p.id === id);
  const stages = STAGES.map((s, i) => `<div class="stage"><h3><span class="num">${i + 1}</span>${esc(s.title)}</h3><p class="small muted">${esc(s.text)}</p>
    <div class="links">${s.pages.map((id) => `<button data-go="${id}" data-tip="${esc(GUIDE[id].does)}"><span>${esc(page(id).title)}</span>${App.ran?.[id] ? `<span class="ok" aria-label="has a result">✓</span>` : `<span class="muted" aria-label="not run yet">·</span>`}</button>`).join("")}</div></div>`).join("");
  const preset = (id, label) => `<button class="big ${id === "demo" || id === "dataset" ? "primary" : ""}" data-preset="${id}"><b>${esc(label)}</b><span>${esc(App.reg.presets[id].explain)}</span></button>`;
  const custom = Object.entries(App.reg.steps).filter(([, x]) => allowed(x)).map(([id, x]) => `<label class="check"><input type="checkbox" class="custom" value="${id}"> ${esc(x.title)}</label>`).join("");
  main.innerHTML = `${head("Cyber digital twin", `It listens to a company network, rebuilds it as a map, and answers one question:
    <b>if an attacker gets onto one PC, can they reach the most valuable machine, how, and which fix stops them?</b>`)}
  ${App.ds === "lab" ? `<div class="bigbuttons">${preset("demo", "▶ Quick demo")}${preset("standard", "▶ Full test with the lab")}</div>
  <p class="small muted">The full test needs the sudo password (box at the top). The quick demo re-uses logs already on disk.</p>`
    : `<div class="bigbuttons">${preset("dataset", "▶ Full run on " + App.reg.datasets[App.ds].title)}</div>
  <p class="small muted">Recorded traffic, read once by Zeek. The lab's results and Neo4j are not touched.</p>`}
  ${r.missing ? "" : `<h2>Latest answer</h2>${answerSummary(r.report)}`}
  <h2>Where to look next</h2><div class="cards">${NEXT.map(([id, t, d]) => `<button data-go="${id}"><b>${esc(t)} →</b><span class="small muted">${esc(d)}</span></button>`).join("")}</div>
  <h2>How it works, in four stages</h2><div class="stages">${stages}</div>
  ${more(`<div class="presets">${Object.entries(App.reg.presets).filter(([, p]) => allowed(p)).map(([id, p]) => `<div class="preset"><strong>${esc(p.title)}</strong><p class="small">${esc(p.explain)}</p><button data-preset="${id}">Run</button></div>`).join("")}</div>
    <h3>Custom run</h3><div class="settings">${custom}</div><button class="primary" id="runcustom">Run selected steps in order</button>`, "Other runs (NotLine-size, tests, custom)")}
  ${more(`<dl class="glossary">${GLOSSARY.map(([t, d]) => `<dt>${esc(t)}</dt><dd>${esc(d)}</dd>`).join("")}</dl>`, "Words used here")}`;
  $("#runcustom").onclick = () => {
    const ids = [...document.querySelectorAll(".custom:checked")].map((c) => c.value);
    if (ids.length) run(ids, "Custom run"); else alert("Pick at least one step.");
  };
}
// One line per mode: did the attacker reach the target?
function answerSummary(report) {
  return `<div class="answers">${report.modes.flatMap((m) => m.targets.map((t) => {
    const h = t.headline, hit = t.feasible && h.success_rate > 0, worst = m.mode !== "observed";
    return `<div class="answer ${hit ? "bad" : "good"}"><span class="icon" aria-label="${hit ? "reached" : "not reached"}">${hit ? "✗" : "✓"}</span><div>
      <div class="small muted">${worst ? "Worst case (also trusts unproven CVEs)" : "Proven facts only"}</div>
      <b>${hit ? `Attacker reaches ${esc(t.label)} in ${pct(h.success_rate)} of simulated attacks` : `Attacker never reached ${esc(t.label)}`}</b>
      <div class="small">${hit ? `95% sure it is between ${pct(h.ci95[0])} and ${pct(h.ci95[1])} (best style: ${esc(h.strategy)})` : t.feasible ? "a route exists on paper, but no simulated attack succeeded" : "there is no chain of attack steps to it"}</div></div></div>`;
  })).join("")}</div>`;
}

// ---------- Findings: every automatic check, grouped, problems first ----------
const FIND_GROUPS = [
  ["checks", "Consistency checks", "Do the modules agree with each other? A failure here means a number on another page may be wrong."],
  ["answer", "What the results say", "The main conclusions of the simulation, in plain words."],
  ["coverage", "How complete the twin is", "What the twin found, compared with what really exists."],
  ["weak", "Blind spots", "What the twin could not see, and what that hides."],
];
const LEVELS = ["bad", "warn", "good", "info"];
async function pageFindings(main) {
  const ins = await view("insights");
  const n = (l) => ins.filter((i) => i.level === l).length;
  const groups = FIND_GROUPS.map(([g, t, d]) => {
    const items = ins.filter((i) => i.group === g).sort((a, b) => LEVELS.indexOf(a.level) - LEVELS.indexOf(b.level));
    return items.length ? `<h2>${esc(t)}</h2><p class="small muted">${esc(d)}</p>${insightList(items)}` : "";
  }).join("");
  main.innerHTML = `${head("Findings & checks", "Everything the panel checks automatically after a run, written as one sentence each. Problems come first in every group.")}
    ${kpis([kpi("✗ problems", n("bad"), "", "A check failed or a result is dangerous"), kpi("! warnings", n("warn"), "", "Worth a look, not necessarily wrong"), kpi("✓ fine", n("good")), kpi("i notes", n("info"))])}
    ${groups || `<div class="empty">No findings yet: run the pipeline from Home.</div>`}`;
}

// ---------- Attack paths: every route the model allows, against what the simulation used ----------
const HOW = { exploit_remote: "exploit a flaw", valid_account: "log in with a stolen account", exploit_local: "local exploit to root", exploit_client: "plant a booby-trapped page the victim opens" };
async function pageAttackPaths(main) {
  const [p, g, m8, m9] = await Promise.all([view("paths"), view("m6"), view("m8"), view("m9")]);
  const title = "Attack paths";
  if (p.missing || g.missing || m8.missing) { main.innerHTML = head(title) + missing(p.missing ? p : g.missing ? g : m8); return; }
  const modes = Object.keys(p);
  App.pmode = modes.includes(App.pmode) ? App.pmode : modes.find((k) => Object.values(p[k].targets).some((t) => t.routes.length)) || modes[0];
  const P = p[App.pmode], M = withReachIds(m8[App.pmode]), S = m9.missing ? null : m9[App.pmode];
  const idOf = Object.fromEntries(M.assets.map((a) => [a.label, a.asset_id]));
  let off = 0; // route cards share one index with the map's route list
  const blocks = Object.entries(P.targets).map(([label, t]) => { const h = targetRoutes(label, t, S, off); off += Math.min(20, t.routes.length); return h; }).join("");
  main.innerHTML = `${head(title, `Every chain of attacker steps from <b>${esc(P.entry.join(", "))}</b> to the target that the attack model allows, the flaw (CVE) used on each step, and whether the Monte Carlo simulation actually tried it.`)}
    ${modeButtons(modes, App.pmode, "data-pmode")}
    ${P.unexplained.length ? callout("bad", `<b>${P.unexplained.length} simulated route(s) are not in this list.</b> The simulation and the attack model disagree: re-run steps 7 and 8 on the same snapshot.`) : ""}
    ${blocks}
    <h2>On the map</h2><p class="small muted">All routes are drawn in red. Press <b>Show on map</b> on a route to draw only that one. Green ring = start, red ring = target, amber ring = choke point.</p>
    ${legend([["start", "var(--good)"], ["target", "var(--critical)"], ["choke point", "var(--warning)"], ["route", "var(--critical)"], ["exploit a CVE", "var(--s2)"], ["reuse a login", "var(--s1)"]])}<div id="pgraph"></div>`;
  main.querySelectorAll("[data-pmode]").forEach((b) => (b.onclick = () => { App.pmode = b.dataset.pmode; pageAttackPaths(main); }));
  // one map for every target of this mode
  const chokes = new Set(Object.keys(P.targets).flatMap((t) => (S?.results || []).filter((r) => r.target === t).flatMap((r) => r.choke_points)).map((l) => idOf[l]));
  const base = attackGraph(g, M), routes = Object.values(P.targets).flatMap((t) => t.routes.slice(0, 20));
  const nodes = base.nodes.map((n) => ({ ...n, ring: n.ring || (chokes.has(n.id) ? "var(--warning)" : null) }));
  const edges = [...base.edges, ...routes.flatMap((r) => r.hops.map((h) => ({ source: h.sid, target: h.tid, cls: "path", width: 3.5, label: h.cves[0]?.cve || `login :${h.port}`,
    tip: `${h.source} → ${h.target}:${h.port} ${HOW[h.kind] || h.kind}, ${pct(h.p, 0)} chance` })))];
  const ctl = graph($("#pgraph"), { nodes, edges });
  main.querySelectorAll("[data-route]").forEach((b) => (b.onclick = () => {
    const on = b.getAttribute("aria-pressed") !== "true", keys = new Set(routes[+b.dataset.route].hops.map((h) => `${h.sid}|${h.tid}|path`));
    main.querySelectorAll("[data-route]").forEach((x) => { x.setAttribute("aria-pressed", "false"); x.closest(".route").classList.remove("sel"); });
    if (on) { b.setAttribute("aria-pressed", "true"); b.closest(".route").classList.add("sel"); }
    ctl.links.filter((l) => l.cls === "path").forEach((l) => ctl.edgeOf[l.key].classList.toggle("off", on && !keys.has(l.key)));
    if (on) $("#pgraph").scrollIntoView({ behavior: "smooth", block: "start" });
  }));
}
function targetRoutes(label, t, S, off) {
  const st = Object.entries(t.strategies);
  const used = Math.max(0, ...st.map(([, s]) => s.distinct || 0)), best = st.reduce((a, b) => (b[1].success_rate > a[1].success_rate ? b : a), st[0] || ["–", { success_rate: 0 }]);
  const chokes = [...new Set((S?.results || []).filter((r) => r.target === label).flatMap((r) => r.choke_points))];
  const verdict = (s) => !s.possible ? badge("i no route open to it", "st-info", "Every route has a step this style never picks (eq. 10: utility 0)")
    : s.distinct >= s.possible ? badge("✓ tried every route", "st-good") : s.distinct ? badge(`! tried ${s.distinct} of ${s.possible}`, "st-warn", "Rare routes may need more runs") : badge("✗ none reached", "st-bad");
  const cards = t.routes.map((r, k) => routeCard(r, k, k < 20 ? off + k : null, t.strategies)), shown = cards.slice(0, 20);
  return `<h2>Target: ${esc(label)}</h2>
    ${kpis([kpi("routes that exist", `${t.possible}${t.complete ? "" : "+"}`, t.complete ? `every chain up to ${t.lmax} steps` : "list cut at 5,000", "Counted from the attack model, independent of the simulation"),
      kpi("routes the simulation used", st.length ? `${used} of ${t.possible}` : "–", st.length ? "by at least one attacker style" : "no simulation yet"),
      kpi("target reached in", st.length ? pct(best[1].success_rate) : "–", st.length ? `best style: ${esc(best[0])}` : ""),
      kpi("choke points", chokes.length, esc(chokes.join(", ") || "none"), "Machines most successful attacks pass through")])}
    ${st.length ? `<div class="card"><h3>Does the Monte Carlo simulation know every route?</h3>
      <p class="small">It does not list routes: each run walks forward picking one step at random, weighted by the attacker style, and a failed step ends the run. A route counts as <b>used</b> when at least one successful run followed it. Comparing that with the full list above shows whether ${fmt(st[0][1].iterations)} runs were enough.</p>
      ${table([{ key: "s", label: "attacker style" }, { key: "possible", label: "routes it can take", num: true }, { key: "distinct", label: "routes it used", num: true }, { key: "v", label: "verdict", html: (r) => verdict(r) }, { key: "success_rate", label: "target reached", html: (r) => pct(r.success_rate, 2) }],
        st.map(([s, x]) => ({ s, ...x })))}
      <p class="small muted">A style cannot take a route if one of its steps scores zero for it: Stealth never takes a step with no normal traffic on that link. M9 keeps the share of only its 5 most common routes, so rarer ones show “–”.</p></div>` : ""}
    ${t.routes.length ? `<div class="routes">${shown.join("")}</div>${cards.length > 20 ? more(`<div class="routes">${cards.slice(20).join("")}</div>`, `${cards.length - 20} more routes (not drawn on the map)`) : ""}`
      : `<div class="empty">No chain of attacker steps reaches ${esc(label)} in this view${t.complete ? "" : " (up to the cut)"}.</div>`}`;
}
function routeCard(r, k, mapIdx, strategies) {
  const styles = Object.keys(strategies);
  const machines = [r.hops[0].source, ...r.hops.map((h) => h.target)];
  const step = (h) => `<div class="step ${h.kind}"><span class="how">${esc(HOW[h.kind] || h.kind)} · port ${esc(h.port)}</span>
    ${h.cves.length ? `<span>${h.cves.map((c) => `<a href="https://nvd.nist.gov/vuln/detail/${encodeURIComponent(c.cve)}" target="_blank" rel="noopener" data-tip="${esc(c.assumption ? `Unproven: ${c.assumption}` : "The vulnerable version was seen on the wire")}">${esc(c.cve)}${c.assumption ? "*" : ""}</a>`).join(" ")}${h.n_cves > h.cves.length ? ` <span class="muted small">+${h.n_cves - h.cves.length} more</span>` : ""}</span>` : ""}
    <span class="muted">${pct(h.p, 0)} chance it works</span></div>`;
  const flow = machines.map((m, k) => `<span class="m">${esc(m)}</span>${k < r.hops.length ? step(r.hops[k]) : ""}`).join("");
  const share = styles.map((s) => {
    const v = r.sampled[s], can = r.possible_for.includes(s), all = strategies[s].distinct >= strategies[s].possible;
    const tip = !can ? `${s} can never take this route` : v != null ? `${pct(v)} of ${s}'s successful attacks used this route` : all ? `${s} used it, but it is not among the 5 routes M9 counts` : `not among ${s}'s 5 most common routes; maybe never used`;
    return `<span data-tip="${esc(tip)}">${esc(s)} <b>${!can ? "never" : v != null ? pct(v, 1) : "–"}</b></span>`;
  }).join("");
  return `<div class="route"><div class="top"><b>Route ${k + 1}: ${r.hops.length} step${r.hops.length === 1 ? "" : "s"}</b>
    <span class="small" data-tip="Multiply the chance of every step: the odds an attacker who picks this route succeeds">${pct(r.p_product, 1)} chance all steps work</span>
    ${mapIdx == null ? "" : `<button class="small" data-route="${mapIdx}" aria-pressed="false">Show on map</button>`}</div>
    <div class="hops">${flow}</div><div class="shares small"><span class="muted">Share of successful simulated attacks:</span>${share}</div></div>`;
}

// ---------- The answer ----------
async function pageInsights(main) {
  const [ins, d, e] = await Promise.all([view("insights"), view("m10"), view("evaluation")]);
  if (d.missing) { main.innerHTML = head("Summary") + missing(d); return; }
  const r = d.report, c = r.readiness, name = (id) => d.names[id] || id;
  const withRoute = r.modes.find((m) => m.targets.some((t) => t.path_ranking.length));
  const route = withRoute?.targets.find((t) => t.path_ranking.length).path_ranking[0];
  const worstHit = (m) => Object.fromEntries(m.targets[0].heatmap.map((h) => [h.label, Math.max(...Object.values(h.compromised))]));
  const fixes = r.modes.map((m) => {
    const t = Object.keys(m.remediation.baseline || {})[0], best = [...(m.remediation.single || [])].sort((a, b) => ((b.reduction[t] || {}).aggregate_risk_cut || 0) - ((a.reduction[t] || {}).aggregate_risk_cut || 0))[0];
    return best ? `<li><b>${m.mode === "observed" ? "Proven facts" : "Worst case"}:</b> harden <b>${esc(best.harden.map(name).join(" + "))}</b> → expected damage ${cut(best.reduction[t].aggregate_risk_cut)}${best.reduction[t].success_rate_cut ? `, attacks reaching ${esc(name(t))} ${cut(best.reduction[t].success_rate_cut)}` : ""}</li>` : "";
  }).join("");
  const n = (l) => ins.filter((i) => i.level === l).length;
  main.innerHTML = `<h1>Summary</h1>
  <p class="lead">Attacker starts on <b>${esc(r.modes[0].entry.join(", "))}</b>. We simulated thousands of intrusions on the twin. Two views: <b>proven facts only</b>, and a <b>worst case</b> that also trusts CVEs we could not confirm.</p>
  <h2>1. Can the attacker reach the target?</h2>${answerSummary(r)}
  <h2>2. Which way would they go?</h2>
  ${route ? `<div class="card">${chain(route)}<p class="small">${pct(route.share)} of the successful attacks used this route. Hover a step for its details. * = the step relies on an unproven CVE${!e.paths ? "" : `; checking the real hosts, ${e.paths.filter((p) => p.cve_real === false).length} such step(s) turned out false`}.</p></div>` : `<p>No successful route in either view.</p>`}
  <p><button data-go="paths">See every possible route and the CVE on each step →</button></p>
  <h2>3. Which machines fall most often?</h2><div class="grid2">${r.modes.map((m) => `<div class="card"><h3>${m.mode === "observed" ? "Proven facts" : "Worst case"}</h3>
    ${bars(Object.entries(worstHit(m)).filter(([, p]) => p > 0).sort((a, b) => b[1] - a[1]).map(([k, p]) => ({ label: k, value: p, color: "var(--serious)", tip: `${k}: compromised in ${pct(p)} of runs (most aggressive attacker style)` })), { max: 1, format: (v) => pct(v, 0) })}</div>`).join("")}</div>
  <h2>4. What should we fix first?</h2><div class="card"><ul>${fixes || "<li>No what-if analysis in this run.</li>"}</ul><p class="small muted">Each fix is tested by removing the machine from the twin and simulating again.</p></div>
  <h2>5. Can we trust this map?</h2><div class="card"><b>Readiness C(t) = ${fmt(c.completeness, 3)}</b> ${c.status === "converged" ? badge("✓ trustworthy", "st-good") : badge("! " + c.status, "st-warn")}
    <div class="gauge" role="meter" aria-valuenow="${c.completeness}" aria-valuemin="0" aria-valuemax="1"><div class="fill" style="width:${100 * c.completeness}%"></div><div class="mark" style="left:${100 * c.tau}%" data-tip="τ = ${c.tau}: the trust threshold"></div></div>
    <p class="small">C(t) = machines found / machines estimated to exist = ${c.discovered} / ${c.estimated_total}. Above ${c.tau} means the twin has very likely seen every machine${e.missing ? "" : `; checked against the ${e.attacks ? "published host list" : "real lab"} it found ${e.nodes.detected} of ${e.nodes.truth}`}.</p></div>
  <p><button data-go="coverage">How complete is the twin? Found vs. real →</button></p>
  <h2>6. Automatic checks</h2>${n("bad") ? callout("bad", `<b>${n("bad")} problem${n("bad") === 1 ? "" : "s"} found.</b> ${esc(ins.find((i) => i.level === "bad").text)}`) : callout("good", "No check failed.")}
  <p><button data-go="findings">Read all ${ins.length} findings (${n("bad")} problems, ${n("warn")} warnings) →</button></p>
  ${more(notlineTable(e), "Compared with the NotLine paper")}
  <p><a href="/api/report.md${dsq()}" target="_blank">Open the written report</a></p>`;
}
// M10 cuts are 1 - after/before: negative means the fix made it worse
const cut = (c) => c < 0 ? `+${pct(-c)} (worse)` : `−${pct(c)}`;
function chain(p) {
  return `<div class="chain"><span class="hop">${esc(p.steps[0].source)}</span>${p.steps.map((s) => `<span class="arrow" data-tip="${esc(`${HOW[s.kind] || s.kind} on port ${s.port}${s.cve ? `, ${s.cve}` : ""}${s.cve_assumption ? ` (assumed: ${s.cve_assumption})` : ""}, p = ${s.p}`)}">→ ${esc(s.cve || HOW[s.kind] || s.kind)}${s.cve_assumption ? "*" : ""} →</span><span class="hop">${esc(s.target)}</span>`).join("")}</div>`;
}
function notlineTable(e) {
  const lab = !e.missing && !e.attacks; // a recorded dataset has no audit, traffic plan or purple-team check
  const rows = [
    ["Node coverage", "99.93% over 42 days", e.missing ? "–" : `${pct(e.nodes.coverage)} (${e.nodes.detected}/${e.nodes.truth} nodes)`],
    ["Traffic and edges", "not reported", !lab ? "–" : `${e.traffic.zeek_seen}/${e.traffic.zeek_expected} flows, ${e.edges.allowed_flows.hits}/${e.edges.allowed_flows.truth} edges, ${e.edges.blocked_attempts.hits}/${e.edges.blocked_attempts.truth} blocked`],
    ["OS", "family 100%, version 98%", e.missing ? "–" : `${e.os.family_correct_of_labelled}/${e.os.labelled} family, ${e.os.version_correct}/${e.os.version_labelled} version, ${e.os.assets - e.os.labelled} unknown`],
    ["CVEs", "\"1:1\" with OpenVAS", !lab ? "–" : `precision ${pct(e.cves.passive_vs_audit.precision)}, recall ${pct(e.cves.passive_vs_audit.recall)}`],
    ["Attack paths", "100% purple-team", !lab ? "–" : `${e.paths.filter((p) => p.reach_real).length}/${e.paths.length} hops reachable, ${e.paths.filter((p) => p.cve_real).length}/${e.paths.filter((p) => p.cve).length} CVEs real`],
    ["Encrypted traffic (TLS)", "85% TLS 1.3, 98% classification", "not tested"],
    ["Readiness", "converged after 5 days", !e.readiness ? "–" : `${fmt(e.readiness.completeness, 3)} after ${fmt(e.readiness.observed_days * 24 * 60, 0)} min`],
    ["Speed", "8,264 paths/s on 16 cores", !lab ? "–" : `${fmt(e.throughput.walks_per_second)} walks/s on ${e.throughput.cores} core`],
    ["Openness", "no code published", "full code and tests"],
    ["Honesty of output", "single numbers", "'assumed' labels, 95% intervals, observed and worst-case modes"],
  ];
  return table([{ key: 0, label: "Measure" }, { key: 1, label: "NotLine (paper)" }, { key: 2, label: "This project (latest evaluation)" }], rows);
}

// ---------- Found vs. real: each twin layer scored against the answer key ----------
function scoreRow({ q, found, truth, why = "", items = "" }) {
  const r = truth ? found / truth : null;
  const [cls, word] = r == null ? ["st-info", "i no answer key"] : r >= 0.9 ? ["st-good", "✓ complete"] : r >= 0.5 ? ["st-warn", "! partial"] : ["st-bad", "✗ large gap"];
  return `<div class="score"><div class="q">${esc(q)}</div>
    <div class="meter ${cls}" role="meter" aria-label="${esc(q)}" aria-valuenow="${r ?? 0}" aria-valuemin="0" aria-valuemax="1"><div style="width:${100 * (r || 0)}%"></div></div>
    <div class="n">${truth ? `<b>${fmt(found)}</b> of ${fmt(truth)}` : `<b>${fmt(found)}</b>`}</div>${badge(word, cls)}
    ${why ? `<div class="why small muted">${why}</div>` : ""}${items ? `<div class="items">${more(items, "Show the items")}</div>` : ""}</div>`;
}
const listOr = (xs, none = "none") => esc(xs.length ? xs.join(", ") : none);
async function pageCoverage(main) {
  const [e, g, v, p] = await Promise.all([view("evaluation"), view("m6"), view("m7"), view("paths")]);
  const title = "Found vs. real";
  if (e.missing) { main.innerHTML = head(title) + missing(e); return; }
  const lab = !e.attacks, yes = (b) => b == null ? "–" : b ? badge("✓ yes", "st-good") : badge("✗ no", "st-bad");
  const withCpe = g.missing ? [] : g.nodes.filter((n) => n.cpe.length), resolved = v.missing ? 0 : v.targets.filter((t) => t.status !== "unresolved").length;
  const routeRows = p.missing ? [] : Object.entries(p).flatMap(([mode, P]) => Object.entries(P.targets).filter(([, t]) => t.possible).map(([label, t]) => scoreRow({
    q: `Attack routes to ${label} the simulation used (${modeName(mode).toLowerCase()})`, found: Math.max(0, ...Object.values(t.strategies).map((s) => s.distinct || 0)), truth: t.possible,
    why: `The routes are counted from the attack model; the simulation never sees that list. Details on <button class="link" data-go="paths">Attack paths</button>.` })));
  const rows = lab ? [
    ["Machines", [scoreRow({ q: "Real machines found", found: e.nodes.detected, truth: e.nodes.truth,
        why: `Missed: ${listOr(e.nodes.missed)}. The twin keeps ${e.nodes.twin_internal_assets} entries for them: some machines show up once per address (${esc(Object.entries(e.nodes.assets_per_node || {}).map(([k, n]) => `${k}: ${n}`).join(", ") || "none")}), and ${e.nodes.twin_ghost_assets} are ghosts, seen only as a target.` }),
      scoreRow({ q: "Machines named correctly", found: e.hostnames.correct, truth: e.hostnames.nodes_with_a_name, why: "Of the real machines that have a name, how many the twin named right (from DHCP, DNS and HTTP).",
        items: table([{ key: "node", label: "machine" }, { key: "name", label: "twin says" }, { key: "correct", label: "right?", html: (r) => yes(r.correct) }], e.hostnames.items) }),
      scoreRow({ q: "Operating system family right", found: e.os.family_correct_of_labelled, truth: e.os.assets, why: `${e.os.assets - e.os.labelled} machines left unknown (the twin never guesses), ${e.os.misclassified || 0} wrong.`,
        items: table([{ key: "node", label: "machine" }, { key: "twin", label: "twin says" }, { key: "family", label: "family" }, { key: "version", label: "version" }], e.os.items) }),
      scoreRow({ q: "Operating system version right", found: e.os.version_correct, truth: e.os.assets, why: "A version needs a banner that names it; TCP fingerprints only give the family." })]],
    ["Services and software", [scoreRow({ q: "Listening services found", found: e.services.hits, truth: e.services.truth,
        why: `Passive listening only hears a port when someone uses it. All ${e.services.used_by_traffic.hits} of ${e.services.used_by_traffic.truth} services the traffic used were found, and ${e.services.extra.length} were invented (precision ${pct(e.services.precision, 0)}).`,
        items: table([{ key: 0, label: "machine" }, { key: 1, label: "port", num: true }, { key: 2, label: "protocol" }], e.services.missed) }),
      scoreRow({ q: "Software versions right", found: e.software.exact + e.software.prefix, truth: e.software.items.length,
        why: `${e.software.exact} exact, ${e.software.prefix} right but less precise, ${e.software.wrong} wrong, ${e.software.missing} never announced on the wire.`,
        items: table([{ key: "ip", label: "IP" }, { key: "port", label: "port", num: true }, { key: "truth", label: "really installed" }, { key: "twin", label: "twin says" }, { key: "version", label: "match" }], e.software.items) }),
      scoreRow({ q: "Machines whose software was identified (CPE)", found: new Set(e.software.items.filter((s) => s.version === "exact" || s.version === "prefix").map((s) => s.ip)).size, truth: new Set(e.software.items.map((s) => s.ip)).size,
        why: `A CPE is the official software ID used to look up CVEs. ${withCpe.length} twin machines carry one (${listOr(withCpe.map((n) => n.label))}); ${resolved} of ${v.missing ? 0 : v.targets.length} services could be looked up.` })]],
    ["Traffic", [scoreRow({ q: "Conversations drawn as edges", found: e.edges.allowed_flows.hits, truth: e.edges.allowed_flows.truth }),
      scoreRow({ q: "Blocked attempts recorded", found: e.edges.blocked_attempts.hits, truth: e.edges.blocked_attempts.truth, why: "The firewall stopped them; the twin keeps them as dashed red edges." }),
      scoreRow({ q: "Traffic the sensors saw", found: e.traffic.zeek_seen, truth: e.traffic.zeek_expected, why: `${e.traffic.leaks} packets got through the firewall that should not have.` })]],
    ["Vulnerabilities and attacks", [scoreRow({ q: "CVEs found, compared with an inside-the-box audit", found: e.cves.passive_vs_audit.hits, truth: e.cves.passive_vs_audit.truth,
        why: `None invented (precision ${pct(e.cves.passive_vs_audit.precision, 0)}). Where the version was seen on the wire the twin found ${pct(e.cves.on_services_with_a_seen_version.recall, 0)}; the rest sit on software that never announces its version.` }),
      scoreRow({ q: "Attack steps that are real on the hosts", found: e.paths.filter((x) => x.reach_real && x.cve_real !== false).length, truth: e.paths.length,
        why: "Each step of the top routes checked on the real lab: can the source reach the port, and is the CVE really there?",
        items: table([{ key: "mode", label: "view" }, { key: "step", label: "step" }, { key: "cve", label: "CVE" }, { key: "reach_real", label: "reachable?", html: (r) => yes(r.reach_real) }, { key: "cve_real", label: "CVE real?", html: (r) => yes(r.cve_real) }], e.paths) }),
      ...routeRows]],
  ] : [
    ["Machines", [scoreRow({ q: "Published hosts found", found: e.nodes.detected, truth: e.nodes.truth, why: `Missing: ${listOr(e.nodes.missing)}. Extra, not in the published list: ${listOr(e.nodes.extra)}.` }),
      scoreRow({ q: "Operating system family right", found: e.os.family_correct_of_labelled, truth: e.os.assets, why: `${e.os.assets - e.os.labelled} left unknown (never guessed).`,
        items: table([{ key: "ip", label: "IP" }, { key: "truth", label: "published" }, { key: "twin", label: "twin says" }, { key: "family", label: "family", html: (r) => yes(r.family) }, { key: "version", label: "version", html: (r) => yes(r.version) }], e.os.items) }),
      scoreRow({ q: "Operating system version right", found: e.os.version_correct, truth: e.os.assets })]],
    ["Recorded attacks", [scoreRow({ q: "Attacks whose traffic the twin saw", found: e.attacks.filter((a) => a.traffic_seen).length, truth: e.attacks.length,
        why: "Only Monday is downloaded, and Monday has no attacks: the other days' attacks are scored against Monday's map.",
        items: table([{ key: "day", label: "day" }, { key: "attack", label: "attack" }, { key: "to", label: "victim" }, { key: "traffic_seen", label: "seen", html: (r) => yes(r.traffic_seen) }, { key: "service_known", label: "service known", html: (r) => yes(r.service_known) }], e.attacks) }),
      scoreRow({ q: "Attacked services the twin knew", found: e.attacks.filter((a) => a.service_known).length, truth: e.attacks.length }),
      ...routeRows]],
    ["No answer key (the dataset publishes none)", [scoreRow({ q: "Listening services found", found: g.missing ? 0 : g.nodes.reduce((s, n) => s + n.services.length, 0), why: "The dataset lists hosts and attacks, not services." }),
      scoreRow({ q: "Services whose software was identified", found: resolved, why: `${resolved} of ${v.missing ? 0 : v.targets.length} services named their product and version, so only those can be looked up for CVEs.` }),
      scoreRow({ q: "Machines with a software ID (CPE)", found: withCpe.length, why: listOr(withCpe.map((n) => n.label)) })]],
  ];
  main.innerHTML = `${head(title, `How much of the real network the twin rebuilt, checked against the ${lab ? "lab's ground truth" : "dataset's published facts"}. No module reads this answer key; it is only used to score.`)}
    ${legend([["✓ complete: 90% or more", "var(--good)"], ["! partial: 50–90%", "var(--warning)"], ["✗ large gap: under 50%", "var(--critical)"], ["i nothing to compare with", "var(--accent)"]])}
    ${rows.map(([h, rs]) => `<h2>${esc(h)}</h2><div class="card scores">${rs.join("")}</div>`).join("")}
    ${more(notlineTable(e), "Compared with the NotLine paper")}`;
}

// ---------- Graph explorer: the twin built step by step, then simulated attacks on it ----------
const GX = { mode: null, strategy: "maxprob", walks: 12, seed: 1, speed: 1, i: 0, timer: null, hidden: new Set() };
const GX_LAYERS = [["observed", "Conversations"], ["blocked", "Blocked attempts"], ["attack", "Attacker options"], ["sub", "OS & services"], ["cves", "CVE badges"]];
const PHASES = ["Machines", "Conversations", "What runs there", "Weak spots", "Attacker options", "Simulated attacks", "Result"];
function chunks(xs, max = 12) { const n = Math.ceil(xs.length / max) || 1, out = []; for (let i = 0; i < xs.length; i += n) out.push(xs.slice(i, i + n)); return out; }
function gxFrames(g, links, M, S) {
  const F = [], label = Object.fromEntries(g.nodes.map((n) => [n.id, n.label]));
  const order = [...g.nodes].sort((a, b) => (a.first_seen ?? Infinity) - (b.first_seen ?? Infinity)), nodeIdx = Object.fromEntries(order.map((n, i) => [n.id, i]));
  const twin = links.filter((l) => l.cls === "observed" || l.cls === "blocked").sort((a, b) => (a.first ?? Infinity) - (b.first ?? Infinity)), edgeIdx = Object.fromEntries(twin.map((l, i) => [l.key, i]));
  const base = { nodes: 0, edges: 0, sub: false, cves: false, attack: false, held: null, now: null, heat: null };
  let k = 0;
  for (const c of chunks(order)) { k += c.length; F.push({ ...base, phase: 0, nodes: k, text: `The sensors hear ${c.length === 1 ? "a new machine" : `${c.length} new machines`}: ${c.map((n) => n.label).join(", ")}. First heard ${when(c[0].first_seen)}.` }); }
  k = 0;
  for (const c of chunks(twin)) { k += c.length; const l = c[0]; F.push({ ...base, phase: 1, nodes: order.length, edges: k, text: `${c.length} more conversation${c.length === 1 ? "" : "s"} become edges, e.g. ${label[l.s]} → ${label[l.t]} (${l.labels[0] || l.cls})${l.cls === "blocked" ? ", blocked by the firewall" : ""}. ${k} of ${twin.length} drawn.` }); }
  const all = { ...base, nodes: order.length, edges: twin.length };
  F.push({ ...all, phase: 2, sub: true, text: "Each machine now shows its operating system and how many services it offers, read from banners and TCP fingerprints (step 4)." });
  const vuln = g.nodes.filter((n) => Object.keys(n.cves || {}).length);
  F.push({ ...all, phase: 3, sub: true, cves: true, text: `Known flaws are looked up for the software seen (step 6): ${vuln.length} machine${vuln.length === 1 ? "" : "s"} carry CVEs. Badge colour = severity, number = how many.` });
  if (M) {
    const tgt = M.scenario_ids.targets[0], at = { ...all, sub: true, cves: true, attack: true };
    F.push({ ...at, phase: 4, text: `The attack model joins “who can reach whom” with CVEs and logins (step 7): ${M.actions.length} attacker steps. Green ring = start (${M.scenario.entry.join(", ")}), red ring = target (${label[tgt] || tgt}).` });
    const walks = replayWalks(M, tgt, GX.strategy, GX.walks, GX.seed, S?.parameters?.lmax || 32);
    const init = Object.fromEntries(Object.entries(M.initial).map(([x, l]) => [x, RANK[l]]));
    walks.forEach((w, wi) => {
      const pre = `Attack ${wi + 1} of ${walks.length} (${GX.strategy})`;
      F.push({ ...at, phase: 5, held: init, text: `${pre} starts: the attacker controls ${M.scenario.entry.join(", ")} as a normal user.${w.steps.length ? "" : " No step is open to this style, so it is stuck."}` });
      w.steps.forEach((s, si) => {
        const a = s.action, last = si === w.steps.length - 1;
        const end = !last ? "" : w.end === "reached" ? " The target is reached." : w.end === "failed" ? " The attack ends here." : w.end === "stuck" ? " No step left that this style would take." : " Step limit reached.";
        F.push({ ...at, phase: 5, held: s.held, now: { key: `${a.sid}|${a.tid}|${a.kind === "valid_account" ? "cred" : "attack"}`, node: a.tid, ok: s.ok },
          text: `${pre}, step ${si + 1}: out of ${s.options} open step${s.options === 1 ? "" : "s"} it picks “${HOW[a.kind] || a.kind}” ${a.source} → ${a.target}${a.port ? ` :${a.port}` : ""}${a.cves?.[0] ? ` (${a.cves[0].cve})` : ""}, ${pct(a.p, 0)} chance: ${s.ok ? "it works" : "it fails"}.${end}` });
      });
    });
    const r = S?.results.find((x) => x.strategy === GX.strategy && x.target === (label[tgt] || tgt));
    if (r) F.push({ ...at, phase: 6, heat: r.compromised, text: `The real simulation (step 8) ran ${fmt(r.iterations)} attacks with ${GX.strategy}: the target fell in ${pct(r.success_rate, 2)}. Red fill = how often each machine was taken. The replay above used ${walks.filter((w) => w.reached).length} of ${walks.length} successes; it only illustrates, these are the real numbers.` });
  }
  return { F, order: order.map((n) => n.id), edgeIdx, nodeIdx };
}
function gxApply(ctl, X, i) {
  const f = X.F[i], shown = new Set(X.order.slice(0, f.nodes));
  ctl.root.classList.toggle("show-sub", f.sub); ctl.root.classList.toggle("show-cves", f.cves); ctl.root.classList.toggle("show-rings", f.attack);
  for (const [id, el] of Object.entries(ctl.gOf)) {
    el.classList.toggle("off", !shown.has(id)); el.classList.toggle("now", f.now?.node === id);
    const d = el.querySelector(".disc"), cap = el.querySelector(".cap"), lbl = el.getAttribute("aria-label");
    d.dataset.fill ??= d.style.fill;
    const h = f.held?.[id] || 0, p = f.heat?.[lbl];
    d.style.fill = h >= 2 ? "var(--critical)" : h === 1 ? "var(--serious)" : p ? `rgba(220,60,61,${(0.15 + 0.6 * p).toFixed(2)})` : f.heat ? "var(--line)" : d.dataset.fill;
    cap.classList.toggle("ink", !!f.heat && !h);
  }
  for (const l of ctl.links) {
    const el = ctl.edgeOf[l.key], twin = l.key in X.edgeIdx;
    el.classList.toggle("off", !(shown.has(l.s) && shown.has(l.t) && (twin ? X.edgeIdx[l.key] < f.edges : f.attack)));
    el.classList.toggle("now", f.now?.key === l.key && f.now.ok); el.classList.toggle("fail", f.now?.key === l.key && !f.now.ok);
  }
  const phase = $("#gxphases");
  phase.querySelectorAll("button").forEach((b) => (+b.dataset.phase === f.phase ? b.setAttribute("aria-current", "step") : b.removeAttribute("aria-current")));
  $("#gxtext").innerHTML = `<b>${esc(PHASES[f.phase])}.</b> ${esc(f.text)}`;
  $("#gxpos").textContent = `${i + 1} / ${X.F.length}`;
  $("#gxrange").value = i;
  if (ctl.selected()) ctl.pick(ctl.selected());
}
async function pageGraph(main) {
  clearInterval(GX.timer); GX.timer = null;
  const [g, m8, m9] = await Promise.all([view("m6"), view("m8"), view("m9")]);
  const title = "Graph explorer";
  if (g.missing) { main.innerHTML = head(title) + missing(g); return; }
  const modes = m8.missing ? [] : Object.keys(m8);
  GX.mode = modes.includes(GX.mode) ? GX.mode : modes.find((k) => Object.values(m8[k].feasible).some(Boolean)) || modes[0];
  const M = GX.mode ? withReachIds(m8[GX.mode]) : null, S = m9.missing || !GX.mode ? null : m9[GX.mode];
  const styles = S ? [...new Set(S.results.map((r) => r.strategy))] : Object.keys(STRATEGIES);
  if (!styles.includes(GX.strategy)) GX.strategy = styles[0];
  const entry = new Set(M?.scenario_ids.entry || []), target = new Set(M?.scenario_ids.targets || []);
  const nodes = twinNodes(g, { cves: true }).map((n, i) => {
    const raw = g.nodes[i];
    return { ...n, sub: [raw.os, `${raw.services.length} service${raw.services.length === 1 ? "" : "s"}`].filter(Boolean).join(" · "), ring: entry.has(n.id) ? "var(--good)" : target.has(n.id) ? "var(--critical)" : null };
  });
  const edges = [...twinEdges(g), ...(M ? attackGraph(g, M).edges.map((e) => ({ ...e, dim: false })) : [])];
  main.innerHTML = `${head(title, "The same network at every stage: watch the twin being built node by node, then watch simulated attackers walk it. Press play, drag the slider, or click a phase. Click any machine for what is known about it at that moment.")}
    <div class="player card">
      <div class="row"><button id="gxfirst" aria-label="first frame">|◀</button><button id="gxprev" aria-label="previous frame">◀</button><button id="gxplay" class="primary" aria-label="play">▶ Play</button><button id="gxnext" aria-label="next frame">▶</button><button id="gxlast" aria-label="last frame">▶|</button>
        <input type="range" id="gxrange" min="0" value="0" aria-label="frame"><span id="gxpos" class="small mono"></span>
        <label class="small">speed <select id="gxspeed">${[0.5, 1, 2, 4].map((s) => `<option value="${s}" ${s === GX.speed ? "selected" : ""}>${s}×</option>`).join("")}</select></label>
        <input id="gxsearch" list="gxnames" placeholder="find a machine…" aria-label="find a machine"><datalist id="gxnames">${g.nodes.map((n) => `<option value="${esc(n.label)}">`).join("")}</datalist></div>
      <div class="phases" id="gxphases"></div>
      <div class="frametext" id="gxtext" aria-live="polite"></div>
      <div class="row layers"><span class="small muted">Show:</span>${GX_LAYERS.map(([k, t]) => `<label class="small"><input type="checkbox" data-layer="${k}" ${GX.hidden.has(k) ? "" : "checked"}> ${t}</label>`).join("")}</div>
      ${M ? `<details><summary>Simulation settings</summary><div class="settings">
        ${modes.length > 1 ? `<label>View<select id="gxmode">${modes.map((k) => `<option value="${k}" ${k === GX.mode ? "selected" : ""}>${esc(modeName(k))}</option>`).join("")}</select><span class="help">${esc(MODE_TIP[GX.mode])}</span></label>` : ""}
        <label>Attacker style<select id="gxstyle">${styles.map((s) => `<option ${s === GX.strategy ? "selected" : ""}>${esc(s)}</option>`).join("")}</select><span class="help">${esc(STRATEGIES[GX.strategy] || "")}</span></label>
        <label>Attacks to replay<input id="gxwalks" type="number" min="1" max="200" value="${GX.walks}"><span class="help">Each one is shown step by step.</span></label>
        <label>Seed<input id="gxseed" type="number" min="0" value="${GX.seed}"><span class="help">Same seed, same replay.</span></label></div>
        <button id="gxreplay" class="primary">Replay with these settings</button>
        <p class="small muted">The replay follows the simulation's rules (NotLine Algorithm 1) with its own dice, so single attacks differ from step 8's; the last frame shows step 8's real numbers.</p></details>` : `<p class="small muted">Run steps 7–8 to add the attacker frames.</p>`}
    </div>
    ${legend([["start", "var(--good)"], ["target", "var(--critical)"], ["attacker is a user here", "var(--serious)"], ["attacker is root here", "var(--critical)"], ["exploit a CVE", "var(--s2)"], ["reuse a login", "var(--s1)"], ["step that works", "var(--good)"], ["step that fails", "var(--critical)"]])}
    <div id="gxgraph"></div>`;
  let X;
  const ctl = graph($("#gxgraph"), { nodes, edges, onSelect: (n) => gxDetail(n, g, M, S, X.F[GX.i], X) });
  ctl.root.classList.add("gx");
  GX_LAYERS.forEach(([k]) => ctl.root.classList.toggle("hide-" + k, GX.hidden.has(k)));
  X = gxFrames(g, ctl.links, M, S);
  const counts = PHASES.map((_, p) => X.F.filter((f) => f.phase === p).length);
  $("#gxphases").innerHTML = PHASES.map((t, p) => counts[p] ? `<button data-phase="${p}" style="flex-grow:${Math.max(counts[p], 2)}" data-tip="${esc(`${t}: ${counts[p]} frame${counts[p] === 1 ? "" : "s"}`)}">${esc(t)}</button>` : "").join("");
  const range = $("#gxrange"); range.max = X.F.length - 1;
  GX.i = Math.min(GX.i, X.F.length - 1);
  const show = (i) => { GX.i = Math.max(0, Math.min(X.F.length - 1, i)); gxApply(ctl, X, GX.i); };
  const stop = () => { clearInterval(GX.timer); GX.timer = null; $("#gxplay").textContent = "▶ Play"; $("#gxplay").setAttribute("aria-label", "play"); };
  const play = () => {
    if (GX.timer) return stop();
    if (GX.i >= X.F.length - 1) show(0);
    $("#gxplay").textContent = "⏸ Pause"; $("#gxplay").setAttribute("aria-label", "pause");
    GX.timer = setInterval(() => { if (App.page !== "graph" || !document.body.contains(range)) return stop(); if (GX.i >= X.F.length - 1) return stop(); show(GX.i + 1); }, 1100 / GX.speed);
  };
  $("#gxfirst").onclick = () => { stop(); show(0); }; $("#gxlast").onclick = () => { stop(); show(X.F.length - 1); };
  $("#gxprev").onclick = () => { stop(); show(GX.i - 1); }; $("#gxnext").onclick = () => { stop(); show(GX.i + 1); };
  $("#gxplay").onclick = play;
  range.oninput = () => { stop(); show(+range.value); };
  $("#gxspeed").onchange = (e) => { GX.speed = +e.target.value; if (GX.timer) { stop(); play(); } };
  $("#gxphases").onclick = (e) => { const b = e.target.closest("[data-phase]"); if (b) { stop(); show(X.F.findIndex((f) => f.phase === +b.dataset.phase)); } };
  $("#gxsearch").onchange = (e) => { const n = g.nodes.find((x) => x.label.toLowerCase() === e.target.value.trim().toLowerCase()); if (n) ctl.pick(n.id); };
  main.querySelectorAll("[data-layer]").forEach((c) => (c.onchange = () => { GX.hidden[c.checked ? "delete" : "add"](c.dataset.layer); ctl.root.classList.toggle("hide-" + c.dataset.layer, !c.checked); }));
  if (M) {
    $("#gxreplay").onclick = () => {
      GX.mode = $("#gxmode")?.value || GX.mode; GX.strategy = $("#gxstyle").value;
      GX.walks = Math.max(1, Math.min(200, +$("#gxwalks").value || 1)); GX.seed = Math.max(0, +$("#gxseed").value || 0);
      GX.jump = 5; pageGraph(main);
    };
  }
  if (!GX.keys) {
    GX.keys = true;
    document.addEventListener("keydown", (e) => {
      if (App.page !== "graph" || e.target.closest("input, select, textarea, button")) return;
      const ids = { " ": "gxplay", ArrowRight: "gxnext", ArrowLeft: "gxprev", Home: "gxfirst", End: "gxlast" };
      if (ids[e.key] && $("#" + ids[e.key])) { e.preventDefault(); $("#" + ids[e.key]).click(); }
    });
  }
  if (GX.jump != null) { const k = X.F.findIndex((f) => f.phase === GX.jump); GX.jump = null; if (k >= 0) GX.i = k; }
  show(GX.i);
}
function gxDetail(n, g, M, S, f, X) {
  const raw = g.nodes.find((x) => x.id === n.id), seen = X.nodeIdx[n.id] < f.nodes, lvl = ["none", "user", "root"][f.held?.[n.id] || 0];
  const comp = S?.results.find((r) => r.strategy === GX.strategy && r.compromised[n.label] != null)?.compromised[n.label];
  const step = (a, other) => `<li>${esc(HOW[a.kind] || a.kind)} ${other} :${esc(a.port)} · ${pct(a.p, 0)}${a.cves?.[0] ? ` · ${esc(a.cves[0].cve)}` : ""}</li>`;
  const out = M ? M.actions.filter((a) => a.sid === n.id && a.tid !== n.id) : [], into = M ? M.actions.filter((a) => a.tid === n.id && a.sid !== n.id) : [];
  return `<p class="small">${seen ? `On the map since ${esc(when(raw.first_seen))}.` : `<b>Not on the map yet</b> at this frame: first heard ${esc(when(raw.first_seen))}.`}</p>
    ${f.held ? `<p>Attacker's access here now: <b>${lvl}</b></p>` : ""}${comp != null ? `<p>Taken in <b>${pct(comp, 1)}</b> of ${esc(GX.strategy)} attacks (step 8).</p>` : ""}
    ${details(n.info)}
    ${out.length ? `<h3>Attacker steps from here</h3><ul class="small">${out.map((a) => step(a, `→ ${esc(a.target)}`)).join("")}</ul>` : ""}
    ${into.length ? `<h3>Attacker steps into here</h3><ul class="small">${into.map((a) => step(a, `from ${esc(a.source)}`)).join("")}</ul>` : ""}`;
}

// ---------- Lab ----------
async function pageLab(main) {
  const l = await view("lab", true);
  if (l.recorded) return pageRecorded(main, l);
  const lines = App.jobLines || [], pass = lines.filter((x) => /\bPASS\b/.test(x)).length, fail = lines.filter((x) => /\bFAIL\b/.test(x)).length;
  main.innerHTML = `${pageHead("lab")}
    ${stepCard("lab_start")}${stepCard("lab_verify")}${stepCard("truth")}${stepCard("lab_stop")}
    ${kpis([kpi("containers running", l.containers.length), kpi("real machines (truth)", l.nodes.length, l.truth_file ? esc(l.truth_file) : "no truth file yet"),
      pass + fail ? kpi("last verify", `${pass} ✓ / ${fail} ✗`, "PASS / FAIL lines in the live log") : ""])}
    <h2>How the real network looks</h2><p class="muted small">One column per zone. Routers sit in several zones and connect them. Click a machine.</p><div id="labgraph"></div>
    ${more(`<h2>Containers</h2>${l.containers.length ? table([{ key: "name", label: "name" }, { key: "status", label: "status" }, { key: "image", label: "image" }], l.containers, { filter: true }) : `<div class="empty">No containers running. Type the sudo password at the top and press "Run" on Start the lab.</div>`}
    ${l.nodes.length ? `<h2>Ground truth</h2>${table([{ key: "label", label: "machine" }, { key: "zones", label: "zones" }, { key: "ips", label: "IPs" }, { key: "os", label: "OS" }, { key: "ports", label: "listening" }, { key: "names", label: "names" }], l.nodes.map((n) => ({ ...n, zones: n.zones.join(", "), ips: n.ips.join(", "), ports: n.ports.join(", "), names: n.names.join(", ") })), { filter: true })}` : ""}`, "Containers and ground-truth table")}
    ${raw(l)}`;
  if (l.nodes.length) graph($("#labgraph"), { nodes: l.nodes.map((n) => ({ id: n.id, label: n.label, zones: n.zones, sub: n.ips.join(", "), info: { ...n, ports: n.ports, names: n.names } })) });
  else $("#labgraph").innerHTML = `<div class="empty">No ground truth yet: run "Record ground truth" above (needs the lab).</div>`;
}

// A recorded dataset: no containers, the answer key comes from the dataset's authors.
function pageRecorded(main, l) {
  main.innerHTML = `<h1><span class="num">1</span>Recorded network</h1>
    <p class="lead">${esc(App.reg.datasets[App.ds].title)}. The traffic was captured by its authors; the twin only reads it.
    The host list below is their published answer key: no module reads it, it is only used to score the twin.</p>
    <p class="small muted mono">${esc(l.recorded.source || "")}</p>
    ${stepCard("zeek")}
    ${kpis([kpi("hosts (published)", l.nodes.length), kpi("recorded attacks", l.recorded.attacks.length)])}
    <h2>How the network looks (published)</h2><div id="labgraph"></div>
    <h2>Recorded attacks</h2>${table([{ key: "day", label: "day" }, { key: "name", label: "attack" }, { key: "from", label: "from" }, { key: "to", label: "to" }, { key: "ports", label: "ports" }],
      l.recorded.attacks.map((a) => ({ ...a, to: a.to.join(", "), ports: (a.ports || []).join(", ") })), { filter: true })}
    ${raw(l)}`;
  graph($("#labgraph"), { nodes: l.nodes.map((n) => ({ id: n.id, label: n.label, zones: n.zones, sub: n.id, info: n })) });
}

// ---------- Traffic ----------
async function pageTraffic(main) {
  App.run = App.run || "";
  const t = await view("traffic", false, App.run ? `?run=${encodeURIComponent(App.run)}` : "");
  if (t.missing) { main.innerHTML = pageHead("traffic") + stepCard("traffic") + missing(t); return; }
  const c = t.check, info = t.info, acts = c ? Object.entries(c.by_activity) : [];
  main.innerHTML = `${pageHead("traffic")}${stepCard("traffic")}
    <label>Run <select id="runsel">${t.runs.map((r) => `<option ${r === t.run ? "selected" : ""}>${esc(r)}</option>`).join("")}</select></label>
    ${kpis([kpi("actions", info.planned_actions ?? t.ledger.length), kpi("as expected", c ? `${c.actions - c.misses.length}/${c.actions}` : "–", "allowed ones worked, blocked ones were blocked"),
      kpi("blocked by firewall", info.results?.blocked ?? 0), kpi("scenario", esc(info.scenario || "?"), `seed ${info.seed}`), kpi("duration", `${fmt((info.duration_s || 0) / 60, 1)} min`)])}
    <h2>Per activity: did the sensors see it?</h2>${legend([["seen by the sensor(s) that should see it", "var(--good)"], ["missed", "var(--critical)"]])}
    ${c ? bars(acts.map(([a, x]) => {
      const exp = Object.keys(x).filter((k) => k.endsWith("_expected")).reduce((s, k) => s + x[k], 0), seen = Object.keys(x).filter((k) => k.endsWith("_seen")).reduce((s, k) => s + x[k], 0);
      return { label: a, segs: [{ value: seen, color: "var(--good)", tip: `${a}: ${seen} sightings` }, { value: exp - seen, color: "var(--critical)", tip: `${a}: ${exp - seen} missed` }], n: `${seen}/${exp}` };
    }), { total: (r) => r.n }) : `<p class="muted">No check.json for this run (enable "check" in the traffic settings).</p>`}
    ${more(`<h2>Timeline</h2>${timeline(t.ledger)}
    <h2>Ledger</h2>${table([{ key: "t", label: "t (s)", num: true }, { key: "activity", label: "activity" }, { key: "src", label: "from" }, { key: "dst", label: "to" }, { key: "port", label: "port", num: true }, { key: "expected", label: "expected" }, { key: "result", label: "result" }, { key: "ok", label: "ok", html: (r) => r.ok ? badge("yes", "st-good") : badge("no", "st-bad") }], t.ledger, { filter: true })}`, "Timeline and full ledger")}
    ${raw({ info, check: c })}`;
  $("#runsel").onchange = (e) => { App.run = e.target.value; renderPage(false); };
}
function timeline(rows) {
  if (!rows.length) return "";
  const acts = [...new Set(rows.map((r) => r.activity))], W = 900, L = 120, rowH = 18, H = acts.length * rowH + 24, max = Math.max(...rows.map((r) => r.t), 1);
  const x = (t) => L + (t / max) * (W - L - 10);
  return `<div class="card"><svg viewBox="0 0 ${W} ${H}" width="100%" role="img" aria-label="traffic actions over time">
    ${acts.map((a, i) => `<text x="${L - 6}" y="${i * rowH + 14}" text-anchor="end">${esc(a)}</text><line x1="${L}" x2="${W - 10}" y1="${i * rowH + 10}" y2="${i * rowH + 10}" class="gridline" stroke="var(--line)"/>`).join("")}
    ${rows.map((r) => `<circle cx="${x(r.t)}" cy="${acts.indexOf(r.activity) * rowH + 10}" r="4" fill="${r.ok === false ? "var(--critical)" : r.expected === "blocked" ? "var(--warning)" : SERIES[acts.indexOf(r.activity) % 8]}" data-tip="${esc(`t=${r.t}s ${r.activity}: ${r.src} → ${r.dst}:${r.port} ${r.result}`)}"/>`).join("")}
    <text x="${L}" y="${H - 4}">0 s</text><text x="${W - 10}" y="${H - 4}" text-anchor="end">${fmt(max, 0)} s</text></svg>
    ${legend([["blocked on purpose", "var(--warning)"], ["not as expected", "var(--critical)"]])}</div>`;
}

// ---------- M4 ----------
async function pageM4(main) {
  const d = await view("m4");
  const head = pageHead("m4") + stepCard("m4", { fromHere: true });
  if (d.missing) { main.innerHTML = head + missing(d); return; }
  const rejected = d.rejected.reduce((a, [, n]) => a + n, 0), logs = d.by_log.map(([k]) => k);
  const minutes = {};
  for (const [t, log, n] of d.per_minute) (minutes[t] = minutes[t] || { t, values: {} }).values[log] = n;
  main.innerHTML = `${head}${kpis([kpi("events stored", fmt(d.total)), kpi("lines rejected", fmt(rejected), rejected ? d.rejected.map(([c, n]) => `${esc(c)}: ${n}`).join(", ") : "none", "Kept aside with a reason, never silently dropped"),
      kpi("log types", d.by_log.length), kpi("sensors", d.by_probe.length, d.by_probe.map(([p, n]) => `${esc(p)}: ${fmt(n)}`).join(", ")), kpi("time span", `${esc((d.span[0] || "").slice(11, 19))}–${esc((d.span[1] || "").slice(11, 19))}`, esc((d.span[0] || "").slice(0, 10)))])}
    <div class="grid2"><div class="card"><h3>What kind of events</h3>${bars(d.by_log.map(([k, n], i) => ({ label: k, value: n, color: SERIES[i % 8], tip: `${k}: ${fmt(n)} events (${LOGS[k] || "Zeek log"})` })))}</div>
    <div class="card"><h3>Most talkative addresses</h3>${bars(d.ips.slice(0, 15).map(([ip, n]) => ({ label: ip, value: n, tip: `${ip} (${zoneOf(ip)}): ${fmt(n)} events` })))}</div></div>
    ${more(`<div class="card"><h3>Events per minute</h3>${legend(logs.map((l, i) => [l, SERIES[i % 8]]))}${stackedColumns(Object.values(minutes).sort((a, b) => a.t - b.t), logs, { label: (t) => new Date(t * 1000).toISOString().slice(11, 16) })}</div>
    <div class="card"><h3>What each log type tells us</h3><dl class="glossary">${logs.map((l) => `<dt>${esc(l)}</dt><dd>${esc(LOGS[l] || "Zeek log")}</dd>`).join("")}</dl></div>
    ${d.flags.length ? `<div class="card"><h3>Quality flags</h3><p class="small muted">Marks on events that are usable but imperfect (for example a missing field).</p>${bars(d.flags.map(([f, n]) => ({ label: f, value: n, color: "var(--warning)" })))}</div>` : ""}
    <div class="dev"><h2>Latest events</h2>${table([{ key: "seq", label: "#", num: true }, { key: "at", label: "time" }, { key: "probe", label: "sensor" }, { key: "log", label: "log" }, { key: "event", label: "event" }, { key: "src", label: "from" }, { key: "dst", label: "to" }], d.latest, { expand: (r) => `<pre class="raw">${esc(r.data)}</pre>` })}</div>`, "Events per minute, log types, quality flags")}
    ${raw(d)}`;
}

// ---------- M5 ----------
async function pageM5(main) {
  const d = await view("m5");
  const head = pageHead("m5") + stepCard("m5", { fromHere: true });
  if (d.missing) { main.innerHTML = head + missing(d); return; }
  const name = (a) => a.hostnames[0] || a.ips[0] || a.asset_id.slice(0, 8);
  main.innerHTML = `${head}${kpis([kpi("assets", d.assets.length), kpi("named", d.assets.filter((a) => a.hostnames.length).length, "from DHCP, DNS or HTTP"),
      kpi("services", d.assets.reduce((s, a) => s + a.services.length, 0)), kpi("software claims", d.counts.software, Object.entries(d.software_roles).map(([k, v]) => `${esc(k)}: ${v}`).join(", ")), kpi("OS claims", d.counts.os)])}
    <h2>Assets as discovery sees them</h2><div id="m5graph"></div>
    ${more(`<div class="card"><h3>Lifecycle</h3><p class="small muted">active = seen recently; dormant / expired = silent too long (thresholds in settings).</p>${bars(Object.entries(d.lifecycle).map(([k, n]) => ({ label: k, value: n, color: k === "active" ? "var(--good)" : "var(--warning)" })))}</div><h2>Asset list</h2><p class="small muted">Click a row for everything known about it.</p>
    ${table([{ key: "name", label: "asset" }, { key: "ip", label: "IPs" }, { key: "zone", label: "zone" }, { key: "os", label: "OS" }, { key: "nsvc", label: "services", num: true }, { key: "sw", label: "software" }, { key: "lifecycle_state", label: "state" }],
      d.assets.map((a) => ({ ...a, name: name(a), ip: a.ips.join(", "), zone: [...new Set(a.ips.map(zoneOf))].join(", "), os: a.os.join(", "), nsvc: a.services.length, sw: a.software.join(", ") })),
      { filter: true, expand: details })}`, "Asset list and lifecycle")}
    ${raw(d)}`;
  graph($("#m5graph"), { nodes: d.assets.map((a) => ({ id: a.asset_id, label: name(a), zones: [...new Set(a.ips.map(zoneOf))], sub: a.software[0] || `${a.services.length} services`, info: a })) });
}

// ---------- M6 ----------
async function pageM6(main) {
  const g = await view("m6");
  const head = pageHead("m6") + stepCard("m6", { fromHere: true });
  if (g.missing) { main.innerHTML = head + missing(g); return; }
  const label = Object.fromEntries(g.nodes.map((n) => [n.id, n.label])), obs = g.edges.filter((e) => e.kind === "observed"), blk = g.edges.filter((e) => e.kind === "blocked");
  main.innerHTML = `${head}${kpis([kpi("nodes", g.nodes.length, `${g.nodes.filter((n) => n.ghost).length} ghosts`), kpi("edges", obs.length, "real conversations"), kpi("blocked attempts", blk.length, "the firewall working"),
      kpi("zones", g.zones.length), kpi("vulnerability layer", esc(g.vulnerability_layer), "attached = M7 CVEs are on the graph")])}
    <h2>The twin graph</h2>${GRAPH_LEGEND}<div id="m6graph"></div>
    ${more(`<h2>Edges</h2>${table([{ key: "from", label: "from" }, { key: "to", label: "to" }, { key: "port", label: "port", num: true }, { key: "protocol", label: "protocol" }, { key: "rate", label: "flows/hour", num: true }, { key: "probes", label: "sensors" }, { key: "kind", label: "kind", html: (r) => r.kind === "blocked" ? badge("blocked", "st-warn") : badge("observed", "st-good") }],
      g.edges.map((e) => ({ ...e, from: label[e.source] || e.source, to: label[e.target] || e.target, probes: (e.probes || []).join(", ") })), { filter: true })}
    ${Object.keys(g.flags).length ? `<div class="card"><h3>Uncertainty flags</h3><p class="small muted">Things the graph is not sure about, kept visible instead of hidden.</p>${bars(Object.entries(g.flags).map(([k, n]) => ({ label: k, value: n, color: "var(--warning)" })))}</div>` : ""}`, "Edge table and uncertainty flags")}
    ${raw(g)}`;
  graph($("#m6graph"), { nodes: twinNodes(g), edges: twinEdges(g) });
}

// ---------- M7 ----------
async function pageM7(main) {
  const [v, g] = await Promise.all([view("m7"), view("m6")]);
  const head = pageHead("m7") + stepCard("m7", { fromHere: true });
  if (v.missing) { main.innerHTML = head + missing(v); return; }
  const resolved = v.targets.filter((t) => t.status !== "unresolved").length, verified = v.cves.length - v.possible;
  const hosts = g.missing ? [] : g.nodes.filter((n) => Object.keys(n.cves).length).map((n) => ({ label: n.label, segs: SEV_ORDER.map((s) => ({ value: n.cves[s] || 0, color: SEV[s], tip: `${n.label}: ${n.cves[s] || 0} ${s.toLowerCase()}` })) }));
  main.innerHTML = `${head}${kpis([kpi("services checked", v.targets.length), kpi("identified", `${resolved}/${v.targets.length}`, "product and version known"), kpi("verified CVEs", verified, "exact version seen on the wire"), kpi("possible CVEs", v.possible, "product known, version not"), kpi("knowledge base", esc(v.kb?.mode || v.kb?.source || "NVD + OSV"))])}
    <div class="card"><h3>How to read a CVE</h3><p>A <b>CVE</b> is a public ID for one known flaw in one piece of software. Its <b>CVSS score</b> (0–10) says how bad it is:
      ${sevBadge("CRITICAL")} 9–10, ${sevBadge("HIGH")} 7–8.9, ${sevBadge("MEDIUM")} 4–6.9, ${sevBadge("LOW")} below 4. Its <b>vector</b> says how it is used: from the network or only locally, with or without a login, with or without a victim clicking.
      Click any CVE below to read its vector in plain words. A CVE only matters for an attack if the attacker can also reach that service: that is the next module's job.</p></div>
    <div class="grid2"><div class="card"><h3>Verified CVEs by severity</h3>${bars(SEV_ORDER.slice(0, 4).map((s) => ({ label: s.toLowerCase(), value: v.severity[s] || 0, color: SEV[s] })))}</div>
    <div class="card"><h3>CVEs per machine</h3>${legend(SEV_ORDER.map((s) => [s.toLowerCase(), SEV[s]]))}${bars(hosts)}</div></div>
    ${more(`<h2>Services checked</h2><p class="small muted">Unresolved services cannot be matched to CVEs; the reason says why.</p>
    ${table([{ key: "host", label: "machine" }, { key: "port", label: "port", num: true }, { key: "product", label: "product" }, { key: "version", label: "version" }, { key: "source", label: "seen in" }, { key: "status", label: "status", html: (r) => r.status === "unresolved" ? badge("unresolved", "st-warn", reason(r.reason)) : badge(r.status, "st-good") }, { key: "cves", label: "CVEs", num: true }, { key: "why", label: "why unresolved" }],
      v.targets.map((t) => ({ ...t, why: t.status === "unresolved" ? reason(t.reason) : "" })), { filter: true })}`, "Services checked (and why some stayed unknown)")}
    <h2>Fix first, per machine</h2><p class="small muted">Each machine's proven CVEs in Module 7's order: known exploited (CISA KEV) first, then usable from the network with no login and no victim click, then CVSS score. Only the top 5 are shown here; the full list is below.</p>
    ${table([{ key: "host", label: "machine" }, { key: "verified", label: "proven CVEs", num: true }, { key: "kev", label: "known exploited", num: true }, { key: "top", label: "fix first", html: (h) => h.top.map((c) => `${esc(c.cve)} ${sevBadge(c.sev)}${c.kev ? " " + badge("KEV", "st-bad", `in CISA's known-exploited list since ${c.kev}`) : ""} <span class="small muted">${esc(c.sw)}</span>`).join("<br>") }],
      v.fix_first || [], { filter: true })}
    <h2>Vulnerabilities</h2><p class="small muted">Verified first, then by severity. Type in the filter (e.g. "CRITICAL", "OpenSSH", a host) and click a row for the plain-language explanation.</p>
    ${table([{ key: "cve", label: "CVE" }, { key: "sev", label: "severity", html: (r) => sevBadge(r.sev) }, { key: "score", label: "score", num: true }, { key: "sw", label: "software" }, { key: "where", label: "where" }, { key: "applicable", label: "status", html: (r) => r.applicable === "verified" ? badge("verified", "st-good") : badge("possible", "st-warn", r.assumption || "") }],
      v.cves.map((c) => ({ ...c, sev: c.cvss?.severity, score: c.cvss?.base_score, sw: `${c.product || ""} ${c.version || ""}`, where: c.hosts.join(", ") })),
      { filter: true, limit: 300, expand: (c) => `<div class="grid2"><div><b>What ${esc(c.cve)} lets an attacker do</b><dl>${c.explain.map(([k, d]) => `<dt>${esc(k)}</dt><dd>${esc(d)}</dd>`).join("") || "<dd>no CVSS vector published</dd>"}</dl></div>
        <div><b>Where</b><p>${esc(c.sw)} on ${esc(c.where)}</p>${c.assumption ? `<p class="small">Assumption: ${esc(c.assumption)}</p>` : ""}<p class="small mono">${esc(c.cvss?.vector || "")}</p><p><a href="${esc(c.url)}" target="_blank" rel="noopener">Full description on NVD ↗</a></p></div></div>` })}
    ${raw({ kb: v.kb, severity: v.severity })}`;
}

// ---------- M8 ----------
async function pageM8(main) {
  const [d, g] = await Promise.all([view("m8"), view("m6")]);
  const head = pageHead("m8") + stepCard("m8", { fromHere: true });
  if (d.missing || g.missing) { main.innerHTML = head + missing(d.missing ? d : g); return; }
  const modes = Object.keys(d);
  App.m8mode = modes.includes(App.m8mode) ? App.m8mode : modes[0];
  const m = withReachIds(d[App.m8mode]);
  main.innerHTML = `${head}
    <div class="stepper" role="group" aria-label="mode">${modes.map((k) => `<button data-mode="${k}" aria-pressed="${k === App.m8mode}">${k === "observed" ? "Observed (proven CVEs only)" : "Worst case (possible CVEs too)"}</button>`).join("")}</div>
    ${kpis([kpi("attacker actions", m.actions.length, Object.entries(m.kinds).map(([k, n]) => `${esc(k)}: ${n}`).join(", ")), kpi("machines reachable", Object.keys(m.reachable).length, "from the entry, if every step worked"),
      ...Object.entries(m.feasible).map(([t, f]) => kpi(`target ${t}`, f ? "reachable" : "not reachable", f ? "there is at least one chain of actions" : "no chain of actions gets there")), kpi("services with no action", m.excluded.length, "see the table below for why")])}
    <h2>What an attacker could do</h2><p class="small muted">Starting on ${esc(m.scenario.entry.join(", "))} as ${esc(m.scenario.entry_privilege)}. Faded machines cannot be reached at all.</p>${ATTACK_LEGEND}<div id="m8graph"></div>
    ${more(`<h2>Actions</h2>${table([{ key: "kind", label: "kind" }, { key: "source", label: "from" }, { key: "target", label: "to" }, { key: "port", label: "port", num: true }, { key: "reach", label: "reach evidence" }, { key: "p", label: "assumed p", num: true }, { key: "gives", label: "gives" }, { key: "n_cves", label: "CVEs", num: true }],
      m.actions, { filter: true, expand: (a) => `<p class="small">Probability basis: <code>${esc(a.basis)}</code></p>${a.cves.length ? table([{ key: "cve", label: "CVE" }, { key: "p", label: "p", num: true }, { key: "assumption", label: "assumption" }, { key: "vector", label: "vector" }], a.cves) : ""}` })}
    <h2>Why some services give no action</h2>${table([{ key: "host", label: "machine" }, { key: "port", label: "port", num: true }, { key: "why", label: "reason" }], m.excluded.map((e) => ({ ...e, why: reason(e.reason) })), { filter: true })}
    <h2>Assumptions (labelled, not hidden)</h2><div class="card">${details(m.assumptions || {})}</div>`, "Action list, excluded services, assumptions")}
    ${raw(m)}`;
  main.querySelectorAll("[data-mode]").forEach((b) => (b.onclick = () => { App.m8mode = b.dataset.mode; pageM8(main); }));
  graph($("#m8graph"), attackGraph(g, m));
}

// ---------- M9 ----------
async function pageM9(main) {
  const d = await view("m9");
  const head = pageHead("m9") + stepCard("m9", { fromHere: true });
  if (d.missing) { main.innerHTML = head + missing(d); return; }
  const strat = [...new Set(Object.values(d).flatMap((m) => m.results.map((r) => r.strategy)))];
  const color = (s) => SERIES[strat.indexOf(s) % 8];
  main.innerHTML = `${head}
    <div class="card"><h3>The four attacker styles</h3><ul>${strat.map((s) => `<li>${esc(STRATEGIES[s] || s)}</li>`).join("")}</ul>
      <p class="small muted">Each run walks the attack graph from the entry; a failed step ends the intrusion. The bar around each dot is the 95% interval: with ${fmt(Object.values(d)[0].parameters.iterations)} runs the true rate is very likely inside it.</p></div>
    ${Object.entries(d).map(([mode, m]) => {
      const targets = [...new Set(m.results.map((r) => r.target))];
      return `<h2>${mode === "observed" ? "Observed mode (proven CVEs only)" : "Worst case (possible CVEs too)"}</h2>
      ${targets.map((t) => {
        const rows = m.results.filter((r) => r.target === t), best = rows.reduce((a, b) => (b.success_rate > a.success_rate ? b : a));
        return `<div class="grid2"><div class="card"><h3>How often ${esc(t)} falls</h3>${ciChart(rows.map((r) => { const [lo, hi] = wilson(r.successes, r.iterations); return { label: r.strategy, value: r.success_rate, lo, hi, color: color(r.strategy) }; }))}
          <p class="small">${best.success_rate ? `Best attacker: <b>${esc(best.strategy)}</b>, mean path ${fmt(best.mean_path_length, 1)} steps. Choke points: ${esc(best.choke_points.join(", ") || "none")}.` : "No simulated attacker reached it."}</p></div>
          <div class="card"><h3>Machines compromised (${esc(best.strategy)})</h3>${bars(Object.entries(best.compromised).sort((a, b) => b[1] - a[1]).map(([k, p]) => ({ label: k, value: p, color: "var(--serious)" })), { max: 1, format: (v) => pct(v) })}</div></div>`;
      }).join("")}
      <div class="dev">${table([{ key: "strategy", label: "strategy" }, { key: "target", label: "target" }, { key: "success_rate", label: "success", num: true }, { key: "successes", label: "hits", num: true }, { key: "iterations", label: "runs", num: true }, { key: "se", label: "std err", num: true }, { key: "paths_per_s", label: "runs/s", num: true }], m.results)}
      <div class="card">${details(m.parameters)}</div></div>`;
    }).join("")}
    ${raw(d)}`;
}

// ---------- M10 ----------
async function pageM10(main) {
  const d = await view("m10");
  const head = pageHead("m10") + stepCard("m10", { fromHere: true });
  if (d.missing) { main.innerHTML = head + missing(d); return; }
  const r = d.report, c = r.readiness, name = (id) => d.names[id] || id.slice(0, 8);
  main.innerHTML = `${head}
    <div class="card"><h3>Can the twin be trusted? Readiness C(t) = ${fmt(c.completeness, 3)} ${c.status === "converged" ? badge("ready", "st-good") : badge(c.status, "st-warn")}</h3>
      <div class="gauge" role="meter" aria-valuenow="${c.completeness}" aria-valuemin="0" aria-valuemax="1" data-tip="C(t) = discovered / estimated total = ${c.discovered} / ${c.estimated_total}">
        <div class="fill" style="width:${100 * c.completeness}%"></div><div class="mark" style="left:${100 * c.tau}%" data-tip="τ = ${c.tau}: the trust threshold"></div></div>
      <p class="small">${c.discovered} assets found of an estimated ${c.estimated_total}, after ${fmt(c.observed_days * 24 * 60, 0)} min of listening. The curve of new discoveries has flattened, so few machines are likely still unseen.</p></div>
    ${r.modes.map((m) => `<h2>${m.mode === "observed" ? "Observed mode (proven CVEs only)" : "Worst case (possible CVEs too)"}: entry ${esc(m.entry.join(", "))}</h2>
      ${m.targets.map((t) => targetBlock(t, name)).join("")}
      ${remediation(m, name)}
      <details class="card dev"><summary>Assumptions and parameters</summary>${details(m.assumptions)}${details(m.parameters || {})}</details>`).join("")}
    <div class="card"><b>Read this as:</b> ${esc(r.statement)}</div>
    <p>${d.markdown ? `<a href="/api/report.md${dsq()}" target="_blank">Open the written report (Markdown)</a>` : ""}</p>
    ${raw(r)}`;
}
function targetBlock(t, name) {
  const h = t.headline, hit = t.feasible && h.success_rate > 0;
  const strats = Object.keys(t.heatmap[0]?.compromised || {});
  return `<div class="card"><h3>Target ${esc(t.label)}</h3>
    ${kpis([kpi("reached in", hit ? pct(h.success_rate) : "0%", hit ? `best: ${esc(h.strategy)}, 95%: ${pct(h.ci95[0])}–${pct(h.ci95[1])}` : "of simulated intrusions"),
      kpi("criticality", t.criticality, "NotLine PrivLevel 1–5 of the target"), kpi("choke points", (t.choke_points.structural || []).length, esc((t.choke_points.structural || []).map(name).join(", ") || "none"))])}
    ${t.path_ranking.length ? `<h3>Most likely routes</h3>${t.path_ranking.filter((p, i, all) => all.findIndex((q) => JSON.stringify(q.steps) === JSON.stringify(p.steps)) === i).slice(0, 3).map((p) => `<div class="row" data-tip="${esc(`${pct(p.share)} of successful runs (${p.strategy}); product of step probabilities ${p.p_product}`)}">
      <span class="badge ${p.high_risk ? "st-bad" : "st-warn"}">${pct(p.share)}</span>${chain(p)}</div>`).join("")}
      <p class="small muted">* the step relies on a 'possible' CVE.</p>` : `<p class="muted">No successful route: nothing to rank.</p>`}
    ${more(`<h3>Risk per machine</h3><p class="small muted">How often each machine was compromised, per attacker style. Darker = more often.</p>
    ${table([{ key: "label", label: "machine" }, { key: "criticality", label: "criticality", num: true }, ...strats.map((s) => ({ key: s, label: s, num: true, html: (r) => heat(r.compromised[s]) }))],
      [...t.heatmap].sort((a, b) => Math.max(...Object.values(b.compromised)) - Math.max(...Object.values(a.compromised))))}`, "Risk per machine and attacker style")}</div>`;
}
const heat = (p) => `<span class="heat" style="background:rgba(220,60,61,${(0.08 + 0.8 * (p || 0)).toFixed(2)});color:${p > 0.5 ? "#fff" : "inherit"}" data-tip="${pct(p)}">${pct(p, 0)}</span>`;
function remediation(m, name) {
  const items = [...(m.remediation.single || []), ...(m.remediation.combined || [])];
  if (!items.length) return "";
  const target = Object.keys(m.remediation.baseline)[0];
  return `<div class="card"><h3>What-if: which fix helps most?</h3><p class="small muted">Each option removes the machine(s) from the attack graph and re-runs the simulation. Bars show how much the expected damage (aggregate risk) drops.</p>
    ${bars(items.map((x) => { const r = x.reduction[target] || {}; return { label: x.harden.join(" + "), value: Math.max(0, r.aggregate_risk_cut || 0), color: "var(--good)",
      tip: `harden ${x.harden.join(" + ")}: risk ${cut(r.aggregate_risk_cut)}${r.success_rate_cut == null ? "" : `, attack success ${cut(r.success_rate_cut)}`}` }; }), { max: 1, format: (v) => pct(v) })}</div>`;
}

// ---------- Evaluation ----------
async function pageEvaluation(main) {
  const e = await view("evaluation");
  const head = pageHead("evaluation") + stepCard(App.ds === "lab" ? "evaluate" : "score");
  if (!e.missing && e.attacks) return pageScore(main, e, head);
  if (e.missing) { main.innerHTML = head + missing(e) + `<h2>NotLine comparison</h2>${notlineTable(e)}`; return; }
  const score = (label, num, den, sub, tip) => kpi(label, den ? `${num}/${den}` : "–", sub, tip);
  main.innerHTML = `${head}<p class="muted">Precision: of what the twin claimed, how much was right. Recall: of what was really there, how much the twin found.</p>
    ${kpis([score("machines found", e.nodes.detected, e.nodes.truth, pct(e.nodes.coverage)), score("names correct", e.hostnames.correct, e.hostnames.named_assets),
      score("OS family right", e.os.family_correct_of_labelled, e.os.labelled, `${e.os.assets - e.os.labelled} left unknown (never guessed)`),
      kpi("services", pct(e.services.precision), `precision; recall ${pct(e.services.recall)} (silent ports cannot be heard)`),
      score("traffic seen", e.traffic.zeek_seen, e.traffic.zeek_expected, `${e.traffic.leaks} leaks through the firewall`),
      kpi("CVEs", pct(e.cves.passive_vs_audit.precision), `precision; recall ${pct(e.cves.passive_vs_audit.recall)} vs an inside-the-box audit`),
      score("attack hops real", e.paths.filter((p) => p.reach_real).length, e.paths.length), kpi("speed", fmt(e.throughput.walks_per_second), `walks/s on ${e.throughput.cores} core (NotLine: ${fmt(e.throughput.notline_table1.per_second)} on 16)`)])}
    <h2>Compared with NotLine</h2>${notlineTable(e)}
    ${more(`<h2>Software versions</h2>${table([{ key: "ip", label: "IP" }, { key: "port", label: "port", num: true }, { key: "truth", label: "really installed" }, { key: "twin", label: "twin says" }, { key: "version", label: "match", html: (r) => badge(r.version, { exact: "st-good", prefix: "st-good", wrong: "st-bad", missing: "st-warn" }[r.version] || "st-info") }], e.software.items, { filter: true })}
    <h2>Attack steps checked on the real hosts</h2>${table([{ key: "mode", label: "mode" }, { key: "step", label: "step" }, { key: "cve", label: "CVE" }, { key: "assumption", label: "assumption" }, { key: "reach_real", label: "reachable?", html: (r) => r.reach_real ? badge("yes", "st-good") : badge("no", "st-bad") }, { key: "cve_real", label: "CVE real?", html: (r) => r.cve_real == null ? "–" : r.cve_real ? badge("yes", "st-good") : badge("no", "st-bad") }], e.paths)}
    <h2>Services missed</h2><p class="small muted">Passive sensing only hears ports that someone uses.</p>${table([{ key: 0, label: "machine" }, { key: 1, label: "port", num: true }, { key: 2, label: "proto" }], e.services.missed)}`, "Per-item checks (software, attack steps, missed services)")}
    ${raw(e)}`;
}

// A recorded dataset scored against its published host list and attack schedule.
function pageScore(main, e, head) {
  const yes = (v) => v == null ? "–" : v ? badge("yes", "st-good") : badge("no", "st-bad");
  const modes = ["observed", "worst_case"].filter((m) => e.attacks.some((a) => `reachable_${m}` in a));
  main.innerHTML = `${head}<p class="muted">Scored against the dataset authors' published hosts and attack schedule. No module read that answer key.</p>
    ${kpis([kpi("machines found", `${e.nodes.detected}/${e.nodes.truth}`, pct(e.nodes.coverage)),
      kpi("OS family right", `${e.os.family_correct_of_labelled}/${e.os.labelled}`, `${e.os.assets - e.os.labelled} left unknown (never guessed)`),
      kpi("OS version right", `${e.os.version_correct}/${e.os.version_labelled}`),
      kpi("attacks the twin saw", `${e.attacks.filter((a) => a.traffic_seen).length}/${e.attacks.length}`, "attacker talked to the victim"),
      e.readiness ? kpi("readiness C(t)", fmt(e.readiness.completeness, 3), e.readiness.status) : ""])}
    <h2>Recorded attacks: did the twin see and predict them?</h2>
    ${table([{ key: "day", label: "day" }, { key: "attack", label: "attack" }, { key: "to", label: "victim" },
      { key: "victim_in_twin", label: "victim in twin", html: (r) => yes(r.victim_in_twin) }, { key: "traffic_seen", label: "attack traffic seen", html: (r) => yes(r.traffic_seen) },
      { key: "service_known", label: "attacked service known", html: (r) => yes(r.service_known) },
      ...modes.map((m) => ({ key: `reachable_${m}`, label: `reachable (${m === "observed" ? "proven" : "worst case"})`, html: (r) => yes(r[`reachable_${m}`]) })),
      { key: "cve", label: "CVE", html: (r) => r.cve ? `${esc(r.cve)} ${yes(r.cve_found)}` : "–" }], e.attacks, { filter: true })}
    <h2>Operating systems</h2>${table([{ key: "ip", label: "IP" }, { key: "truth", label: "published" }, { key: "twin", label: "twin says" }, { key: "family", label: "family", html: (r) => yes(r.family) }, { key: "version", label: "version", html: (r) => yes(r.version) }], e.os.items, { filter: true })}
    <p class="small muted">Missing: ${esc(e.nodes.missing.join(", ") || "none")}. Extra (not in the published list): ${esc(e.nodes.extra.join(", ") || "none")}.</p>
    <h2>Compared with NotLine</h2>${notlineTable(e)}
    ${raw(e)}`;
}

// ---------- Tests and jobs ----------
async function pageTests(main) {
  const lines = App.jobLines || [], ran = lines.map((l) => /^Ran (\d+) tests?/.exec(l)).filter(Boolean).reduce((a, m) => a + +m[1], 0);
  const failed = lines.filter((l) => /^FAILED/.test(l)).length, ok = lines.filter((l) => /^OK/.test(l)).length;
  main.innerHTML = `${pageHead("tests")}${stepCard("tests")}
    ${ran ? kpis([kpi("tests run (last job)", ran), kpi("suites OK", ok), kpi("suites failed", failed, failed ? "see the live log" : "")]) : ""}
    <div class="card"><h3>Presets</h3><div class="presets">${Object.entries(App.reg.presets).filter(([, p]) => allowed(p)).map(([id, p]) => `<div class="preset"><strong>${esc(p.title)}</strong><p class="small">${esc(p.explain)}</p><button data-preset="${id}">Run</button></div>`).join("")}</div></div>
    <h2>Job history (this session)</h2>${(App.history || []).length ? table([{ key: "id", label: "job" }, { key: "title", label: "title" }, { key: "status", label: "status", html: (r) => badge(r.status, r.status === "done" ? "st-good" : "st-bad") }, { key: "elapsed", label: "seconds", num: true }, { key: "steps", label: "steps", html: (r) => r.steps.map((s) => `${esc(s.title.split(":")[0])} ${s.status === "done" ? "✓" : s.status === "failed" ? "✗" : "·"}`).join(", ") }], App.history) : `<p class="muted">No finished jobs yet. Full logs: control-panel/data/logs/.</p>`}`;
}

const PAGES = [
  { id: "start", title: "Home", group: "Overview", render: pageStart },
  { id: "insights", title: "Summary", group: "Results", render: pageInsights },
  { id: "paths", title: "Attack paths", group: "Results", render: pageAttackPaths },
  { id: "coverage", title: "Found vs. real", group: "Results", render: pageCoverage },
  { id: "findings", title: "Findings & checks", group: "Results", render: pageFindings },
  { id: "graph", title: "Graph explorer", group: "Explore", render: pageGraph },
  { id: "lab", num: 1, title: "Real network", group: "Pipeline steps", render: pageLab },
  { id: "traffic", num: 2, title: "Make traffic", group: "Pipeline steps", render: pageTraffic },
  { id: "m4", num: 3, title: "Read the logs", group: "Pipeline steps", render: pageM4 },
  { id: "m5", num: 4, title: "Find the machines", group: "Pipeline steps", render: pageM5 },
  { id: "m6", num: 5, title: "Draw the map", group: "Pipeline steps", render: pageM6 },
  { id: "m7", num: 6, title: "Find weaknesses", group: "Pipeline steps", render: pageM7 },
  { id: "m8", num: 7, title: "Attacker's options", group: "Pipeline steps", render: pageM8 },
  { id: "m9", num: 8, title: "Simulate attacks", group: "Pipeline steps", render: pageM9 },
  { id: "m10", num: 9, title: "Risk and fixes", group: "Pipeline steps", render: pageM10 },
  { id: "evaluation", title: "Accuracy details", group: "Check", render: pageEvaluation },
  { id: "tests", title: "Tests and job history", group: "Check", render: pageTests },
];
