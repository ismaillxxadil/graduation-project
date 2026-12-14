"""Read-only summaries of each module's output, shaped for the browser, plus plain-language insights.

Each function reads a module's own output file (the same file the next module reads) and never writes.
Missing files give {"missing": <path>} so the page can say "run this step first".
"""
import contextvars
import ipaddress
import json
import sqlite3
import subprocess
from collections import Counter
from pathlib import Path

from .steps import DATA, ROOT, paths

DS = contextvars.ContextVar("dataset", default="lab")  # set per request by the server
NOISE = {"evidence_ids", "os_evidence_ids", "action_id", "claim_id"}


def path(key):
    return paths(DS.get())[key]


def gone(key, hint=""):
    return {"missing": str(path(key).relative_to(ROOT)) + hint}


def load(key):
    file = path(key)
    return json.loads(file.read_text(encoding="utf-8")) if file.exists() else None


def strip(value):
    """Drop provenance hashes: useful for audits, noise on screen."""
    if isinstance(value, dict):
        return {k: strip(v) for k, v in value.items() if k not in NOISE}
    if isinstance(value, list):
        return [strip(v) for v in value]
    return value


def labels(graph):
    return {a["asset_id"]: (a.get("hostnames") or a.get("ips") or [a["asset_id"][:8]])[0] for a in graph["assets"]}


# --- CVSS in plain words -------------------------------------------------------------------------------
VECTOR = {
    "AV": ("Reached", {"N": "over the network (from anywhere it is reachable)", "A": "from the same local network",
                       "L": "only with local access (already on the machine)", "P": "only with physical access"}),
    "AC": ("Difficulty", {"L": "easy, works reliably", "H": "hard, needs special conditions", "M": "medium"}),
    "PR": ("Login needed", {"N": "no login needed", "L": "a normal user account", "H": "an admin account"}),
    "Au": ("Login needed", {"N": "no login needed", "S": "one login", "M": "several logins"}),
    "UI": ("Victim action", {"N": "none, fully automatic", "R": "a user must click or open something",
                             "P": "a user must act", "A": "a user must actively take part"}),
    "C": ("Confidentiality", {"H": "data can be fully read", "L": "some data leaks", "N": "no data leak",
                              "P": "some data leaks", "C": "data can be fully read"}),
    "I": ("Integrity", {"H": "data/system can be changed", "L": "some data can be changed", "N": "no tampering",
                        "P": "some data can be changed", "C": "data/system can be changed"}),
    "A": ("Availability", {"H": "service can be crashed", "L": "service can be slowed", "N": "no outage",
                           "P": "service can be slowed", "C": "service can be crashed"}),
}
VECTOR.update({"VC": VECTOR["C"], "VI": VECTOR["I"], "VA": VECTOR["A"]})


def explain_vector(vector: str) -> list:
    """'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/...' -> [['Reached', 'over the network ...'], ...] for the known metrics."""
    out = []
    for part in (vector or "").split("/"):
        key, _, value = part.partition(":")
        if key in VECTOR and value in VECTOR[key][1]:
            name = VECTOR[key][0]
            if name not in (n for n, _ in out):
                out.append([name, VECTOR[key][1][value]])
    return out


def zone_of(ip, zones):
    for z in zones:
        if any(ipaddress.ip_address(ip) in ipaddress.ip_network(c) for c in z["cidrs"]):
            return z["name"]
    return "other"


# --- the real network --------------------------------------------------------------------------------
def lab():
    if path("truth") is not None:
        return recorded()
    try:
        out = subprocess.run(["docker", "ps", "--format", "{{.Names}}\t{{.Status}}\t{{.Image}}"],
                             capture_output=True, text=True, timeout=10).stdout
    except (OSError, subprocess.TimeoutExpired):
        out = ""
    containers = [dict(zip(("name", "status", "image"), line.split("\t"))) for line in out.splitlines() if line]
    truth_path = DATA / "truth.json" if (DATA / "truth.json").exists() else ROOT / "documents/results/truth.json"
    truth = json.loads(truth_path.read_text()) if truth_path.exists() else None
    zones = load("zones")["zones"]
    nodes = []
    for name, t in (truth or {}).items():
        node_zones = sorted({zone_of(ip, zones) for ip in t["ips"]})
        nodes.append({"id": name, "label": name, "zones": node_zones, "ips": t["ips"], "os": t["os"],
                      "ports": [f"{p}/{proto}" for p, proto in t["listening"]], "names": t["names"]})
    return {"containers": containers, "truth_file": str(truth_path.relative_to(ROOT)) if truth else None,
            "nodes": nodes, "zones": zones}


def recorded():
    """A recorded dataset has no containers: show the hosts its authors published (truth.json)."""
    truth, zones = json.loads(path("truth").read_text(encoding="utf-8")), load("zones")["zones"]
    nodes = [{"id": ip, "label": f'{h["role"]} ({ip})', "zones": [zone_of(ip, zones)], "ips": [ip],
              "os": " ".join(filter(None, (h.get("os"), h.get("os_version")))), "ports": [], "names": []}
             for ip, h in truth["hosts"].items()]
    return {"containers": [], "truth_file": str(path("truth").relative_to(ROOT)), "nodes": nodes, "zones": zones,
            "recorded": {"source": truth.get("source"), "attacks": truth.get("attacks", [])}}


def traffic(run_id=None):
    if path("truth") is not None:
        return {"missing": "a recorded dataset has no generated traffic: its packets are the recording itself"}
    runs_dir = ROOT / "traffic-generator/runs"
    runs = sorted((p.name for p in runs_dir.iterdir() if (p / "ledger.jsonl").exists()), reverse=True) \
        if runs_dir.exists() else []
    if not runs:
        return {"missing": "traffic-generator/runs/"}
    run = runs_dir / (run_id if run_id in runs else runs[0])
    ledger = [json.loads(line) for line in (run / "ledger.jsonl").read_text().splitlines() if line.strip()]
    start = min((r.get("ts") or r.get("planned_ts") or 0) for r in ledger) if ledger else 0
    rows = [{"t": round((r.get("ts") or r.get("planned_ts") or 0) - start, 1), "activity": r["activity"],
             "src": r.get("src_host"), "dst": r.get("dst_host"), "port": r.get("dst_port"),
             "service": r.get("service"), "expected": r.get("expected"), "result": r.get("result"),
             "ok": r.get("as_expected")} for r in ledger]
    check = json.loads((run / "check.json").read_text()) if (run / "check.json").exists() else None
    info = json.loads((run / "run.json").read_text()) if (run / "run.json").exists() else {}
    return {"runs": runs, "run": run.name, "info": strip(info), "check": check, "ledger": rows}


# --- module outputs ----------------------------------------------------------------------------------
def m4():
    if not path("m4").exists():
        return gone("m4")
    db = sqlite3.connect(f"file:{path('m4')}?mode=ro", uri=True)
    q = lambda sql: db.execute(sql).fetchall()
    out = {
        "total": q("SELECT count(*) FROM observations")[0][0],
        "rejected": q("SELECT error_code, count(*) FROM rejected_records GROUP BY 1"),
        "by_log": q("SELECT log_type, count(*) FROM observations GROUP BY 1 ORDER BY 2 DESC"),
        "by_probe": q("SELECT probe_id, count(*) FROM observations GROUP BY 1"),
        "by_event": q("SELECT event_type, count(*) FROM observations GROUP BY 1"),
        "span": q("SELECT min(observed_at), max(observed_at) FROM observations")[0],
        "per_minute": q("SELECT (observed_at_us / 60000000) * 60, log_type, count(*) FROM observations GROUP BY 1, 2"),
        "ips": q("SELECT ip, count(*) FROM (SELECT src_ip ip FROM observations UNION ALL "
                 "SELECT dst_ip FROM observations) WHERE ip IS NOT NULL GROUP BY 1 ORDER BY 2 DESC"),
        "flags": q("SELECT value, count(*) FROM observations, json_each(quality_flags) GROUP BY 1 ORDER BY 2 DESC"),
        "latest": [dict(zip(("seq", "at", "probe", "log", "event", "src", "dst", "data"), r)) for r in
                   q("SELECT sequence, observed_at, probe_id, log_type, event_type, src_ip, dst_ip, data_json "
                     "FROM observations ORDER BY sequence DESC LIMIT 25")],
    }
    db.close()
    return out


def m5():
    s = load("m5")
    if not s:
        return gone("m5")
    by_asset = {a["asset_id"]: {**a, "ips": set(), "hostnames": set(), "macs": set(), "services": [],
                                "software": set(), "os": set()} for a in s["assets"]}
    for r in s["addresses"]:
        a = by_asset.get(r["asset_id"])
        if a:
            a["ips"].add(r["ip"])
            r.get("hostname") and a["hostnames"].add(r["hostname"])
            r.get("mac") and a["macs"].add(r["mac"])
    for r in s["services"]:
        by_asset[r["asset_id"]]["services"].append(f"{r['port']}/{r['transport']} {r.get('protocol') or ''}".strip())
    for r in s["software"]:
        if r["asset_id"] in by_asset and r["role"] != "client":
            by_asset[r["asset_id"]]["software"].add(f"{r['name']} {r.get('version') or ''}".strip())
    for r in s["os"]:
        if r["asset_id"] in by_asset:
            by_asset[r["asset_id"]]["os"].add(f"{r['os_name']} {r.get('os_flavor') or ''}".strip())
    assets = [{k: sorted(v) if isinstance(v, set) else v for k, v in a.items()} for a in by_asset.values()]
    return {"generated_at": s["generated_at"], "assets": strip(assets),
            "counts": {k: len(s[k]) for k in ("events", "evidence", "interactions", "changes", "software", "os")},
            "lifecycle": Counter(a["lifecycle_state"] for a in s["assets"]),
            "software_roles": Counter(r["role"] for r in s["software"])}


def graph():
    g = load("m6")
    if not g:
        return gone("m6")
    name = labels(g)
    sev = {}
    for v in g.get("vulnerabilities", []):
        bucket = sev.setdefault(v["asset_id"], Counter())
        bucket[(v["cvss"] or {}).get("severity", "NONE") if v["applicable"] == "verified" else "POSSIBLE"] += 1
    services = {}
    for s in g["services"]:
        services.setdefault(s["asset_id"], []).append(
            f"{s['port']}/{s['transport']} {s['application_protocol'] or ''} {s.get('product') or ''} "
            f"{s.get('version') or ''}".split())
    nodes = [{"id": a["asset_id"], "label": name[a["asset_id"]], "zones": a["zones"], "ips": a["ips"],
              "hostnames": a["hostnames"], "os": a["os"] if a["os"] != "unknown" else None,
              "os_flavor": a.get("os_flavor"), "ghost": a["ghost"], "lifecycle": a["lifecycle"],
              "macs": a.get("macs"), "cpe": a.get("cpe"), "services": [" ".join(x) for x in services.get(a["asset_id"], [])],
              "cves": sev.get(a["asset_id"], {}), "first_seen": a.get("first_seen_us")} for a in g["assets"]]
    edges = [{"source": e["source"], "target": e["target"], "port": e["port"], "transport": e["transport"],
              "protocol": e.get("protocol"), "rate": e["flows_per_hour"], "latency_us": e.get("latency_us"),
              "probes": e.get("probes"), "bytes": e.get("bytes_total"), "kind": "observed",
              "first_seen": e.get("first_seen_us")} for e in g["observed_edges"]]
    ip_owner = {ip: a["asset_id"] for a in g["assets"] for ip in a["ips"]}
    edges += [{"source": e["source"], "target": ip_owner.get(e["ip"], e["ip"]), "port": e["port"],
               "attempts": e["attempts"], "kind": "blocked", "first_seen": e.get("first_seen_us")} for e in g["attempted_edges"]]
    flags = Counter(f.get("kind") or f.get("flag") or "other" for f in g.get("uncertainty_flags", []))
    return {"snapshot_id": g["snapshot_id"], "generated_at": g["generated_at"], "nodes": nodes, "edges": edges,
            "zones": [z for z in g["zones"] if z.get("in_graph")], "flags": flags,
            "capture": [g.get("capture_start_us"), g.get("capture_end_us")],
            "vulnerability_layer": (g.get("vulnerability_layer") or {}).get("status", "none")}


def m7():
    v, g = load("m7"), load("m6")
    if not v or not g:
        return gone("m7")
    name = labels(g)
    cves = {}
    for r in v["vulnerabilities"]:
        c = cves.setdefault(r["cve"], {"cve": r["cve"], "cvss": r["cvss"], "explain": explain_vector((r["cvss"] or {}).get("vector")),
                                       "url": (r.get("kb") or {}).get("url") or f"https://nvd.nist.gov/vuln/detail/{r['cve']}",
                                       "product": r.get("product"), "version": r.get("version"), "hosts": [],
                                       "applicable": r["applicable"], "assumption": r.get("assumption"), "kev": r.get("kev")})
        c["hosts"].append(f"{name.get(r['asset_id'], r['ip'])}:{r['port']}")
        if r["applicable"] == "verified":
            c["applicable"] = "verified"
    targets = [{"host": name.get(t["asset_id"], t["ip"]), "port": t["port"], "product": t["product"],
                "version": t["version"], "source": t["source"], "status": t["status"], "reason": t.get("reason"),
                "cves": t.get("cve_count", 0)} for t in v["targets"]]
    rank = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    ordered = sorted(cves.values(), key=lambda c: (c["applicable"] != "verified",
                                                   rank.get((c["cvss"] or {}).get("severity"), 4),
                                                   -((c["cvss"] or {}).get("base_score") or 0)))
    per_host = {}   # proven CVEs per machine, in Module 7's priority order (every CVE stays in the full list)
    for r in v["vulnerabilities"]:
        if r["applicable"] == "verified":
            per_host.setdefault(name.get(r["asset_id"], r["ip"]), {}).setdefault(r["cve"], r)
    fix_first = sorted(({"host": h, "verified": len(c), "kev": sum(bool(r.get("kev")) for r in c.values()),
                         "top": [{"cve": r["cve"], "score": (r["cvss"] or {}).get("base_score"), "kev": r.get("kev"),
                                  "sev": (r["cvss"] or {}).get("severity"), "sw": f"{r.get('product') or ''} {r.get('version') or ''}"}
                                 for r in sorted(c.values(), key=lambda r: r.get("priority", 0))[:5]]}
                        for h, c in per_host.items()), key=lambda h: (-h["kev"], -h["verified"], h["host"]))
    return {"targets": targets, "cves": ordered, "fix_first": fix_first, "kb": v.get("kb"),
            "severity": Counter((c["cvss"] or {}).get("severity", "NONE") for c in ordered if c["applicable"] == "verified"),
            "possible": sum(c["applicable"] != "verified" for c in ordered)}


def m8():
    out = {}
    for mode, key in (("observed", "m8"), ("worst_case", "m8w")):
        m = load(key)
        if not m:
            continue
        name = {a["asset_id"]: a["label"] for a in m["assets"]}
        actions = [{"kind": a["kind"], "source": name.get(a["source"], a["source"]), "sid": a["source"],
                    "target": name.get(a["target"], a["target"]), "tid": a["target"], "port": a.get("port"),
                    "p": a["assumed_probability"], "alpha": a.get("alpha"), "basis": a.get("probability_basis"),
                    "reach": next((q["evidence"] for q in a["prerequisites"] if q["type"] == "reach"), "local"),
                    "gives": a["effects"][0]["level"] if a["effects"] else None,
                    "cves": a.get("cves", [])[:6], "n_cves": len(a.get("cves", [])), "id": a["action_id"],
                    "needs": [[q["asset"], q["at_least"]] for q in a["prerequisites"] if q["type"] == "privilege"],
                    "effects": [[e["asset"], e["level"]] for e in a["effects"]]} for a in m["actions"]]
        scenario = {k: [name.get(x, x) for x in v] if isinstance(v, list) else v for k, v in m["scenario"].items()}
        out[mode] = {"actions": actions, "assets": m["assets"], "scenario": scenario, "scenario_ids": m["scenario"],
                     "reachable": {name.get(k, k): v for k, v in m["reachable"].items()},
                     "feasible": {name.get(k, k): v for k, v in m["targets_feasible"].items()},
                     "excluded": [{**e, "host": name.get(e["asset_id"], e["asset_id"][:8])} for e in strip(m["excluded"])],
                     "kinds": Counter(a["kind"] for a in m["actions"]), "assumptions": m.get("assumptions"),
                     "initial": m["initial_state"]["privileges"]}
    return out or gone("m8")


def m9():
    out = {}
    for mode, key, model in (("observed", "m9", "m8"), ("worst_case", "m9w", "m8w")):
        sim, m = load(key), load(model)
        if not sim:
            continue
        name = {a["asset_id"]: a["label"] for a in m["assets"]} if m else {}
        rows = [{"strategy": r["strategy"], "target": name.get(r["target"], r["target"]),
                 "success_rate": r["success_rate"], "successes": r["successes"], "iterations": r["iterations"],
                 "se": r.get("standard_error"), "mean_path_length": r.get("mean_path_length"),
                 "choke_points": [name.get(c, c) for c in r.get("choke_points", [])],
                 "compromised": {name.get(k, k): p for k, p in r.get("compromised", {}).items()},
                 "paths_per_s": r.get("paths_per_s")} for r in sim["results"]]
        out[mode] = {"results": rows, "parameters": sim["parameters"]}
    return out or gone("m9")


def routes(model, lmax, cap=5000):
    """Every simple chain of lateral actions from the entry to each target: the paths M9 could ever sample.

    An action is lateral when it needs `user` on one asset and gives at least `user` on another. M9's attack_path
    keeps exactly these chains (local exploits only add root, which no prerequisite asks for), so a path M9
    reports must be in this list. Chains stop at the target, like a walk does.
    shortcut: assumes one privilege prerequisite per action (true for M8's rules); generalise if rules add AND-preconditions.
    """
    start = {a for a, level in model["initial_state"]["privileges"].items() if level != "none"}
    targets, out_of, found, full = set(model["scenario"]["targets"]), {}, [], True
    for a in model["actions"]:
        needs = [q["asset"] for q in a["prerequisites"] if q["type"] == "privilege"]
        gains = [e["asset"] for e in a["effects"] if e["asset"] not in needs]
        if len(needs) == 1 and gains:
            out_of.setdefault(needs[0], []).append((a, gains[0]))

    def walk(node, seen, chain):
        nonlocal full
        for action, nxt in out_of.get(node, []):
            if nxt in seen:
                continue
            if len(found) >= cap:
                full = False
                return
            chain.append(action)
            if nxt in targets:
                found.append((nxt, list(chain)))
            elif len(chain) < lmax:
                walk(nxt, seen | {nxt}, chain)
            chain.pop()

    for s in sorted(start):
        walk(s, start | {s}, [])
    return found, full


def attack_paths():
    """All possible attack routes per mode and target, with the CVE used on each hop, against what M9 sampled."""
    out = {}
    for mode, mkey, skey in (("observed", "m8", "m9"), ("worst_case", "m8w", "m9w")):
        m, sim = load(mkey), load(skey)
        if not m:
            continue
        name = {a["asset_id"]: a["label"] for a in m["assets"]}
        assets = {a["asset_id"]: a for a in m["assets"]}
        results = (sim or {}).get("results", [])
        lmax = ((sim or {}).get("parameters") or {}).get("lmax") or 10
        found, full = routes(m, lmax)
        sampled = {}  # (target, action ids) -> {strategy: share}
        for r in results:
            for tp in r.get("top_paths", []):
                sampled.setdefault((r["target"], tuple(tp["actions"])), {})[r["strategy"]] = tp["share"]
        weight = {"maxprob": lambda a: a["assumed_probability"], "stealth": lambda a: a.get("alpha") or 0,
                  "maxpriv": lambda a: assets[a["target"]]["priv_level"] * a["assumed_probability"], "random": lambda a: 1}
        per_target = {}
        for target, chain in found:
            ids = tuple(a["action_id"] for a in chain)
            p = 1.0
            for a in chain:
                p *= a["assumed_probability"]
            hops = [{"source": name.get(a["source"], a["source"]), "target": name.get(a["target"], a["target"]),
                     "sid": a["source"], "tid": a["target"], "kind": a["kind"], "port": a.get("port"),
                     "p": a["assumed_probability"], "alpha": a.get("alpha"),
                     "cves": [{"cve": c["cve"], "p": c.get("p"), "assumption": c.get("assumption")} for c in a.get("cves", [])[:3]],
                     "n_cves": len(a.get("cves", []))} for a in chain]
            per_target.setdefault(target, []).append({
                "hops": hops, "p_product": round(p, 6), "ids": list(ids), "sampled": sampled.pop((target, ids), {}),
                # a strategy whose utility is 0 on some hop can never take this route (eq. 10)
                "possible_for": [s for s, w in weight.items() if all(w(a) > 0 for a in chain)]})
        targets = {}
        for t in m["scenario"]["targets"]:
            rows = sorted(per_target.get(t, []), key=lambda r: -r["p_product"])
            targets[name.get(t, t)] = {
                "possible": len(rows), "complete": full, "lmax": lmax, "routes": rows[:300],
                "strategies": {r["strategy"]: {"distinct": r.get("distinct_paths"), "success_rate": r["success_rate"],
                                               "iterations": r["iterations"], "successes": r["successes"],
                                               "possible": sum(r["strategy"] in x["possible_for"] for x in rows)}
                               for r in results if r["target"] == t}}
        out[mode] = {"targets": targets, "entry": [name.get(a, a) for a in m["scenario"]["entry"]],
                     # a sampled path the enumeration does not know means the two modules disagree
                     "unexplained": [{"target": name.get(t, t), "actions": list(ids), "by": by} for (t, ids), by in sampled.items()]}
    return out or gone("m8")


def m10():
    r = load("m10")
    if not r:
        return gone("m10")
    names = {}
    for key in ("m8", "m8w"):
        m = load(key)
        names.update({a["asset_id"]: a["label"] for a in (m or {}).get("assets", [])})
    return {"report": strip(r), "names": names, "markdown": path("m10").with_suffix(".md").exists()}


def evaluation():
    e = load("evaluation")
    hint = " (run the Score step)" if path("truth") else " (run the Evaluate step, needs the lab)"
    return e or gone("evaluation", hint)


def stages():
    """Which modules have output on disk: drives the step ticks. Existence only; parsing M5's snapshot costs GBs on CIC."""
    return {"stages": [{"id": k, "ran": path(k).exists()} for k in ("m4", "m5", "m6", "m7", "m8", "m9", "m10")]}


# --- insights: the answer a reviewer is looking for ----------------------------------------------------
def pct(x):
    return "n/a" if x is None else f"{100 * x:.1f}%"


def plural(n, word):
    return f"{n} {word}" + ("" if n == 1 else "s")


def insights():
    """Plain sentences built from the real numbers, grouped by theme. Each has a level: good, warn, bad or info.

    Groups: answer (what an attacker can do), coverage (what the twin saw vs. the truth), weak (weak spots),
    checks (consistency checks between modules: a 'bad' one means some result should not be trusted yet).
    """
    out = []
    say = lambda group, level, text: out.append({"group": group, "level": level, "text": text})
    r, g, e, v = load("m10"), load("m6"), load("evaluation"), load("m7")
    names = {a["asset_id"]: a["label"] for k in ("m8", "m8w") for a in (load(k) or {}).get("assets", [])}

    # --- checks: every result must describe the same twin snapshot ---
    if g:
        stale = [k.upper().rstrip("W") + (" worst case" if k.endswith("w") else "")
                 for k in ("m7", "m8", "m8w", "m9", "m9w", "m10")
                 if (load(k) or {}).get("input_snapshot_id", g["snapshot_id"]) != g["snapshot_id"]]
        if stale:
            say("checks", "bad", f"{', '.join(stale)} were computed for an older twin snapshot than the current graph. "
                                 "Re-run them (\"Run this and all later steps\" on step 5) before trusting their numbers.")
        else:
            say("checks", "good", "Every result (vulnerabilities, attack model, simulation, report) was computed on the "
                                  "same twin snapshot, so the pages agree with each other.")
    p = attack_paths() if load("m8") else {}
    for mode, x in (p if "missing" not in p else {}).items():
        where = "proven facts" if mode == "observed" else "worst case"
        for t, info in x["targets"].items():
            best = max((s["distinct"] or 0 for s in info["strategies"].values()), default=0)
            n = info["possible"]
            if not n:
                continue
            if not info["complete"]:
                say("checks", "warn", f"{t} ({where}): more than {n} possible routes; only the first {n} were listed.")
            elif best >= n:
                say("checks", "good", f"{t} ({where}): {plural(n, 'possible attack route')}, and the simulation "
                                      f"used {'it' if n == 1 else f'all {n}'}. No route was left untried.")
            elif any(s["distinct"] is None for s in info["strategies"].values()):
                say("checks", "info", f"{t} ({where}): {plural(n, 'possible route')}. Re-run step 8 to see how many the "
                                      "simulation actually tried (older results do not record it).")
            else:
                say("checks", "warn", f"{t} ({where}): {n} possible routes, but the simulation used at most {best}. "
                                      "The unused ones are unlikely, or impossible for some attacker styles; see Attack paths.")
        if x["unexplained"]:
            say("checks", "bad", f"The simulation ({where}) used {len(x['unexplained'])} route(s) that the attack model "
                                 "does not contain. M8 and M9 disagree; re-run both.")
    if r:
        for mode in r["modes"]:
            for t in mode["targets"]:
                if t["feasible"] and t["headline"]["success_rate"] == 0:
                    say("checks", "warn", f"{t['label']}: a route exists on paper ({mode['mode']}) but no simulated "
                                          "attack succeeded. Raise the number of simulated attacks to be sure.")
        if len(r["modes"]) == 2:
            rate = lambda m: [(t["label"], t["headline"]["success_rate"]) for t in m["targets"]]
            if rate(r["modes"][0]) == rate(r["modes"][1]):
                say("checks", "info", "Proven-facts and worst-case results are identical: no unconfirmed ('possible') "
                                      "CVE changes the attacker's options.")
        c = r["readiness"]
        if e and c["status"] == "converged" and e["nodes"]["coverage"] < 1:
            say("checks", "bad", f"Readiness says the twin is complete, but checked against the truth it misses "
                                 f"{e['nodes']['truth'] - e['nodes']['detected']} machine(s). The readiness estimate is too optimistic here.")

    # --- answer ---
    if r:
        for mode in r["modes"]:
            where = "Proven facts only" if mode["mode"] == "observed" else "Worst case (unproven CVEs assumed real)"
            for t in mode["targets"]:
                h = t["headline"]
                if not t["feasible"] or h["success_rate"] == 0:
                    say("answer", "good", f"{where}: no simulated attacker starting on {', '.join(mode['entry'])} "
                                          f"reached {t['label']}.")
                    continue
                steps = t["path_ranking"][0]["steps"] if t["path_ranking"] else []
                route = " → ".join([steps[0]["source"]] + [s["target"] for s in steps]) if steps else "?"
                say("answer", "bad", f"{where}: an attacker starting on {', '.join(mode['entry'])} reaches "
                                     f"{t['label']} in {pct(h['success_rate'])} of simulated attacks "
                                     f"(95% interval {pct(h['ci95'][0])}–{pct(h['ci95'][1])}). Most used route: {route}.")
                chokes = t["choke_points"].get("structural") or []
                if chokes:
                    say("answer", "info", f"Every successful attack on {t['label']} passed through "
                                          f"{', '.join(names.get(c, c) for c in chokes)}. Protecting "
                                          f"{'it' if len(chokes) == 1 else 'any one of them'} blocks them all.")
            best = (mode["remediation"].get("combined") or mode["remediation"].get("single") or [None])[0]
            if best:
                cut = next(iter(best["reduction"].values()))
                sr = cut["success_rate_cut"]
                success = "" if sr is None else f"successful attacks {'−' if sr >= 0 else '+'}{pct(abs(sr))}, "
                say("answer", "info", f"Best fix ({'proven facts' if mode['mode'] == 'observed' else 'worst case'}): "
                                      f"harden {' + '.join(best['harden'])} → {success}expected damage −{pct(cut['aggregate_risk_cut'])}.")
                text = (f"Hardening {' + '.join(best['harden'])} cuts the expected damage but makes reaching the target "
                        f"{pct(-sr)} MORE likely: in the simulation every side step can fail and end the attack, so fewer "
                        "side machines means more attacks get through. Ranking fixes by damage alone hides this.") if sr is not None and sr < 0 else None
                if text and all(i["text"] != text for i in out):
                    say("checks", "warn", text)

    # --- coverage: what the twin saw ---
    if g:
        ghosts = sum(a["ghost"] for a in g["assets"])
        say("coverage", "info", f"By listening only, the twin found {len(g['assets'])} machines, {len(g['services'])} "
                                f"services and {len(g['observed_edges'])} distinct conversations"
                                + (f"; {ghosts} machine(s) were only ever seen being contacted (never speaking)" if ghosts else "")
                                + (f"; {len(g['attempted_edges'])} blocked attempts show where firewalls work." if g["attempted_edges"] else "."))
    if r:
        c = r["readiness"]
        say("coverage", "good" if c["status"] == "converged" else "warn",
            f"Readiness C(t) = {c['completeness']:.3f} (needs {c['tau']}): "
            + ("new machines stopped appearing, so the map is very likely complete."
               if c["status"] == "converged" else f"not there yet ({c.get('reason')}). Keep listening before trusting the results."))
    if e and "attacks" in e:  # a recorded dataset, scored against its published answer key
        n, o, at = e["nodes"], e["os"], e["attacks"]
        say("coverage", "good" if n["coverage"] == 1 else "warn",
            f"Against the dataset's published host list: {n['detected']} of {n['truth']} machines found"
            f"{' (missing: ' + ', '.join(n['missing']) + ')' if n['missing'] else ''}. OS family right for "
            f"{o['family_correct_of_labelled']} of {o['labelled']}, exact version for {o['version_correct']} of {o['version_labelled']}.")
        seen = sum(x["traffic_seen"] for x in at)
        reach = sum(x.get("reachable_worst_case", x.get("reachable_observed", False)) for x in at)
        days = ", ".join(sorted({x.get("day", "?") for x in at}))
        say("coverage", "info", f"Of {len(at)} recorded attacks, the twin heard the attacker talk to the victim in {seen}, "
                                f"and the attack model says the victim is reachable in {reach}. The attacks happen on "
                                f"{days}; a day whose traffic is not loaded cannot be heard.")
        say("coverage", "info", "This dataset publishes no list of services or installed software, so service and "
                                "software coverage cannot be scored here (the lab can).")
    elif e:
        n, sv, sw = e["nodes"], e["services"], e["software"]
        say("coverage", "good" if n["coverage"] == 1 else "warn",
            f"Against the real network: {n['detected']} of {n['truth']} machines found, "
            f"{e['hostnames']['correct']} of {e['hostnames']['named_assets']} names right.")
        say("coverage", "warn" if sv["recall"] < 1 else "good",
            f"Services: {sv['hits']} of {sv['truth']} listening ports found, none invented (precision {pct(sv['precision'])}). "
            f"All {sv['used_by_traffic']['hits']} ports that anyone actually used were found: the missed ones were silent.")
        known = sw["exact"] + sw["prefix"]
        say("coverage", "warn" if sw["missing"] or sw["wrong"] else "good",
            f"Software versions: {known} of {known + sw['wrong'] + sw['missing']} installed server programs identified "
            f"({sw['wrong']} wrong, {sw['missing']} never announced their version on the network).")
        c = e["cves"]["passive_vs_audit"]
        say("coverage", "good" if c["precision"] == 1 else "warn",
            f"CVEs: precision {pct(c['precision'])} (no proven CVE was wrong), recall {pct(c['recall'])} against an "
            "audit inside the machines. The gap is software that never shows its version on the wire.")
        wrong = [x for x in e.get("paths", []) if not x["reach_real"] or (x["cve"] and x["cve_real"] is False)]
        if wrong:
            say("checks", "warn", f"{len(wrong)} attack step(s) rest on an assumption the real machine disproves: "
                                  + "; ".join(f"{x['step']} ({x['cve']})" for x in wrong))

    # --- weak spots ---
    if v:
        verified = {x["cve"] for x in v["vulnerabilities"] if x["applicable"] == "verified"}
        unresolved = [t for t in v["targets"] if t["status"] == "unresolved"]
        say("weak", "bad" if verified else "good",
            f"{len(verified)} known vulnerabilities (CVEs) are proven by a software version seen on the wire.")
        if unresolved:
            say("weak", "warn", f"{len(unresolved)} of {len(v['targets'])} services could not be identified (the traffic "
                                "hides their product or version), so their CVEs are only 'possible'. They count in the worst case.")
    if not out:
        say("answer", "info", "No results yet: run the Quick demo or a full run from Home.")
    return out


VIEWS = {"lab": lab, "traffic": traffic, "m4": m4, "m5": m5, "m6": graph, "m7": m7, "m8": m8, "m9": m9,
         "m10": m10, "evaluation": evaluation, "stages": stages, "insights": insights, "paths": attack_paths}
