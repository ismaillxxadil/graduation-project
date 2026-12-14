#!/usr/bin/env python3
"""Grade one full NotLine run against the live lab (NotLine §8.3 / §9).

Ground truth is read live from the containers (docker exec) and used ONLY here, never as module input.
Writes documents/results/{truth,inventory_truth,audit_cves,evaluation}.json.

    python3 scripts/evaluate.py [--run traffic-generator/runs/<run_id>]
"""

import argparse
import json
import re
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "documents/results"


def sh(node: str, command: str) -> str:
    done = subprocess.run(["docker", "exec", node, "sh", "-c", command], capture_output=True, text=True)
    return done.stdout


def load(path: Path):
    return json.loads(path.read_text())


def prf(found: set, truth: set) -> dict:
    hit = found & truth
    return {"recall": round(len(hit) / len(truth), 4) if truth else None,
            "precision": round(len(hit) / len(found), 4) if found else None,
            "hits": len(hit), "truth": len(truth), "found": len(found)}


def version_match(twin: str | None, truth: str) -> str:
    """exact | prefix (twin is less precise, e.g. 9.0 vs 9.0p1) | wrong | missing."""
    if not twin:
        return "missing"
    if twin == truth:
        return "exact"
    return "prefix" if truth.startswith(twin) else "wrong"


def collect_truth() -> dict:
    names = subprocess.run(["docker", "ps", "--filter", "label=clab-node-name", "--format", "{{.Label \"clab-node-name\"}}"],
                           capture_output=True, text=True, check=True).stdout.split()
    dns = {}  # ip -> names served by the lab DNS
    for args in sh("dhcp1", "ps -o args").splitlines():
        for rec in re.findall(r"--host-record=(\S+)", args):
            *hosts, ip = rec.split(",")
            dns.setdefault(ip, []).extend(hosts)
    nodes = {}
    for name in sorted(names):
        ips = re.findall(r"^\d+: (?!lo|eth0)\S+\s+inet (\S+)/", sh(name, "ip -4 -o addr"), re.M)
        if not ips:
            continue  # sensors (SPAN probes) carry no address: they are not part of the network under test
        listen = set()
        for line in sh(name, "netstat -lntu 2>/dev/null").splitlines():
            parts = line.split()
            if parts and parts[0] in ("tcp", "udp") and not parts[3].startswith(("127.", "::1")):
                listen.add((parts[3].rsplit(":", 1)[1], parts[0]))
        release = re.search(r'PRETTY_NAME="?([^"\n]+)', sh(name, "cat /etc/os-release")).group(1)
        nodes[name] = {"ips": ips, "os": release, "kernel": sh(name, "uname -r").strip(),
                       "listening": sorted([int(p), t] for p, t in listen),
                       "names": sorted({name, f"{name}.local", *(n for ip in ips for n in dns.get(ip, []))})}
    return nodes


def evaluate(truth: dict, snap: dict, run_dir: Path | None) -> dict:
    owner = {ip: n for n, t in truth.items() for ip in t["ips"]}
    assets = [a for a in snap["assets"] if a["scope"] == "internal"]
    node_of = {a["asset_id"]: owner.get(next(iter(a["ips"]), ""), None) for a in assets}
    ips_of = {a["asset_id"]: set(a["ips"]) for a in snap["assets"]}
    res = {"snapshot_id": snap["snapshot_id"]}

    # 1. nodes: coverage, precision, fragmentation
    live = [a for a in assets if not a["ghost"]]
    found = {node_of[a["asset_id"]] for a in assets if node_of[a["asset_id"]]}
    frag = {n: sum(node_of[a["asset_id"]] == n for a in assets) for n in truth}
    res["nodes"] = {"truth": len(truth), "detected": len(found), "coverage": round(len(found) / len(truth), 4),
                    "missed": sorted(set(truth) - found),
                    "twin_internal_assets": len(assets), "twin_ghost_assets": len(assets) - len(live),
                    "assets_matching_a_real_node": round(sum(bool(node_of[a["asset_id"]]) for a in assets) / len(assets), 4),
                    "assets_per_node": {n: c for n, c in frag.items() if c != 1}}

    # 2. hostnames and OS, judged per twin asset that belongs to a real node
    names, oss = [], []
    for a in live:
        n = node_of[a["asset_id"]]
        if not n:
            continue
        for h in a["hostnames"]:
            names.append({"node": n, "name": h, "correct": h in truth[n]["names"]})
        family = "unknown" if a["os"] == "unknown" else ("correct" if a["os"].lower() == "linux" else "wrong")
        kernel = truth[n]["kernel"]
        flavor = a.get("os_flavor")
        oss.append({"node": n, "ip": a["ips"][0], "twin": " ".join(filter(None, [a["os"], flavor])), "family": family,
                    "version": "unknown" if not flavor else ("correct" if kernel.startswith(flavor) else "wrong")})
    labelled = [o for o in oss if o["family"] != "unknown"]
    res["hostnames"] = {"named_assets": len({(x["node"], x["name"]) for x in names}),
                        "correct": sum(x["correct"] for x in names), "items": names,
                        "nodes_with_a_name": len({x["node"] for x in names if x["correct"]})}
    res["os"] = {"assets": len(oss), "labelled": len(labelled),
                 "family_correct_of_labelled": sum(o["family"] == "correct" for o in labelled),
                 "version_labelled": sum(o["version"] != "unknown" for o in oss),
                 "version_correct": sum(o["version"] == "correct" for o in oss),
                 "misclassified": sum(o["family"] == "wrong" or o["version"] == "wrong" for o in oss),
                 "nodes_family_correct": len({o["node"] for o in oss if o["family"] == "correct"}),
                 "nodes_version_correct": len({o["node"] for o in oss if o["version"] == "correct"}), "items": oss}

    # 3. services: twin (node, port, transport) vs what really listens
    real = {(n, p, t) for n, x in truth.items() for p, t in x["listening"]}
    twin = {(owner[s["ip"]], s["port"], s["transport"]) for s in snap["services"] if s["ip"] in owner}
    res["services"] = {**prf(twin, real), "missed": sorted(map(list, real - twin)), "extra": sorted(map(list, twin - real))}

    # 4. traffic generator: ledger vs Zeek, and ledger vs twin edges
    if run_dir:
        check = load(run_dir / "check.json")
        acts = check["by_activity"].values()
        exp = sum(s.get(f"{k}_expected", 0) for s in acts for k in ("probe1", "probe2", "hops"))
        seen = sum(s.get(f"{k}_seen", 0) for s in acts for k in ("probe1", "probe2", "hops"))
        res["traffic"] = {"run_id": check["run_id"], "actions": check["actions"],
                          "as_expected": sum(s["as_expected"] for s in acts), "zeek_expected": exp, "zeek_seen": seen,
                          "zeek_detection_rate": round(seen / exp, 4) if exp else None,
                          "leaks": sum(s.get("leaks", 0) for s in acts), "misses": check["misses"][:20]}
        ledger = [json.loads(x) for x in (run_dir / "ledger.jsonl").read_text().splitlines()]
        edge_keys = {(s, d, e["port"]) for e in snap["observed_edges"]
                     for s in ips_of[e["source"]] for d in ips_of[e["target"]]}
        tried = {(s, e["ip"], e["port"]) for e in snap["attempted_edges"] for s in ips_of[e["source"]]}
        ok = {(r["src_ip"], r["dst_ip"], r["dst_port"]) for r in ledger
              if r["expected"] == "allowed" and r["result"] == "success" and r.get("dst_port")}
        blocked = {(r["src_ip"], r["dst_ip"], r["dst_port"]) for r in ledger if r["expected"] == "blocked"}
        used = {(owner[d], p, "udp" if r["proto"] == "udp" else "tcp") for r in ledger if r["result"] == "success"
                for d, p in [(r["dst_ip"], r.get("dst_port"))] if d in owner}
        res["services"]["used_by_traffic"] = prf(twin & used, used) | {"missed": sorted(map(list, used - twin))}
        res["edges"] = {"allowed_flows": prf(edge_keys & ok, ok) | {"missed": sorted(map(list, ok - edge_keys))},
                        "blocked_attempts": prf(tried & blocked, blocked) | {"missed": sorted(map(list, blocked - tried))},
                        "blocked_shown_as_working": sorted(map(list, blocked & edge_keys))}
    return res


def software_and_cves(snap: dict, inventory: list, audit: dict) -> dict:
    by_port = {(s["ip"], s["port"]): s for s in snap["services"]}
    soft = []
    for item in inventory:
        if item["port"] is None:
            continue  # libraries and DHCP-addressed IoT daemons have no fixed port to look up
        s = by_port.get((item["ip"], item["port"]), {})
        soft.append({"ip": item["ip"], "port": item["port"], "truth": f"{item['product']} {item['version']}",
                     "twin": " ".join(filter(None, [s.get("product"), s.get("version")])) or None,
                     "version": version_match(s.get("version"), item["version"])})
    passive = {(v["ip"], v["cve"]) for v in snap["vulnerabilities"] if v["applicable"] == "verified"}
    possible = {(v["ip"], v["cve"]) for v in snap["vulnerabilities"] if v["applicable"] != "verified"}
    real = {(v["ip"], v["cve"]) for v in audit["vulnerabilities"]
            if v["applicable"] == "verified" and v["source"] != "passive_banner"}
    seen_ips = {ip for ip, _ in passive}
    return {"software": {"items": soft, "exact": sum(x["version"] == "exact" for x in soft),
                         "prefix": sum(x["version"] == "prefix" for x in soft),
                         "wrong": sum(x["version"] == "wrong" for x in soft),
                         "missing": sum(x["version"] == "missing" for x in soft)},
            "cves": {"passive_vs_audit": prf(passive, real),
                     "on_services_with_a_seen_version": prf(passive, {x for x in real if x[0] in seen_ips}),
                     "possible_vs_audit": prf(possible, real),
                     "false_positives": sorted(map(list, passive - real))[:30],
                     "audit_by_ip": {ip: sum(1 for i, _ in real if i == ip) for ip in sorted({i for i, _ in real})},
                     "passive_by_ip": {ip: sum(1 for i, _ in passive if i == ip) for ip in sorted(seen_ips)}}}


def check_paths(report: dict, model: dict, snap: dict, truth: dict, audit: dict) -> list:
    """§9.2 stand-in: is each step of the top worst-case paths really reachable and really vulnerable?"""
    owner = {ip: n for n, t in truth.items() for ip in t["ips"]}
    ips = {a["asset_id"]: a["ips"] for a in snap["assets"]}
    ip_of = {a["label"]: (ips.get(a["asset_id"]) or [None])[0] for a in model["assets"]}
    real = {(v["ip"], v["cve"]) for v in audit["vulnerabilities"] if v["applicable"] == "verified"}
    done, out = set(), []
    for mode in report["modes"]:
        for target in mode["targets"]:
            for path in target["path_ranking"]:
                for step in path["steps"]:
                    key = (step["source"], step["target"], step["port"], step.get("cve"))
                    if key in done:
                        continue
                    done.add(key)
                    src, dst = owner.get(ip_of.get(step["source"])), ip_of.get(step["target"])
                    reach = sh(src, f"nc -z -w2 {dst} {step['port']} && echo open").strip() == "open" if src else None
                    out.append({"mode": mode["mode"], "step": f"{step['source']} -> {step['target']}:{step['port']}",
                                "kind": step["kind"], "cve": step.get("cve"), "assumption": step.get("cve_assumption"),
                                "reach_real": reach,
                                "cve_real": (dst, step["cve"]) in real if step.get("cve") else None})
    return out


def throughput(model: Path) -> dict:
    out = Path("/tmp") / f"notline-eval-{time.time_ns()}.json"
    start = time.perf_counter()
    subprocess.run([sys.executable, "-m", "simulation.main", "--model", str(model), "--out", str(out)],
                   cwd=ROOT / "monte-carlo", check=True, capture_output=True)
    took = time.perf_counter() - start
    sim = load(out)
    out.unlink()
    walks = sum(r["iterations"] for r in sim["results"])
    return {"walks": walks, "seconds": round(took, 2), "walks_per_second": round(walks / took),
            "cores": 1, "notline_table1": {"iterations": 100000, "seconds": 12.1, "per_second": 8264, "cores": 16}}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--run", type=Path, help="traffic-generator run folder (default: newest)")
    args = ap.parse_args()
    run_dir = args.run or max((ROOT / "traffic-generator/runs").iterdir(), key=lambda p: p.name)
    OUT.mkdir(parents=True, exist_ok=True)

    truth = collect_truth()
    (OUT / "truth.json").write_text(json.dumps(truth, indent=2) + "\n")
    inv = subprocess.run([sys.executable, "inventory.py"], cwd=ROOT / "network", capture_output=True, text=True, check=True)
    (OUT / "inventory_truth.json").write_text(inv.stdout)
    snapshot = ROOT / "twin-graph/data/graph_snapshot.json"
    # the authenticated audit: Module 7 on the real installed versions (NotLine §8.1's OpenVAS stand-in)
    subprocess.run([sys.executable, "-m", "enrich.main", "--graph", str(snapshot), "--inventory", str(OUT / "inventory_truth.json"),
                    "--out", str(OUT / "audit_cves.json")], cwd=ROOT / "vuln-enrichment", check=True, capture_output=True)

    snap, audit = load(snapshot), load(OUT / "audit_cves.json")
    report = load(ROOT / "risk-report/data/risk_report.json")
    worst = ROOT / "attack-model/data/attack_model.worst_case.json"
    res = evaluate(truth, snap, run_dir if (run_dir / "check.json").exists() else None)
    res |= software_and_cves(snap, json.loads(inv.stdout), audit)
    res["paths"] = check_paths(report, load(worst), snap, truth, audit)
    res["throughput"] = throughput(worst)
    res["readiness"] = report["readiness"]
    res["remediation"] = {m["mode"]: m.get("remediation") for m in report["modes"]}
    res["generated_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    (OUT / "evaluation.json").write_text(json.dumps(res, indent=2) + "\n")
    print(json.dumps({k: res[k] for k in ("nodes", "services", "software", "throughput")}, indent=1)[:3000])
    return 0


if __name__ == "__main__":
    assert prf({1, 2}, {2, 3}) == {"recall": 0.5, "precision": 0.5, "hits": 1, "truth": 2, "found": 2}
    assert [version_match(*x) for x in [("9.0", "9.0p1"), ("1.18.0", "1.18.0"), ("1.2", "1.3"), (None, "1")]] == \
        ["prefix", "exact", "wrong", "missing"]
    sys.exit(main())
