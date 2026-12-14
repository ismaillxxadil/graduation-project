"""Score the twin built from CIC-IDS2017 against what the dataset's authors published (config/truth.json).

Reads only finished pipeline outputs in data/ and the answer key; no module ever reads the answer key.
Writes data/evaluation.json. Usage: python3 -I score.py [--data DIR]

What can be checked on a recording (unlike the lab, there is no box to log into):
  nodes    every published victim host found as an asset?
  os       OS family right? Version: a word of the twin's guess appears in the published version.
  attacks  for each published attack: did the twin see that traffic (an edge from the attacker to the victim),
           does it know the attacked service, does M8 call the victim reachable, and is the attack's CVE
           (if published) among M7's findings for that host?
"""
import argparse
import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent


def load(path):
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else None


def version_match(twin, truth):
    """'10.0' vs '10 Pro 32-bit' -> True; '7 or 8' vs 'Server 2016' -> False; no guess -> None."""
    if not twin or not truth or truth == "unknown":
        return None
    nums = lambda s: re.findall(r"\d+(?:\.\d+)*", re.sub(r"\d+-bit", "", s))
    if nums(truth):   # a numbered truth needs a number that agrees: '16.04' fits '16', '14.04' does not
        return any(x == y or x.startswith(y + ".") or y.startswith(x + ".") for x in nums(twin) for y in nums(truth))
    words = lambda s: set(s.lower().split()) - {"or", "and", "newer", "x"}
    return bool(words(twin) & words(truth))


def score(truth, graph, models, vulns, report):
    by_ip = {ip: a for a in graph["assets"] for ip in a["ips"]}
    hosts = truth["hosts"]
    found = [ip for ip in hosts if ip in by_ip]
    res = {"dataset": "cic-ids2017", "source": truth.get("source"),
           "nodes": {"truth": len(hosts), "detected": len(found), "coverage": len(found) / len(hosts),
                     "missing": sorted(set(hosts) - set(found)),
                     "extra": sorted(ip for ip, a in by_ip.items() if ip not in hosts and not a.get("ghost"))}}

    oss = []
    for ip in found:
        a, h = by_ip[ip], hosts[ip]
        twin_os = a.get("os") or "unknown"
        family = None if twin_os == "unknown" or h["os"] == "unknown" else twin_os.lower() == h["os"].lower()
        oss.append({"ip": ip, "truth": f'{h["os"]} {h["os_version"]}', "twin": " ".join(filter(None, [twin_os, a.get("os_flavor")])),
                    "family": family, "version": version_match(a.get("os_flavor"), h["os_version"])})
    res["os"] = {"assets": len(oss), "labelled": sum(o["family"] is not None for o in oss),
                 "family_correct_of_labelled": sum(o["family"] is True for o in oss),
                 "version_labelled": sum(o["version"] is not None for o in oss),
                 "version_correct": sum(o["version"] is True for o in oss), "items": oss}

    ids = {ip: a["asset_id"] for ip, a in by_ip.items()}
    talks = {(e["source"], e["target"]) for e in graph["observed_edges"] + graph["attempted_edges"]}
    svc = {(s["asset_id"], s["port"]) for s in graph["services"]}
    cves = {(v["asset_id"], v["cve"]) for v in (vulns or {}).get("vulnerabilities", [])}
    reach = {mode: set(m["reachable"]) for mode, m in models.items() if m}
    attacks = []
    for at in truth["attacks"]:
        for victim in at["to"]:
            if victim not in hosts:  # "all other clients": not one host to check
                continue
            v, src = ids.get(victim), ids.get(at["from"])
            attacks.append({"day": at["day"], "attack": at["name"], "from": at["from"], "to": victim,
                            "victim_in_twin": v is not None,
                            "traffic_seen": bool(v and src and (src, v) in talks),
                            "service_known": None if not at["ports"] else any((v, p) in svc for p in at["ports"]),
                            **{f"reachable_{mode}": v in r for mode, r in reach.items()},
                            "cve": at.get("cve"), "cve_found": (v, at["cve"]) in cves if at.get("cve") else None})
    res["attacks"] = attacks
    if report:
        res["readiness"] = report["readiness"]
    return res


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--data", type=Path, default=HERE / "data")
    args = parser.parse_args()
    graph = load(args.data / "graph_snapshot.json")
    if not graph:
        sys.exit(f"no twin graph in {args.data}: run the pipeline first")
    models = {"observed": load(args.data / "attack_model.json"),
              "worst_case": load(args.data / "attack_model.worst_case.json")}
    res = score(load(HERE / "config/truth.json"), graph, models, load(args.data / "vulnerability_evidence.json"),
                load(args.data / "risk_report.json"))
    out = args.data / "evaluation.json"
    tmp = out.with_suffix(".tmp")
    tmp.write_text(json.dumps(res, indent=1), encoding="utf-8")
    tmp.replace(out)
    n, o = res["nodes"], res["os"]
    print(f"hosts found {n['detected']}/{n['truth']} (missing: {', '.join(n['missing']) or 'none'})")
    print(f"OS family {o['family_correct_of_labelled']}/{o['labelled']}, version {o['version_correct']}/{o['version_labelled']}")
    for a in res["attacks"]:
        print(f"{a['day']:9} {a['attack'][:44]:44} -> {a['to']:14} seen={a['traffic_seen']} "
              f"service={a['service_known']} reachable={a.get('reachable_observed')} cve={a['cve_found']}")
    print(f"wrote {out}")


if __name__ == "__main__":
    main()
