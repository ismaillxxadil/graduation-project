"""Module 10 command line: graph snapshot + attack model + simulation -> risk_report.json and risk_report.md."""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from .analysis import aggregate_risk, criticality, harden, rank_paths, readiness, wilson
from .render import ci, markdown

HERE = Path(__file__).resolve().parents[1]
ROOT = HERE.parent
MODES = {  # mode -> (Module 8 output, Module 9 output)
    "observed": ("attack_model.json", "simulation.json"),
    "worst_case": ("attack_model.worst_case.json", "simulation.worst_case.json"),
}


def check(graph: dict, model: dict, sim: dict) -> None:
    """Trust boundary: all three files must describe the same twin graph and the same action model."""
    if model.get("schema_version") != 1 or sim.get("schema_version") != 1:
        raise ValueError("unsupported Module 8 or Module 9 schema_version")
    if not graph["snapshot_id"] == model["input_snapshot_id"] == sim["input_snapshot_id"]:
        raise ValueError("stale inputs: snapshot ids differ; re-run Module 8 and Module 9 on the current graph")
    if sim["input_model_generated_at"] != model["generated_at"]:
        raise ValueError("stale inputs: the simulation was run on another attack model; re-run Module 9")


def strategy_row(r: dict) -> dict:
    ci = wilson(r["successes"], r["iterations"])
    rate = r["successes"] / r["iterations"]
    return {"strategy": r["strategy"], "success_rate": r["success_rate"], "successes": r["successes"],
            "iterations": r["iterations"], "ci95": ci,
            "relative_half_width": round((ci[1] - ci[0]) / 2 / rate, 4) if rate else None,
            "mean_path_length": r["mean_path_length"], "choke_points": r["choke_points"]}


def target_section(target: str, rows: list[dict], model: dict, crit: dict, labels: dict, config: dict) -> dict:
    entry = set(model["initial_state"]["privileges"])
    strategies = [strategy_row(r) for r in rows]
    headline = max(strategies, key=lambda s: (s["success_rate"], s["ci95"][1]))
    hit = [r for r in rows if r["successes"]]
    structural = sorted(set.intersection(*(set(r["choke_points"]) for r in hit))) if hit else []
    assets = sorted({a for r in rows for a in (*r["traversal"], *r["compromised"])} | {target})
    heatmap = [{"asset_id": a, "label": labels.get(a, a), "criticality": crit[a][0],
                "traversal": {r["strategy"]: r["traversal"].get(a, 0.0) for r in rows},
                "compromised": {r["strategy"]: r["compromised"].get(a, 0.0) for r in rows}} for a in assets]
    heatmap.sort(key=lambda h: (-max(h["traversal"].values()), -max(h["compromised"].values()), h["label"]))
    return {
        "target": target, "label": labels.get(target, target), "criticality": crit[target][0],
        "criticality_basis": crit[target][1], "feasible": model["targets_feasible"].get(target, False),
        "headline": {"strategy": headline["strategy"], "success_rate": headline["success_rate"], "ci95": headline["ci95"]},
        "strategies": strategies,
        "choke_points": {"per_strategy": {r["strategy"]: r["choke_points"] for r in rows}, "structural": structural},
        "heatmap": heatmap,
        "aggregate_risk": {r["strategy"]: aggregate_risk(r["compromised"], crit, entry) for r in rows},
        "path_ranking": rank_paths(rows, {a["action_id"]: a for a in model["actions"]}, labels,
                                   config["high_risk_path"]),
    }


def simulate(model: dict, sim: dict, iterations: int, workdir: Path, name: str) -> dict:
    """Runs Module 9 through its own command line on a what-if model file (modules share files, not code)."""
    model_path, out_path = workdir / f"{name}.model.json", workdir / f"{name}.simulation.json"
    model_path.write_text(json.dumps(model), encoding="utf-8")
    p = sim["parameters"]
    subprocess.run([sys.executable, "-m", "simulation.main", "--model", str(model_path), "--out", str(out_path),
                    "--iterations", str(iterations), "--seed", str(p["seed"]), "--lmax", str(p["lmax"])],
                   cwd=ROOT / "monte-carlo", check=True, capture_output=True)
    return json.loads(out_path.read_text(encoding="utf-8"))


def outcome(sim: dict, crit: dict, entry: set[str]) -> dict:
    """Per target: R per strategy and the aggregate risk per strategy of one (what-if) simulation."""
    out = {}
    for r in sim["results"]:
        t = out.setdefault(r["target"], {"success_rate": {}, "ci95": {}, "aggregate_risk": {}})
        t["success_rate"][r["strategy"]] = r["success_rate"]
        t["ci95"][r["strategy"]] = wilson(r["successes"], r["iterations"])
        t["aggregate_risk"][r["strategy"]] = aggregate_risk(r["compromised"], crit, entry)
    return out


def reduction(before: dict, after: dict) -> dict:
    """Worst-strategy change, per target: NotLine's 'reduce the aggregate risk score by X%'."""
    out = {}
    for target, b in before.items():
        a = after[target]
        r0, r1 = max(b["success_rate"].values()), max(a["success_rate"].values())
        g0, g1 = max(b["aggregate_risk"].values()), max(a["aggregate_risk"].values())
        out[target] = {"worst_success_rate": [r0, r1], "worst_aggregate_risk": [g0, g1],
                       "success_rate_cut": round(1 - r1 / r0, 4) if r0 else None,
                       "aggregate_risk_cut": round(1 - g1 / g0, 4) if g0 else None}
    return out


def remediation(model: dict, sim: dict, crit: dict, labels: dict, config: dict, iterations: int) -> dict:
    """§8.4 / 'Operational impact': harden each asset on the attack paths alone, then the best ones together,
    re-simulate, and measure how much risk each choice removes."""
    entry, targets = set(model["initial_state"]["privileges"]), set(model["scenario"]["targets"])
    score: dict[str, float] = {}
    for r in sim["results"]:  # assets on attack paths first; without any success, the assets the attacker takes
        for a, v in (r["traversal"] or r["compromised"]).items():
            if a not in entry | targets:
                score[a] = max(score.get(a, 0.0), v)
    candidates = sorted(score, key=lambda a: (-score[a], labels.get(a, a)))[:config["max_candidates"]]
    before = outcome(sim, crit, entry)
    with tempfile.TemporaryDirectory() as tmp:
        single = []
        for i, a in enumerate(candidates):
            after = outcome(simulate(harden(model, {a}), sim, iterations, Path(tmp), f"single{i}"), crit, entry)
            single.append({"harden": [labels.get(a, a)], "asset_ids": [a], "result": after,
                           "reduction": reduction(before, after)})
        # rank by the cut in success on the targets, then by the cut in aggregate risk
        key = lambda o: tuple(-sum((x[k] or 0) for x in o["reduction"].values())
                              for k in ("success_rate_cut", "aggregate_risk_cut"))
        single.sort(key=key)
        combined = []
        for k in range(2, len(single) + 1):
            chosen = [o["asset_ids"][0] for o in single[:k]]
            after = outcome(simulate(harden(model, set(chosen)), sim, iterations, Path(tmp), f"top{k}"), crit, entry)
            combined.append({"harden": [labels.get(a, a) for a in chosen], "asset_ids": chosen, "result": after,
                             "reduction": reduction(before, after)})
    return {"iterations": iterations, "baseline": before, "single": single, "combined": combined}


def mode_section(mode: str, graph: dict, model: dict, sim: dict, config: dict, gate: str, what_if: int) -> dict:
    check(graph, model, sim)
    labels = {a["asset_id"]: a["label"] for a in model["assets"]}
    crit = criticality(model, config["criticality"])
    targets = [target_section(t, [r for r in sim["results"] if r["target"] == t], model, crit, labels, config)
               for t in model["scenario"]["targets"]]
    section = {"mode": mode, "model_generated_at": model["generated_at"], "simulation_generated_at": sim["generated_at"],
               "parameters": sim["parameters"], "assumptions": model["assumptions"],
               "entry": [labels.get(a, a) for a in model["scenario"]["entry"]], "targets": targets}
    if what_if < 1:
        section["remediation"] = {"status": "skipped", "reason": "--what-if-iterations 0"}
    elif gate == "withheld":
        section["remediation"] = {"status": "withheld",
                                  "reason": "the twin is not converged (C(t) < tau_ready, §7.4); pass --allow-unready"}
    else:
        section["remediation"] = {"status": gate, **remediation(model, sim, crit, labels, config, what_if)}
    return section


TOP_CVES = 5


def fix_first(graph: dict, used: set) -> list[dict]:
    """Per host, the proven CVEs in Module 7's priority order: only the first TOP_CVES are listed,
    every CVE stays in the twin's vulnerabilities[] and in the counts."""
    hosts: dict = {}
    for r in graph.get("vulnerabilities", []):
        if r["applicable"] == "verified":
            hosts.setdefault(r["asset_id"], {}).setdefault(r["cve"], r)
    names = {a["asset_id"]: (a.get("hostnames") or a.get("ips") or [a["asset_id"]])[0] for a in graph["assets"]}
    out = []
    for aid, cves in hosts.items():
        ranked = sorted(cves.values(), key=lambda r: (r.get("priority", 0), -((r["cvss"] or {}).get("base_score") or 0)))
        out.append({"asset_id": aid, "label": names.get(aid, aid), "verified": len(cves),
                    "known_exploited": sum(bool(r.get("kev")) for r in ranked),
                    "in_attack_model": sum(r["cve"] in used for r in ranked),
                    "top": [{"cve": r["cve"], "product": r.get("product"), "version": r.get("version"),
                             "base_score": (r["cvss"] or {}).get("base_score"), "kev": r.get("kev"),
                             "attack_vector": (r["cvss"] or {}).get("attack_vector"),
                             "user_interaction": (r["cvss"] or {}).get("user_interaction"),
                             "in_attack_model": r["cve"] in used} for r in ranked[:TOP_CVES]]})
    return sorted(out, key=lambda h: (-h["known_exploited"], -h["in_attack_model"], -h["verified"], h["label"]))


def build(graph: dict, runs: dict[str, tuple[dict, dict]], config: dict, allow_unready: bool, what_if: int) -> dict:
    ready = readiness(graph, config["tau_ready"])
    gate = "computed" if ready["status"] == "converged" else "provisional" if allow_unready else "withheld"
    return {
        "schema_version": 1,
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
        "input_snapshot_id": graph["snapshot_id"],
        "readiness": ready,
        "thresholds": {k: config[k] for k in ("tau_ready", "high_risk_path", "max_candidates")},
        "fix_first": fix_first(graph, {c["cve"] for a in runs.get("observed", ({"actions": []},))[0]["actions"]
                                       for c in a.get("cves", [])}),
        "modes": [mode_section(m, graph, model, sim, config, gate, what_if) for m, (model, sim) in runs.items()],
        "statement": "Simulated success is not a real intrusion: every probability is an assumption from CVSS "
                     "exploitability, and a path is a hypothesis to verify (§9.2), not an observed attack.",
    }


def write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(".tmp")
    temporary.write_text(text, encoding="utf-8")
    os.replace(temporary, path)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Module 10: attack paths, risk scores and results")
    parser.add_argument("--graph", type=Path, default=ROOT / "twin-graph/data/graph_snapshot.json")
    parser.add_argument("--attack-dir", type=Path, default=ROOT / "attack-model/data")
    parser.add_argument("--simulation-dir", type=Path, default=ROOT / "monte-carlo/data")
    parser.add_argument("--config", type=Path, default=HERE / "config/report.json")
    parser.add_argument("--out-dir", type=Path, default=HERE / "data")
    parser.add_argument("--what-if-iterations", type=int, default=20_000,
                        help="N per what-if simulation; 0 skips the remediation what-if")
    parser.add_argument("--allow-unready", action="store_true",
                        help="give the remediation even when C(t) < tau_ready, labelled provisional")
    args = parser.parse_args(argv)
    try:
        graph = json.loads(args.graph.read_text(encoding="utf-8"))
        config = json.loads(args.config.read_text(encoding="utf-8"))
        runs = {}
        for mode, (model_name, sim_name) in MODES.items():
            model_path, sim_path = args.attack_dir / model_name, args.simulation_dir / sim_name
            if model_path.exists() and sim_path.exists():
                runs[mode] = (json.loads(model_path.read_text(encoding="utf-8")),
                              json.loads(sim_path.read_text(encoding="utf-8")))
        if "observed" not in runs:
            raise ValueError("no observed run: run Module 8 and Module 9 first")
        document = build(graph, runs, config, args.allow_unready, args.what_if_iterations)
    except (OSError, ValueError, KeyError, subprocess.CalledProcessError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    write(args.out_dir / "risk_report.json", json.dumps(document, indent=2, sort_keys=True) + "\n")
    write(args.out_dir / "risk_report.md", markdown(document))
    print(f"wrote {args.out_dir / 'risk_report.json'} and risk_report.md "
          f"(readiness: {document['readiness']['status']})")
    for m in document["modes"]:
        for t in m["targets"]:
            h = t["headline"]
            print(f"  {m['mode']:>10} {t['label']}: worst R={h['success_rate']:.4f} ({h['strategy']}), "
                  f"95% CI {ci(h['ci95'])}; remediation {m['remediation']['status']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
