"""Module 8 command line: graph_snapshot.json + config -> attack_model.json."""

from __future__ import annotations

import argparse
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

from .rules import RANK, build_actions, closure, priv_level, resolve

HERE = Path(__file__).resolve().parents[1]


def attack_model(snapshot: dict, model: dict, worst_case: bool = False) -> dict:
    layer = snapshot.get("vulnerability_layer", {}).get("status")
    if layer != "attached":
        raise ValueError(f"the graph has no vulnerability layer (status {layer!r}): "
                         "run Module 7, then Module 6 sync, then this again")
    assets = snapshot["assets"]
    scenario = {}
    for role in ("entry", "targets"):
        scenario[role] = []
        for selector in model["scenario"][role]:
            found = resolve(selector, assets)
            if not found:
                raise ValueError(f"scenario {role} {selector!r} matches no asset in the graph")
            scenario[role] += [aid for aid in found if aid not in scenario[role]]
    actions, excluded = build_actions(snapshot, model, worst_case)
    privileges = {aid: model["scenario"]["entry_privilege"] for aid in scenario["entry"]}
    reachable = closure(actions, privileges)
    services: dict[str, list[dict]] = {}
    for row in snapshot["services"]:
        services.setdefault(row["asset_id"], []).append(row)
    asset_rows = []
    for a in assets:
        level, basis = priv_level(a, services.get(a["asset_id"], []), model)
        asset_rows.append({"asset_id": a["asset_id"], "label": (a["hostnames"] or a["ips"] or [a["asset_id"]])[0],
                           "zones": a["zones"], "ghost": a["ghost"], "priv_level": level, "priv_level_basis": basis,
                           "noise": max([model["zone_noise"].get(z, 1.0) for z in a["zones"]] or [1.0])})
    return {
        "schema_version": 1,
        "mode": "worst_case" if worst_case else "observed",
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
        "input_snapshot_id": snapshot["snapshot_id"],
        "scenario": {**scenario, "entry_privilege": model["scenario"]["entry_privilege"]},
        "privilege_levels": list(RANK),
        "initial_state": {"privileges": privileges,
                          "known": sorted(set(privileges) | {a["target"] for a in actions if a["source"] in privileges})},
        "assets": asset_rows,
        "actions": actions,
        "excluded": excluded,
        "reachable": dict(sorted(reachable.items())),
        "targets_feasible": {aid: RANK[reachable.get(aid, "none")] >= RANK["user"] for aid in scenario["targets"]},
        "assumptions": model["assumptions"],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Module 8: feasible attack actions and attacker state")
    parser.add_argument("--snapshot", type=Path, default=HERE.parent / "twin-graph/data/graph_snapshot.json")
    parser.add_argument("--config", type=Path, default=HERE / "config/model.json")
    parser.add_argument("--worst-case", action="store_true",
                        help="also use 'possible' CVEs (unknown version, inferred runtime), labelled and down-weighted")
    parser.add_argument("--out", type=Path, help="default data/attack_model.json, or attack_model.worst_case.json")
    args = parser.parse_args(argv)
    args.out = args.out or HERE / ("data/attack_model.worst_case.json" if args.worst_case else "data/attack_model.json")
    try:
        document = attack_model(json.loads(args.snapshot.read_text(encoding="utf-8")),
                                json.loads(args.config.read_text(encoding="utf-8")), args.worst_case)
    except (OSError, ValueError, KeyError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    args.out.parent.mkdir(parents=True, exist_ok=True)
    temporary = args.out.with_suffix(".tmp")
    temporary.write_text(json.dumps(document, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    os.replace(temporary, args.out)
    labels = {a["asset_id"]: a["label"] for a in document["assets"]}
    print(f"wrote {args.out} ({document['mode']}): {len(document['actions'])} actions, {len(document['excluded'])} services excluded")
    for aid, level in document["reachable"].items():
        print(f"  reachable {labels.get(aid, aid)}: {level}")
    for aid, ok in document["targets_feasible"].items():
        print(f"  target {labels.get(aid, aid)}: {'FEASIBLE' if ok else 'not feasible'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
