"""Module 9 command line: attack_model.json -> simulation.json (Algorithm 1 per target and strategy)."""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

from .engine import CHOKE_POINT, STRATEGIES, simulate

HERE = Path(__file__).resolve().parents[1]


def run(model: dict, iterations: int, lmax: int | None, seed: int) -> dict:
    if model.get("schema_version") != 1:
        raise ValueError(f"unsupported attack model schema_version {model.get('schema_version')!r}")
    if iterations < 1:
        raise ValueError("iterations must be at least 1")
    if any(a["noise"] <= 0 for a in model["assets"]):
        raise ValueError("every asset needs noise > 0 (Stealth divides by it)")
    # each step raises one asset by at least one level, so 2·|V| steps never cut a walk short
    lmax = lmax or 2 * len(model["assets"])
    results = []
    for target in model["scenario"]["targets"]:
        for strategy in STRATEGIES:
            began = time.perf_counter()
            result = simulate(model, target, strategy, iterations, lmax, seed)
            elapsed = time.perf_counter() - began
            results.append({**result, "runtime_s": round(elapsed, 3), "paths_per_s": round(iterations / elapsed)})
    return {
        "schema_version": 1,
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
        "input_snapshot_id": model["input_snapshot_id"],
        "input_model_generated_at": model["generated_at"],
        "scenario": model["scenario"],
        "targets_feasible": model["targets_feasible"],
        "parameters": {"iterations": iterations, "lmax": lmax, "seed": seed, "choke_point": CHOKE_POINT,
                       "failure": "a failed action ends the intrusion"},
        "results": results,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Module 9: Monte Carlo strategy-driven adversary simulation")
    parser.add_argument("--model", type=Path, default=HERE.parent / "attack-model/data/attack_model.json")
    parser.add_argument("--out", type=Path, default=HERE / "data/simulation.json")
    parser.add_argument("--iterations", type=int, default=100_000, help="N per target and strategy (NotLine: 10^5)")
    parser.add_argument("--lmax", type=int, help="maximum actions per walk (default 2 x assets)")
    parser.add_argument("--seed", type=int, default=0)
    args = parser.parse_args(argv)
    try:
        model = json.loads(args.model.read_text(encoding="utf-8"))
        document = run(model, args.iterations, args.lmax, args.seed)
    except (OSError, ValueError, KeyError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    args.out.parent.mkdir(parents=True, exist_ok=True)
    temporary = args.out.with_suffix(".tmp")
    temporary.write_text(json.dumps(document, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    os.replace(temporary, args.out)
    labels = {a["asset_id"]: a["label"] for a in model["assets"]}
    print(f"wrote {args.out}: N={args.iterations} per target and strategy")
    for r in document["results"]:
        chokes = ", ".join(labels.get(a, a) for a in r["choke_points"]) or "-"
        print(f"  {labels.get(r['target'], r['target'])} {r['strategy']:>8}: R={r['success_rate']:.4f} "
              f"±{r['standard_error']:.4f}  choke points: {chokes}  ({r['paths_per_s']} paths/s)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
