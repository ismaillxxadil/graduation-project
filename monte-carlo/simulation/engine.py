"""NotLine §6.2 Algorithm 1: strategy-driven adversary simulation over the Module 8 action model."""

from __future__ import annotations

import math
import random
from collections import Counter
from typing import NamedTuple

RANK = {"none": 0, "user": 1, "root": 2}
STRATEGIES = ("maxprob", "stealth", "maxpriv", "random")
CHOKE_POINT = 0.8  # NotLine §8.4: nodes with traversal probability P_t > 0.8


class Move(NamedTuple):
    action: dict
    needs: list[tuple[str, int]]  # privilege prerequisites; reach prerequisites are facts of G_t
    gives: list[tuple[str, int]]
    weight: float                 # U_σ(v_i, v_j)


def utility(action: dict, target: dict, strategy: str) -> float:
    p = action["assumed_probability"]
    if strategy == "maxprob":
        return p                                  # eq. 6
    if strategy == "stealth":
        return action["alpha"] / target["noise"]  # eq. 7
    if strategy == "maxpriv":
        return target["priv_level"] * p           # eq. 8
    return 1.0                                    # eq. 9, random


def moves(model: dict, strategy: str) -> list[Move]:
    assets = {a["asset_id"]: a for a in model["assets"]}
    return [Move(action,
                 [(p["asset"], RANK[p["at_least"]]) for p in action["prerequisites"] if p["type"] == "privilege"],
                 [(e["asset"], RANK[e["level"]]) for e in action["effects"]],
                 utility(action, assets[action["target"]], strategy))
            for action in model["actions"]]


def walk(options: list[Move], start: dict[str, str], target: str, lmax: int,
         rng: random.Random) -> tuple[bool, list[dict]]:
    """One iteration of Algorithm 1: returns whether the target was reached and the actions taken."""
    held = {asset: RANK[level] for asset, level in start.items()}
    path: list[dict] = []
    while held.get(target, 0) < RANK["user"] and len(path) < lmax:
        # Adj(Current) \ Path: the state only grows, so an unvisited neighbour is one a move raises
        neighbours = [m for m in options
                      if all(held.get(a, 0) >= r for a, r in m.needs) and any(held.get(a, 0) < r for a, r in m.gives)]
        weights = [m.weight for m in neighbours]
        if not sum(weights):
            break  # no neighbour, or none this strategy would take (every U = 0)
        move = rng.choices(neighbours, weights)[0]  # eq. 10: P_select = U / ΣU
        if rng.random() >= move.action["assumed_probability"]:
            break  # §6.1 leaves failure to the strategy; here a failed action ends the intrusion
        for asset, rank in move.gives:
            held[asset] = max(held.get(asset, 0), rank)
        path.append(move.action)
    return held.get(target, 0) >= RANK["user"], path


def attack_path(path: list[dict], start: dict[str, str]) -> list[dict]:
    """The actions the last one depended on, traced back through privilege prerequisites; detours are dropped."""
    needed, chain = [path[-1]], []
    while needed:
        action = needed.pop()
        if action in chain:
            continue
        chain.append(action)
        for p in action["prerequisites"]:
            rank = RANK.get(p.get("at_least"), 0)
            if p["type"] == "privilege" and RANK[start.get(p["asset"], "none")] < rank:
                # the earliest grant is the one that made this action applicable
                needed.append(next(a for a in path if any(
                    e["asset"] == p["asset"] and RANK[e["level"]] >= rank for e in a["effects"])))
    return sorted(chain, key=path.index)


def simulate(model: dict, target: str, strategy: str, iterations: int, lmax: int, seed: int) -> dict:
    """Runs N independent walks and returns R_σ, traversal probabilities, choke points and top paths."""
    options = moves(model, strategy)
    start = model["initial_state"]["privileges"]
    rng = random.Random(f"{seed}:{target}:{strategy}")
    successes, compromised, traversed, paths = 0, Counter(), Counter(), Counter()
    # shortcut: one process; the loop is embarrassingly parallel (§6.3), split it over processes if N·L gets slow
    for _ in range(iterations):
        reached, path = walk(options, start, target, lmax, rng)
        compromised.update({action["target"] for action in path})
        if reached:
            successes += 1
            chain = attack_path(path, start)
            traversed.update({action["target"] for action in chain})
            paths[tuple(action["action_id"] for action in chain)] += 1
    rate = successes / iterations
    traversal = {a: round(n / successes, 4) for a, n in sorted(traversed.items())}
    return {
        "target": target,
        "strategy": strategy,
        "iterations": iterations,
        "successes": successes,
        "success_rate": round(rate, 4),
        "standard_error": round(math.sqrt(rate * (1 - rate) / iterations), 4),
        "compromised": {a: round(n / iterations, 4) for a, n in sorted(compromised.items())},
        "traversal": traversal,
        "choke_points": [a for a, pt in traversal.items() if pt > CHOKE_POINT and a != target and a not in start],
        "mean_path_length": round(sum(len(p) * n for p, n in paths.items()) / successes, 3) if successes else None,
        "distinct_paths": len(paths),
        "top_paths": [{"actions": list(p), "share": round(n / successes, 4)} for p, n in paths.most_common(5)],
    }
