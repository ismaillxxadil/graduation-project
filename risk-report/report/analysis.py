"""Pure analysis for Module 10: uncertainty, readiness, paths, heatmap, aggregate risk and the what-if model."""

from __future__ import annotations

import math

Z95 = 1.959964  # two-sided 95% normal quantile
DAY_US = 86_400e6


def wilson(successes: int, n: int, z: float = Z95) -> list[float]:
    """95% Wilson score interval for a binomial rate; unlike p ± z·SE it stays inside [0, 1] and is
    informative at 0 successes (the upper bound is then about 3.84/N)."""
    if n < 1:
        return [0.0, 1.0]
    p, z2 = successes / n, z * z
    centre = (p + z2 / (2 * n)) / (1 + z2 / n)
    half = z * math.sqrt(p * (1 - p) / n + z2 / (4 * n * n)) / (1 + z2 / n)
    return [round(max(0.0, centre - half), 6), round(min(1.0, centre + half), 6)]


def _solve(ts: list[float], ys: list[float], b1: float, b2: float | None) -> tuple[float, float, float] | None:
    """Least squares for α1, α2 ≥ 0 in D(t) = α1(1-e^-β1t) + α2(1-e^-β2t), with β fixed (one stage if b2 is None)."""
    f = [1 - math.exp(-b1 * t) for t in ts]
    if b2 is None:
        ff = sum(x * x for x in f)
        if ff == 0:
            return None
        a1 = sum(x * y for x, y in zip(f, ys)) / ff
        return (a1, 0.0, sum((y - a1 * x) ** 2 for x, y in zip(f, ys))) if a1 >= 0 else None
    g = [1 - math.exp(-b2 * t) for t in ts]
    ff, gg, fg = sum(x * x for x in f), sum(x * x for x in g), sum(x * y for x, y in zip(f, g))
    fy, gy = sum(x * y for x, y in zip(f, ys)), sum(x * y for x, y in zip(g, ys))
    det = ff * gg - fg * fg
    if abs(det) < 1e-12:
        return None
    a1, a2 = (fy * gg - gy * fg) / det, (gy * ff - fy * fg) / det
    if a1 < 0 or a2 < 0:
        return None
    return a1, a2, sum((y - a1 * x - a2 * z) ** 2 for x, z, y in zip(f, g, ys))


def fit_discovery(ts: list[float], ys: list[float]) -> dict | None:
    """NotLine §7.2, eq. 12: D(t) = Ntot - (α1e^-β1t + α2e^-β2t) with D(0) = 0, so Ntot = α1 + α2.
    β is found on a log grid and α by least squares for each β pair (stdlib, no optimiser)."""
    if len(ts) < 4:
        return None
    grid = [10 ** (k / 20) for k in range(-80, 81)]  # 1e-4 .. 1e4 per day
    best = None
    for i, b1 in enumerate(grid):
        for b2 in [None, *grid[:i]]:
            solved = _solve(ts, ys, b1, b2)
            if solved and (best is None or solved[2] < best[0]):
                best = (solved[2], b1, b2 or 0.0, solved[0], solved[1])
    if best is None:
        return None
    sse, b1, b2, a1, a2 = best
    mean = sum(ys) / len(ys)
    sst = sum((y - mean) ** 2 for y in ys)
    return {"alpha1": round(a1, 3), "beta1": round(b1, 4), "alpha2": round(a2, 3), "beta2": round(b2, 4),
            "r2": round(1 - sse / sst, 4) if sst else 1.0, "points": len(ts), "unit": "days"}


def readiness(snapshot: dict, tau: float) -> dict:
    """NotLine §7.4: Completeness C(t) = D(t) / (α1 + α2); prescriptive output waits until C(t) ≥ τ_ready."""
    start = snapshot.get("capture_start_us")
    end = snapshot.get("capture_end_us")
    seen = sorted(a["first_seen_us"] for a in snapshot["assets"] if a.get("first_seen_us"))
    if not seen or not start or not end:
        return {"status": "insufficient_data", "tau": tau, "reason": "no discovery times in the snapshot"}
    start = min(start, seen[0])
    ts = [(t - start) / DAY_US for t in seen]
    ys = list(range(1, len(seen) + 1))
    fit = fit_discovery(ts + [(end - start) / DAY_US], ys + [len(seen)])
    out = {"tau": tau, "discovered": len(seen), "observed_days": round((end - start) / DAY_US, 3), "fit": fit}
    if fit is None or fit["alpha1"] + fit["alpha2"] == 0:
        return {**out, "status": "insufficient_data", "reason": "fewer than 4 discoveries or no admissible fit"}
    total = fit["alpha1"] + fit["alpha2"]
    completeness = min(1.0, len(seen) / total)
    out |= {"estimated_total": round(total, 1), "completeness": round(completeness, 4),
            "last_discovery_age_h": round((end - seen[-1]) / 3.6e9, 2)}
    if completeness >= tau:
        return {**out, "status": "converged"}
    return {**out, "status": "unstable",
            "reason": "the discovery curve D(t) has not levelled off: new assets were still appearing "
                      f"{out['last_discovery_age_h']} h before the capture ended, so the twin is incomplete"}


def criticality(model: dict, overrides: dict) -> dict[str, tuple[int, str]]:
    """Asset criticality 1..5: Module 8's PrivLevel (role and OS based), unless the config names the asset."""
    out = {}
    for a in model["assets"]:
        named = next((overrides[k] for k in (a["asset_id"], a["label"]) if k in overrides), None)
        out[a["asset_id"]] = (named, "config") if named is not None else (a["priv_level"], f"priv_level:{a['priv_level_basis']}")
    return out


def aggregate_risk(compromised: dict[str, float], crit: dict[str, tuple[int, str]], entry: set[str]) -> float:
    """Σ_v P(compromised v) · criticality(v) over every asset but the entry: the infrastructure risk score
    that NotLine's 'Operational impact' reduces by hardening choke points."""
    return round(sum(p * crit[a][0] for a, p in compromised.items() if a not in entry and a in crit), 4)


def step(action: dict, labels: dict[str, str]) -> dict:
    """One attack step in words, with the best CVE and the evidence for its reach."""
    reach = next((p["evidence"] for p in action["prerequisites"] if p["type"] == "reach"), None)
    best = (action.get("cves") or [{}])[0]
    return {"action_id": action["action_id"], "kind": action["kind"],
            "source": labels.get(action["source"], action["source"]), "target": labels.get(action["target"], action["target"]),
            "port": action.get("port"), "cve": best.get("cve"), "cve_assumption": best.get("assumption"),
            "p": action["assumed_probability"], "reach": reach}


def rank_paths(results: list[dict], actions: dict[str, dict], labels: dict[str, str], high_risk: float) -> list[dict]:
    """Every strategy's top attack paths, ranked by their share of successful walks (§9.2 P(path))."""
    ranked = []
    for r in results:
        for p in r["top_paths"]:
            steps = [step(actions[a], labels) for a in p["actions"]]
            ranked.append({"strategy": r["strategy"], "share": p["share"], "high_risk": p["share"] > high_risk,
                           "p_product": round(math.prod(s["p"] for s in steps), 6), "steps": steps})
    return sorted(ranked, key=lambda x: (-x["share"], -x["p_product"], x["strategy"]))


def harden(model: dict, assets: set[str]) -> dict:
    """What-if: the attacker can no longer take these assets (patched and segmented), so every action that
    would grant control of one of them is removed. Everything else stays as Module 8 wrote it."""
    actions = [a for a in model["actions"] if not any(e["asset"] in assets for e in a["effects"])]
    return {**model, "actions": actions}
