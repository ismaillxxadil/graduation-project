"""Module 10: the risk report as Markdown, with a Mermaid heatmap in the style of NotLine Fig. 3."""

from __future__ import annotations

TITLES = {"observed": "Observed model", "worst_case": "Worst case (labelled 'possible' CVEs counted)"}
STRATEGIES = ("maxprob", "stealth", "maxpriv", "random")


def pct(x: float | None) -> str:
    return "-" if x is None else f"{x * 100:.1f}%"


def num(x: float) -> str:
    """4 decimals, or 2 significant digits when that would print a non-zero bound as 0.0000."""
    return f"{x:.4f}" if x == 0 or x >= 5e-5 else f"{x:.1e}"


def ci(c: list[float]) -> str:
    return f"{num(c[0])} – {num(c[1])}"


def heat_class(pt: float) -> str:
    return "hot" if pt > 0.8 else "warm" if pt > 0.5 else "mild" if pt > 0 else "cold"


def mermaid(t: dict, entry: list[str]) -> list[str]:
    """Nodes coloured by P_t under the headline strategy; thick arrows are the top attack path."""
    s = t["headline"]["strategy"]
    names = {h["label"]: f"n{i}" for i, h in enumerate(t["heatmap"])}
    for e in entry:
        names.setdefault(e, f"n{len(names)}")
    lines = ["```mermaid", "flowchart LR"]
    for h in t["heatmap"]:
        pt = h["traversal"][s]
        lines.append(f'  {names[h["label"]]}["{h["label"]}<br/>P_t={pt:.2f} · crit {h["criticality"]}"]:::{heat_class(pt)}')
    for e in entry:
        lines.append(f'  {names[e]}(["{e} (entry)"]):::entry')
    top = next((p for p in t["path_ranking"] if p["strategy"] == s), None)
    edges = {(st["source"], st["target"]) for p in t["path_ranking"] for st in p["steps"]}
    bold = {(st["source"], st["target"]) for st in top["steps"]} if top else set()
    for a, b in sorted(edges):
        if a in names and b in names:
            lines.append(f"  {names[a]} {'==>' if (a, b) in bold else '-->'} {names[b]}")
    lines += ["  classDef hot fill:#d62728,color:#fff", "  classDef warm fill:#ff7f0e,color:#000",
              "  classDef mild fill:#ffdd57,color:#000", "  classDef cold fill:#1f77b4,color:#fff",
              "  classDef entry fill:#2ca02c,color:#fff", "```"]
    return lines


def steps_text(steps: list[dict]) -> str:
    out = []
    for st in steps:
        how = st["kind"] + (f" :{st['port']}" if st["port"] else "")
        if st["cve"]:
            how += f" {st['cve']}" + (" (assumed)" if st["cve_assumption"] else "")
        out.append(f"{st['source']} → {st['target']} [{how}, p={st['p']:.2f}, reach {st['reach']}]")
    return "<br/>".join(out)


def target_md(t: dict, entry: list[str]) -> list[str]:
    lines = [f"### Target: {t['label']} (criticality {t['criticality']}, {t['criticality_basis']})", ""]
    if not t["feasible"]:
        lines += ["Module 8 found **no feasible attack** on this target: no chain of actions reaches it. "
                  "The 95% upper bound below is what N walks with zero successes can rule out.", ""]
    lines += ["| Actor profile (§6.1) | R | 95% CI (Wilson) | ± relative | Mean path length | Choke points (P_t > 0.8) |",
              "|---|---|---|---|---|---|"]
    labels = {h["asset_id"]: h["label"] for h in t["heatmap"]}
    for s in t["strategies"]:
        chokes = ", ".join(labels.get(a, a) for a in s["choke_points"]) or "-"
        lines.append(f"| {s['strategy']} | {s['success_rate']:.4f} | {ci(s['ci95'])} | {pct(s['relative_half_width'])} "
                     f"| {s['mean_path_length'] or '-'} | {chokes} |")
    structural = ", ".join(labels.get(a, a) for a in t["choke_points"]["structural"]) or "none"
    lines += ["", f"**Worst actor profile:** {t['headline']['strategy']}, R = {t['headline']['success_rate']:.4f} "
                  f"({ci(t['headline']['ci95'])}). **Structural choke points** (a choke point for every profile "
                  f"that succeeds): {structural}.", "",
              "**Aggregate risk score** Σ P(compromised)·criticality: " +
              ", ".join(f"{k} {v:.3f}" for k, v in t["aggregate_risk"].items()), "",
              "#### Heatmap (P_t = share of successful attack paths through the asset; C = share of all walks that take it)", "",
              "| Asset | Crit | " + " | ".join(f"P_t {s}" for s in STRATEGIES) + " | " +
              " | ".join(f"C {s}" for s in STRATEGIES) + " |", "|---|---|" + "---|" * 8]
    for h in t["heatmap"]:
        lines.append(f"| {h['label']} | {h['criticality']} | " +
                     " | ".join(f"{h['traversal'].get(s, 0):.3f}" for s in STRATEGIES) + " | " +
                     " | ".join(f"{h['compromised'].get(s, 0):.3f}" for s in STRATEGIES) + " |")
    lines += [""] + mermaid(t, entry) + [""]
    if t["path_ranking"]:
        lines += ["#### Ranked attack paths (share of successful walks; high risk = share > 0.8, §9.2)", "",
                  "| # | Profile | Share | High risk | Π p | Steps |", "|---|---|---|---|---|---|"]
        for i, p in enumerate(t["path_ranking"][:12], 1):
            lines.append(f"| {i} | {p['strategy']} | {p['share']:.3f} | {'yes' if p['high_risk'] else 'no'} "
                         f"| {p['p_product']:.4f} | {steps_text(p['steps'])} |")
        lines.append("")
    return lines


def remediation_md(rem: dict, targets: dict[str, str]) -> list[str]:
    lines = ["### Remediation what-if (NotLine §8.4, 'Operational impact')", ""]
    if rem["status"] in ("skipped", "withheld"):
        return lines + [f"Status: **{rem['status']}**: {rem['reason']}.", ""]
    if rem["status"] == "provisional":
        lines += ["Status: **provisional**: the twin has not converged (C(t) < τ_ready), so assets not yet "
                  "discovered could open other paths.", ""]
    lines += [f"Each row removes every action that would give the attacker the hardened asset(s), then re-runs "
              f"Module 9 with N = {rem['iterations']} per profile. Values are the worst profile, before → after.", "",
              "| Harden | Target | Worst R | Cut | Worst aggregate risk | Cut |", "|---|---|---|---|---|---|"]
    for o in rem["single"] + rem["combined"]:
        for tid, r in o["reduction"].items():
            lines.append(f"| {', '.join(o['harden'])} | {targets.get(tid, tid)} "
                         f"| {r['worst_success_rate'][0]:.4f} → {r['worst_success_rate'][1]:.4f} | {pct(r['success_rate_cut'])} "
                         f"| {r['worst_aggregate_risk'][0]:.3f} → {r['worst_aggregate_risk'][1]:.3f} | {pct(r['aggregate_risk_cut'])} |")
    return lines + [""]


def fix_first_md(hosts: list[dict]) -> list[str]:
    if not hosts:
        return [""]
    lines = ["", "## Fix first: proven CVEs per host", "",
             "Module 7 ranks each host's CVEs: known exploited (CISA KEV catalogue) first, then usable from the "
             "network with no login and no victim action, then CVSS score. Only the top of each list is shown; "
             "every CVE stays in the twin.", "",
             "| Host | Proven CVEs | Known exploited | Used by the attack model | Fix first |", "|---|---|---|---|---|"]
    for h in hosts:
        top = "<br/>".join(f"{c['cve']} ({c['product'] or ''} {c['version'] or ''}, {c['base_score']}"
                           + (", **KEV**" if c["kev"] else "") + (", on attack path" if c["in_attack_model"] else "")
                           + (", needs a victim action" if c["user_interaction"] else "")
                           + ("" if c["attack_vector"] == "network" else f", {c['attack_vector']}") + ")"
                           for c in h["top"])
        lines.append(f"| {h['label']} | {h['verified']} | {h['known_exploited']} | {h['in_attack_model']} | {top} |")
    return lines + [""]


def markdown(doc: dict) -> str:
    r = doc["readiness"]
    lines = ["# Risk report: attack paths, risk scores and results (Module 10)", "",
             f"Generated {doc['generated_at']} from twin snapshot `{doc['input_snapshot_id'][:16]}…`.", "",
             f"> {doc['statement']}", "", "## Summary", "",
             "| Model | Target | Feasible | Worst R (profile) | 95% CI | Structural choke points | Best single hardening |",
             "|---|---|---|---|---|---|---|"]
    for m in doc["modes"]:
        rem = m["remediation"]
        for t in m["targets"]:
            labels = {h["asset_id"]: h["label"] for h in t["heatmap"]}
            best = "-"
            if rem.get("single"):
                o = rem["single"][0]
                cut = o["reduction"][t["target"]]
                best = f"{', '.join(o['harden'])} (R {pct(cut['success_rate_cut'])}, risk {pct(cut['aggregate_risk_cut'])})"
            lines.append(f"| {m['mode']} | {t['label']} | {'yes' if t['feasible'] else 'no'} "
                         f"| {t['headline']['success_rate']:.4f} ({t['headline']['strategy']}) | {ci(t['headline']['ci95'])} "
                         f"| {', '.join(labels.get(a, a) for a in t['choke_points']['structural']) or '-'} | {best} |")
    lines += fix_first_md(doc.get("fix_first", []))
    lines += ["## Readiness of the twin (NotLine §7.4)", ""]
    if r.get("fit"):
        f = r["fit"]
        lines += [f"D(t) = {f['alpha1'] + f['alpha2']:.1f} − ({f['alpha1']:.1f}·e^(−{f['beta1']}t) + "
                  f"{f['alpha2']:.1f}·e^(−{f['beta2']}t)), t in days, R² = {f['r2']}, over {f['points']} points.", ""]
    lines += [f"Status **{r['status']}**: completeness C(t) = {r.get('completeness', '-')} against τ_ready = {r['tau']}"
              f" ({r.get('discovered', 0)} assets discovered over {r.get('observed_days', '-')} days; "
              f"the fit expects {r.get('estimated_total', '-')} in total).", ""]
    if r.get("reason"):
        lines += [f"Why: {r['reason']}.", ""]
    for m in doc["modes"]:
        p = m["parameters"]
        lines += [f"## {TITLES.get(m['mode'], m['mode'])}", "",
                  f"Entry: {', '.join(m['entry'])}. Module 9: N = {p['iterations']} walks per profile, seed {p['seed']}, "
                  f"L_max {p['lmax']}; {p['failure']}.", ""]
        for t in m["targets"]:
            lines += target_md(t, m["entry"])
        lines += remediation_md(m["remediation"], {t["target"]: t["label"] for t in m["targets"]})
        lines += ["### Assumptions behind these numbers (from Module 8)", ""]
        lines += [f"- **{k}**: {v}" for k, v in sorted(m["assumptions"].items())] + [""]
    return "\n".join(lines)
