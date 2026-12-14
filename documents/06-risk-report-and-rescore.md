# 6. Module 10 risk report, a full re-run, and the new score

## 1. The problem

Modules 8 and 9 produced numbers, but nothing turned them into a result a person can act on.
NotLine §7–§9 asks for five things:

- a **readiness gate** (§7.4): no prescriptive report until the twin's completeness C(t) ≥ 0.95;
- a **heatmap** of traversal probability P_t with choke points at P_t > 0.8 (Fig. 3);
- **high-risk attack paths**, with P(path) > 0.8 (§9.2);
- an **"operational impact"** figure: hardening a few critical assets cuts the aggregate risk score by X%;
- one rule above all: **a simulated success is not a real intrusion.**

The Module 10 design document also asks that the same seed gives the same results, that every
number is traceable to its evidence, and that every assumption is stated.

## 2. What we changed

| Where | What |
|---|---|
| `risk-report/` (new, Module 10) | `report/analysis.py` (pure functions), `report/main.py` (CLI, validation, what-if), `report/render.py` (Markdown + Mermaid), `config/report.json`, 13 tests, `CONTRACT.md`, `README.md` |
| `scripts/test-all.sh` | runs the Module 10 tests too |

No other module changed. Module 10 reads files and calls Module 9 through its command line.

## 3. How it works

1. **Check the inputs.** The graph, attack model and simulation must carry the same snapshot id,
   and the simulation must belong to that exact attack model. Otherwise the report stops.
2. **Readiness (§7.2, §7.4).**
   - Fit D(t), the number of assets discovered by day t, to the hypoexponential
     `Ntot − (α1e^−β1t + α2e^−β2t)`.
   - Compute C(t) = discovered / (α1 + α2).
   - Below 0.95 the twin is `unstable`. The remediation is then withheld, or marked
     `provisional` with `--allow-unready`.
3. **Per target and actor profile:**
   - R with a 95% Wilson interval, which stays useful at 0 successes: the upper bound is about 3.84/N;
   - the worst profile as the headline, since any successful profile shows a weakness (§6.1);
   - **structural choke points**: assets with P_t > 0.8 under every profile that succeeds.
4. **Heatmap.** For each asset it shows P_t and the share of walks that compromise it, per
   profile. It is drawn as a table and as a colour-coded Mermaid graph.
5. **Ranked paths.** Each path is ranked by its share of successful walks. Each step names the
   CVE, its probability, the reach evidence and any label such as `assumed`.
6. **Aggregate risk.** Σ P(compromised) · criticality, where criticality is NotLine's PrivLevel.
7. **What-if (§8.4).**
   - Harden each asset on the attack paths: remove every action that would grant it.
   - Re-run Module 9 with the same seed.
   - Then harden the best ones together.
   - Report the cut in R and in aggregate risk.

## 4. How to run and check it

The whole pipeline, from the repository root, with the lab running:

```bash
(cd log-ingestion && python3 -m logingest run --once)
(cd asset-discovery && python3 -m discovery.main --snapshot data/snapshot.json)
(cd twin-graph && .venv/bin/python -m graph.main sync)
(cd vuln-enrichment && python3 -m enrich.main)
(cd twin-graph && .venv/bin/python -m graph.main sync)
(cd attack-model && python3 -m attack.main && python3 -m attack.main --worst-case)
(cd monte-carlo && python3 -m simulation.main \
   && python3 -m simulation.main --model ../attack-model/data/attack_model.worst_case.json \
                                 --out data/simulation.worst_case.json)
(cd risk-report && python3 -m report.main --allow-unready)
bash scripts/test-all.sh
bash network/verify-lab.sh
```

Read `risk-report/data/risk_report.md`. Its Mermaid charts render on GitHub and in VS Code.

## 5. Results and limits

**Run of 2026-12-13.**

- All 186 unit tests pass, 5 skipped (13 of them are Module 10's).
- The lab check passes 45 of 45.
- The twin: 19 assets, 12 services, 324 CVE records.
- Entry pc1, target db1 (db.enterprise.local).
- N = 100 000 walks per profile, seed 0.

| | Observed (verified CVEs only) | Worst case ('possible' CVEs counted, labelled) |
|---|---|---|
| Target reachable (Module 8) | no | yes |
| R maxprob | 0 (95% CI up to 3.8e‑5) | 0.0305 |
| R stealth | 0 | **0.0578** (0.0563–0.0592), the worst profile |
| R maxpriv | 0 | 0.0297 |
| R random | 0 | 0.0247 |
| Structural choke points | none | web1, app1 (P_t = 1.0 for every profile) |
| Most likely path | none | pc1 → web1 (nginx CVE-2021-23017) → app1 (Node.js CVE-2014-3744, *assumed*) → db1 (PostgreSQL CVE-2026-6464, or a reused login) |
| Aggregate risk, worst profile | 4.70 | 4.97 |
| Best single hardening | srv1 (10.10.35.10): aggregate risk −39.6% | web1: R to db1 −100%, aggregate risk −11.2% |
| Best combination | srv1 + files1: −63%; with web1 too: −100% | web1 + app1: R −100% |

**What this means.**

- On verified evidence alone, db1 cannot be reached from pc1. The 0 is backed by 400 000 walks.
- db1 becomes reachable only if app1's Express runs a vulnerable Node.js, which is not proven.
  Even then, the only way in is web1 → app1, so **web1 and app1 are the choke points to fix**.
  Hardening either one alone removes every path to db1.
- No path has a share above 0.8, so no path is "high risk" by §9.2. Two paths, with a PostgreSQL
  CVE or a reused login as the last step, split the successes about 55/45 under every profile.
- Our "operational impact" matches the kind of figure NotLine gives (patching 5 critical assets
  cut risk by 40%):
  - hardening srv1 alone cuts the aggregate risk by 40%;
  - hardening srv1, files1 and web1 removes all of it.

**Readiness is `unstable`, and that is the honest answer.** The lab ran in separate sessions
over 21 days, and new assets (the routers, found by ARP) appeared minutes before the last
capture ended. The discovery curve has not levelled off, so C(t) = 0.004. The remediation is
therefore labelled *provisional*. A longer capture of the lab running uninterrupted would let
C(t) reach 0.95.

**Limits.**

- Module 9 keeps the top 5 paths per profile, not a trace of every trial.
- The readiness clock counts the time the lab was switched off.
- The what-if hardens whole assets. It does not patch single CVEs.
- CVSS exploitability is a ranking weight, not a measured probability, so R compares exposures.
  It does not forecast an attack.

### Score against NotLine (out of 100)

| Part of the paper | Before | Now | Why |
|---|---|---|---|
| §4 Asset discovery | 17 | 17 | unchanged |
| §4.2 Passive fingerprinting | 16 | 16 | unchanged |
| §5 Twin graph | 17 | 17 | unchanged |
| §6 Strategies, Algorithm 1 | 18 | 18 | unchanged |
| §7–9 Readiness, heatmap, paths, impact | 13 | 17 | readiness gate with C(t), Fig. 3 heatmap, §9.2 path ranking, operational-impact what-if, CIs |
| **Total** | **81** | **85** | |

The points still missing are in §7–9. We have no long continuous capture, so C(t) never
converges. The paper's own lab is larger, and its multi-entry scenarios are not reproduced.
