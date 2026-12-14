# Module 10: attack paths, risk scores and results

Module 10 turns the twin graph (Module 6), the action model (Module 8) and the simulation (Module 9) into one
risk report. The report covers:

- each strategy's R with a 95% Wilson interval;
- the worst actor profile;
- structural choke points;
- the NotLine Fig. 3 heatmap;
- ranked attack paths with their CVEs and evidence;
- the aggregate risk score;
- a hardening what-if, re-simulated with Module 9;
- the §7.4 readiness gate C(t).

It uses only the Python standard library. See `CONTRACT.md`.

```bash
# pipeline: ... -> Module 8 (attack-model) -> Module 9 (monte-carlo) -> Module 10
cd risk-report
python3 -m report.main                         # remediation withheld until C(t) >= tau_ready
python3 -m report.main --allow-unready         # give it anyway, labelled provisional
python3 -m report.main --what-if-iterations 0  # report only, no what-if runs
python3 -m unittest -v
```

Output: `data/risk_report.json` (machine-readable) and `data/risk_report.md` (for people, with Mermaid charts).
