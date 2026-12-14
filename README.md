# Self-Healing Cybersecurity Digital Twin

A reproduction of NotLine (Baiardi & Sammartino, 2026). Each module is its own folder with its own
README, CONTRACT.md (inputs and outputs), code, `tests/` and `data/` (generated, not committed).
Modules share no code and talk only through files.

| Folder | What it does |
|---|---|
| `network/` | The lab: Containerlab enterprise network with Zeek probes |
| `traffic-generator/` | Benign user traffic for the lab |
| `log-ingestion/` | M4: Zeek logs to normalized observations |
| `asset-discovery/` | M5: hosts, services, software and OS from the observations |
| `twin-graph/` | M6: the twin graph G_t (JSON snapshot and Neo4j) |
| `vuln-enrichment/` | M7: CVEs for the discovered software (NVD + OSV) |
| `attack-model/` | M8: feasible attack actions |
| `monte-carlo/` | M9: attack simulation (Algorithm 1) |
| `risk-report/` | M10: risk scores, paths and readiness |
| `control-panel/` | Web GUI that runs every step and shows the results |
| `datasets/` | Recorded datasets (CIC-IDS2017), run apart from the lab |
| `scripts/` | `test-all.sh` (every test) and `evaluate.py` (lab vs. ground truth) |
| `documents/` | One write-up per solution and the results |

Pipeline: M4 → M5 → M6 → M7 → M6 (attach CVEs) → M8 → M9 → M10. Run it from the control panel
(`cd control-panel && python3 -m panel`) or step by step as each module's README shows.
Tests: `bash scripts/test-all.sh`.
