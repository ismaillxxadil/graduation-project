import contextlib
import io
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from report.analysis import aggregate_risk, fit_discovery, harden, rank_paths, readiness, wilson
from report.main import ROOT, build, check, main

DAY_US = 86_400_000_000
CONFIG = {"tau_ready": 0.95, "high_risk_path": 0.8, "max_candidates": 5, "criticality": {}}


def action(aid, src, dst, p, alpha=1.0):
    return {"action_id": aid, "kind": "exploit_remote", "source": src, "target": dst, "port": 80,
            "cves": [{"cve": f"CVE-0-{aid}", "p": p}], "assumed_probability": p, "alpha": alpha,
            "prerequisites": [{"type": "privilege", "asset": src, "at_least": "user"},
                              {"type": "reach", "evidence": "observed"}],
            "effects": [{"type": "privilege", "asset": dst, "level": "user"}]}


def model(actions, feasible=True):
    """entry -> {web, side}; web -> db, so web is the only way to the target."""
    assets = [{"asset_id": a, "label": a, "noise": 1.0, "priv_level": lvl, "priv_level_basis": "test"}
              for a, lvl in (("entry", 2), ("web", 3), ("side", 4), ("db", 5))]
    return {"schema_version": 1, "generated_at": "m1", "input_snapshot_id": "s", "assets": assets, "actions": actions,
            "initial_state": {"privileges": {"entry": "user"}}, "assumptions": {"x": "a labelled assumption"},
            "scenario": {"entry": ["entry"], "targets": ["db"]}, "targets_feasible": {"db": feasible}}


PATHS = [action("a1", "entry", "web", 0.5), action("a2", "entry", "side", 0.9), action("a3", "web", "db", 0.5)]


def graph(times_days=(0, 0.5, 1, 1.5), end_days=30):
    return {"snapshot_id": "s", "capture_start_us": 1, "capture_end_us": 1 + int(end_days * DAY_US),
            "assets": [{"asset_id": str(i), "first_seen_us": 1 + int(t * DAY_US)} for i, t in enumerate(times_days)]}


def simulate(m, seed=0, iterations=4000):
    """Module 9 through its command line, as Module 10 uses it."""
    with tempfile.TemporaryDirectory() as tmp:
        (Path(tmp) / "m.json").write_text(json.dumps(m))
        subprocess.run([sys.executable, "-m", "simulation.main", "--model", f"{tmp}/m.json", "--out", f"{tmp}/s.json",
                        "--iterations", str(iterations), "--seed", str(seed)],
                       cwd=ROOT / "monte-carlo", check=True, capture_output=True)
        return json.loads((Path(tmp) / "s.json").read_text())


class AnalysisTests(unittest.TestCase):
    def test_fix_first_lists_each_hosts_top_cves_in_module7_order_and_counts_all(self):
        from report.main import TOP_CVES, fix_first
        rec = lambda cve, p, kev=None, applicable="verified": {"asset_id": "h", "cve": cve, "priority": p, "kev": kev,
                                                              "applicable": applicable, "cvss": {"base_score": 5.0}}
        g = {"assets": [{"asset_id": "h", "hostnames": ["web"], "ips": ["10.0.0.1"]}],
             "vulnerabilities": [rec(f"C-{i}", i + 2) for i in range(TOP_CVES + 3)]
                                + [rec("C-kev", 1, kev="2022-01-10"), rec("C-kev", 1), rec("C-maybe", 1, applicable="possible")]}
        [host] = fix_first(g, {"C-3"})
        self.assertEqual((host["label"], host["verified"], host["known_exploited"], host["in_attack_model"]), ("web", TOP_CVES + 4, 1, 1))
        self.assertEqual([c["cve"] for c in host["top"]], ["C-kev"] + [f"C-{i}" for i in range(TOP_CVES - 1)])

    def test_wilson_is_informative_at_zero_successes(self):
        low, high = wilson(0, 100_000)
        self.assertEqual(low, 0.0)
        self.assertAlmostEqual(high, 3.84 / 100_000, delta=1e-6)
        low, high = wilson(50, 100)
        self.assertLess(low, 0.5)
        self.assertGreater(high, 0.5)

    def test_fit_recovers_a_known_hypoexponential(self):
        ts = [t / 4 for t in range(0, 80)]
        ys = [20 - (12 * 2.718281828 ** (-2 * t) + 8 * 2.718281828 ** (-0.2 * t)) for t in ts]
        f = fit_discovery(ts, ys)
        self.assertAlmostEqual(f["alpha1"] + f["alpha2"], 20, delta=0.3)
        self.assertGreater(f["r2"], 0.999)

    def test_readiness_converges_only_when_discovery_levels_off(self):
        self.assertEqual(readiness(graph(), 0.95)["status"], "converged")
        late = readiness(graph(times_days=(0, 5, 10, 15, 20, 25, 29.9), end_days=30), 0.95)
        self.assertEqual(late["status"], "unstable")
        self.assertIn("reason", late)
        self.assertEqual(readiness(graph(times_days=(0, 1)), 0.95)["status"], "insufficient_data")

    def test_harden_removes_only_actions_that_grant_the_asset(self):
        self.assertEqual([a["action_id"] for a in harden(model(PATHS), {"web"})["actions"]], ["a2", "a3"])

    def test_aggregate_risk_ignores_the_entry(self):
        crit = {"entry": (2, ""), "web": (3, "")}
        self.assertEqual(aggregate_risk({"entry": 1.0, "web": 0.5}, crit, {"entry"}), 1.5)

    def test_paths_are_ranked_and_flagged(self):
        results = [{"strategy": "maxprob", "top_paths": [{"actions": ["a1", "a3"], "share": 0.9}]},
                   {"strategy": "random", "top_paths": [{"actions": ["a1", "a3"], "share": 0.4}]}]
        ranked = rank_paths(results, {a["action_id"]: a for a in PATHS}, {}, 0.8)
        self.assertEqual([(p["strategy"], p["high_risk"]) for p in ranked], [("maxprob", True), ("random", False)])
        self.assertEqual(ranked[0]["p_product"], 0.25)
        self.assertEqual(ranked[0]["steps"][0]["cve"], "CVE-0-a1")


class ReportTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.model = model(PATHS)
        cls.sim = simulate(cls.model)

    def report(self, sim=None, what_if=0, m=None):
        doc = build(graph(), {"observed": (m or self.model, sim or self.sim)}, CONFIG, False, what_if)
        return doc["modes"][0]

    def test_inputs_from_another_graph_or_model_are_rejected(self):
        with self.assertRaises(ValueError):
            check({"snapshot_id": "other"}, self.model, self.sim)
        with self.assertRaises(ValueError):
            check({"snapshot_id": "s"}, {**self.model, "generated_at": "m2"}, self.sim)

    def test_report_names_the_choke_point_and_bounds_every_rate(self):
        t = self.report()["targets"][0]
        self.assertEqual(t["choke_points"]["structural"], ["web"])
        self.assertAlmostEqual(t["headline"]["success_rate"], 0.25, delta=0.03)
        for s in t["strategies"]:
            self.assertLessEqual(s["ci95"][0], s["success_rate"])
            self.assertGreaterEqual(s["ci95"][1], s["success_rate"])
        self.assertEqual({h["label"] for h in t["heatmap"][:2]}, {"db", "web"})  # P_t = 1 leads the heatmap

    def test_same_seed_same_report_other_seed_other_numbers(self):
        strip = lambda m: json.dumps(m["targets"], sort_keys=True)  # all but the generation times
        self.assertEqual(strip(self.report()), strip(self.report(sim=simulate(self.model))))
        other = self.report(sim=simulate(self.model, seed=1))
        self.assertNotEqual(strip(self.report()), strip(other))

    def test_infeasible_target_is_still_reported_with_an_upper_bound(self):
        m = model(PATHS[:2], feasible=False)
        t = self.report(sim=simulate(m), m=m)["targets"][0]
        self.assertFalse(t["feasible"])
        self.assertEqual(t["headline"]["success_rate"], 0.0)
        self.assertGreater(t["headline"]["ci95"][1], 0.0)
        self.assertEqual(t["choke_points"]["structural"], [])

    def test_hardening_the_choke_point_removes_the_risk(self):
        rem = self.report(what_if=2000)["remediation"]
        self.assertEqual(rem["status"], "computed")
        best = rem["single"][0]
        self.assertEqual(best["harden"], ["web"])
        self.assertEqual(best["reduction"]["db"]["success_rate_cut"], 1.0)

    def test_remediation_is_withheld_until_the_twin_converges(self):
        doc = build(graph(times_days=(0, 5, 10, 15, 20, 25, 29.9)), {"observed": (self.model, self.sim)},
                    CONFIG, False, 2000)
        self.assertEqual(doc["modes"][0]["remediation"]["status"], "withheld")

    def test_cli_writes_both_files_and_fails_cleanly_on_missing_input(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            (d / "g.json").write_text(json.dumps(graph()))
            (d / "c.json").write_text(json.dumps(CONFIG))
            (d / "attack_model.json").write_text(json.dumps(self.model))
            (d / "simulation.json").write_text(json.dumps(self.sim))
            args = ["--graph", str(d / "g.json"), "--config", str(d / "c.json"), "--attack-dir", tmp,
                    "--simulation-dir", tmp, "--out-dir", str(d / "out"), "--what-if-iterations", "0"]
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(main(args), 0)
            self.assertIn("```mermaid", (d / "out/risk_report.md").read_text())
            self.assertEqual(json.loads((d / "out/risk_report.json").read_text())["schema_version"], 1)
            (d / "simulation.json").unlink()
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(main(args), 1)


if __name__ == "__main__":
    unittest.main()
