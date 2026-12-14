"""Panel logic that can go wrong without a browser: settings validation, commands, file moves, wording."""
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from panel import steps, views


class Settings(unittest.TestCase):
    def test_coerces_types_and_fills_defaults(self):
        s = steps.settings_for("m9", {"iterations": "500", "worst_case": "false"})
        self.assertEqual(s["iterations"], 500)
        self.assertFalse(s["worst_case"])
        self.assertEqual(s["lmax"], 32)

    def test_rejects_negative_numbers_and_bad_choices(self):
        with self.assertRaises(ValueError):
            steps.settings_for("m9", {"iterations": -1})
        with self.assertRaises(ValueError):
            steps.settings_for("m8", {"entry_privilege": "god"})
        with self.assertRaises(ValueError):
            steps.settings_for("m9", {"iterations": "many"})

    def test_every_preset_is_valid(self):
        for preset in steps.PRESETS.values():
            for sid, given in preset["steps"]:
                steps.settings_for(sid, given)


class Commands(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        patch = mock.patch.object(steps, "DATA", Path(self.tmp.name))
        patch.start()
        self.addCleanup(patch.stop)
        self.addCleanup(self.tmp.cleanup)

    def test_m8_overlay_keeps_module_config_and_adds_worst_case_run(self):
        s = steps.settings_for("m8", {"entry": "pc1, pc2", "credential_probability": 0.2})
        cmds = steps.STEPS["m8"]["build"](s, steps.paths("lab"))
        config = json.loads((Path(self.tmp.name) / "model.json").read_text())
        self.assertEqual(config["scenario"]["entry"], ["pc1", "pc2"])
        self.assertEqual(config["credential_probability"], 0.2)
        self.assertEqual(len(cmds), 2)
        self.assertIn("--worst-case", cmds[1]["argv"])

    def test_m9_passes_numbers_as_strings(self):
        argv = steps.STEPS["m9"]["build"](steps.settings_for("m9", {"iterations": 7, "worst_case": False}),
                                         steps.paths("lab"))[0]["argv"]
        self.assertEqual(argv[argv.index("--iterations") + 1], "7")


class Datasets(unittest.TestCase):
    def test_lab_paths_are_the_module_defaults(self):
        p = steps.paths("lab")
        self.assertEqual(p["m4"], steps.ROOT / "log-ingestion/data/notline.db")
        self.assertEqual(p["m10"], steps.ROOT / "risk-report/data/risk_report.json")
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(steps, "DATA", Path(tmp)):
            steps.m4_config(steps.settings_for("m4", {}), steps.paths("lab"))
            toml = (Path(tmp) / "m4.toml").read_text()
        self.assertIn('"probe1"', toml)
        self.assertIn('"probe2"', toml)

    def test_a_dataset_stays_in_its_folder_and_never_writes_neo4j(self):
        p = steps.paths("cic-ids2017")
        home = steps.ROOT / "datasets/cic-ids2017"
        for key in ("m4", "m5", "m6", "m7", "m8", "m9", "m10", "work"):
            self.assertTrue(p[key].is_relative_to(home), key)
        argv = steps.sync({"neo4j": True, "include_expired": False}, p)[0]["argv"]
        self.assertIn("--snapshot-only", argv)
        self.assertNotIn("--snapshot-only", steps.sync({"neo4j": True, "include_expired": False},
                                                       steps.paths("lab"))[0]["argv"])

    def test_lab_only_steps_are_refused_for_a_dataset(self):
        self.assertFalse(steps.allowed(steps.STEPS["lab_start"], "cic-ids2017"))
        self.assertTrue(steps.allowed(steps.STEPS["m9"], "cic-ids2017"))
        self.assertFalse(steps.allowed(steps.PRESETS["dataset"], "lab"))
        with self.assertRaises(ValueError):
            steps.paths("nope")


class FreshStart(unittest.TestCase):
    def test_moves_results_aside_and_deletes_nothing(self):
        with tempfile.TemporaryDirectory() as root, mock.patch.object(steps, "ROOT", Path(root)):
            p = steps.paths("lab")
            result = steps.results(p)[0]
            result.parent.mkdir(parents=True)
            result.write_text("events")
            lines = steps.fresh_start(p)
            self.assertFalse(result.exists())
            archived = list(result.parent.glob("archive-*/" + result.name))
            self.assertEqual(archived[0].read_text(), "events")
            self.assertEqual(len(lines), 1)


class Views(unittest.TestCase):
    def test_cvss_vector_in_plain_words(self):
        words = dict(views.explain_vector("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H"))
        self.assertIn("network", words["Reached"])
        self.assertIn("click", words["Victim action"])
        v2 = dict(views.explain_vector("AV:L/AC:H/Au:S/C:P/I:N/A:N"))
        self.assertIn("local", v2["Reached"])
        self.assertEqual(v2["Login needed"], "one login")

    def test_routes_lists_every_simple_chain_to_the_target(self):
        def act(i, src, dst, level="user"):
            return {"action_id": i, "prerequisites": [{"type": "privilege", "asset": src, "at_least": "user"},
                                                      {"type": "reach", "evidence": "observed"}],
                    "effects": [{"asset": dst, "level": level}]}
        model = {"initial_state": {"privileges": {"e": "user"}}, "scenario": {"targets": ["t"]},
                 "actions": [act("et", "e", "t"), act("ea", "e", "a"), act("at", "a", "t"), act("ae", "a", "e"),
                             act("aroot", "a", "a", "root"), act("bt", "b", "t")]}
        found, complete = views.routes(model, lmax=10)
        self.assertTrue(complete)
        self.assertEqual(sorted([a["action_id"] for a in chain] for _, chain in found), [["ea", "at"], ["et"]])
        self.assertEqual([[a["action_id"] for a in c] for _, c in views.routes(model, lmax=1)[0]], [["et"]])
        self.assertFalse(views.routes(model, lmax=10, cap=1)[1])  # capped: says the list is incomplete

    def test_insights_without_any_result(self):
        with mock.patch.object(views, "load", return_value=None):
            out = views.insights()
        self.assertEqual(out[0]["level"], "info")
        self.assertIn("No results yet", out[0]["text"])


if __name__ == "__main__":
    unittest.main()


class Replay(unittest.TestCase):
    """The graph explorer's JavaScript walk follows the M9 rules (run under node when it is installed)."""

    def test_certain_steps_reach_the_target_and_a_zero_chance_step_ends_the_walk(self):
        import shutil
        import subprocess
        node = shutil.which("node")
        if not node:
            self.skipTest("node not installed")
        script = """
const { replayWalks } = require(process.argv[1]);
const act = (id, s, t, p, alpha) => ({ id, sid: s, tid: t, p, alpha, needs: [[s, "user"]], effects: [[t, "user"]] });
const assets = ["e", "a", "t"].map((x) => ({ asset_id: x, noise: 1, priv_level: 1 }));
const model = (actions) => ({ actions, assets, initial: { e: "user" } });
const sure = replayWalks(model([act("ea", "e", "a", 1, 1), act("at", "a", "t", 1, 1)]), "t", "maxprob", 5, 1);
const never = replayWalks(model([act("et", "e", "t", 0, 1)]), "t", "random", 3, 1);
const quiet = replayWalks(model([act("et", "e", "t", 1, 0)]), "t", "stealth", 1, 1);
console.log(JSON.stringify({
  sure: sure.map((w) => [w.reached, w.steps.map((s) => s.action.id).join(">")]),
  never: never.map((w) => [w.end, w.steps.length]), quiet: quiet[0].end }));
"""
        out = subprocess.run([node, "-e", script, str(Path(__file__).parents[1] / "panel/static/replay.js")],
                             capture_output=True, text=True, check=True).stdout
        r = json.loads(out)
        self.assertEqual(r["sure"], [[True, "ea>at"]] * 5)
        self.assertEqual(r["never"], [["failed", 1]] * 3)
        self.assertEqual(r["quiet"], "stuck")  # stealth will not take a link with no traffic (alpha 0)
