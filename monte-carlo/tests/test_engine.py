import random
import unittest

from simulation.engine import attack_path, moves, simulate, walk
from simulation.main import run


def action(aid, src, dst, p, level="user", alpha=1.0):
    return {"action_id": aid, "source": src, "target": dst, "assumed_probability": p, "alpha": alpha,
            "prerequisites": [{"type": "privilege", "asset": src, "at_least": "user"}],
            "effects": [{"type": "privilege", "asset": dst, "level": level}]}


def model(actions):
    """entry -> {web, side}; web -> db. Every path to db goes through web."""
    assets = [{"asset_id": a, "label": a, "noise": 1.0, "priv_level": lvl}
              for a, lvl in (("entry", 2), ("web", 3), ("side", 4), ("db", 5))]
    return {"schema_version": 1, "generated_at": "t", "input_snapshot_id": "s", "assets": assets, "actions": actions,
            "initial_state": {"privileges": {"entry": "user"}},
            "scenario": {"entry": ["entry"], "targets": ["db"]}, "targets_feasible": {"db": True}}


CERTAIN = [action("a1", "entry", "web", 1.0), action("a2", "entry", "side", 1.0), action("a3", "web", "db", 1.0)]


def first_hops(m, strategy):
    """How often each asset is the first move over 4000 one-step walks."""
    rng, options, counts = random.Random(3), moves(m, strategy), {"web": 0, "side": 0}
    for _ in range(4000):
        counts[walk(options, {"entry": "user"}, "db", 1, rng)[1][0]["target"]] += 1
    return counts


class EngineTests(unittest.TestCase):
    def test_certain_actions_always_reach_the_target_through_the_choke_point(self):
        r = simulate(model(CERTAIN), "db", "random", 2000, 8, 0)
        self.assertEqual(r["success_rate"], 1.0)
        self.assertEqual(r["choke_points"], ["web"])
        self.assertEqual(r["traversal"]["web"], 1.0)
        self.assertNotIn("side", r["traversal"])  # a detour is compromised but is not a pivot
        self.assertEqual(r["top_paths"], [{"actions": ["a1", "a3"], "share": 1.0}])
        self.assertEqual(r["distinct_paths"], 1)

    def test_attack_path_drops_detours(self):
        a1, a2, a3 = CERTAIN
        self.assertEqual(attack_path([a2, a1, a3], {"entry": "user"}), [a1, a3])

    def test_success_rate_is_the_product_of_action_probabilities(self):
        m = model([action("a1", "entry", "web", 0.5), action("a3", "web", "db", 0.5)])
        self.assertAlmostEqual(simulate(m, "db", "maxprob", 20000, 8, 1)["success_rate"], 0.25, delta=0.02)

    def test_selection_follows_normalized_utility(self):
        first = first_hops(model(CERTAIN[:2]), "maxpriv")
        self.assertAlmostEqual(first["web"] / 4000, 3 / 7, delta=0.03)  # eq. 8 + 10: PrivLevel 3 vs 4

    def test_stealth_never_takes_a_move_without_traffic(self):
        m = model([action("a1", "entry", "web", 1.0, alpha=0.0), action("a3", "web", "db", 1.0)])
        self.assertEqual(simulate(m, "db", "stealth", 500, 8, 0)["success_rate"], 0.0)
        self.assertEqual(simulate(m, "db", "maxprob", 500, 8, 0)["success_rate"], 1.0)

    def test_moves_that_raise_nothing_are_not_neighbours(self):
        m = model([action("a1", "entry", "entry", 1.0), action("a3", "web", "db", 1.0)])
        self.assertEqual(walk(moves(m, "random"), {"entry": "user"}, "db", 8, random.Random(0)), (False, []))

    def test_lmax_cuts_the_walk(self):
        self.assertEqual(simulate(model(CERTAIN[::2]), "db", "random", 100, 1, 0)["success_rate"], 0.0)

    def test_run_is_reproducible_and_validates_input(self):
        self.assertEqual(run(model(CERTAIN), 300, None, 7)["results"][0]["top_paths"],
                         run(model(CERTAIN), 300, None, 7)["results"][0]["top_paths"])
        with self.assertRaises(ValueError):
            run({**model(CERTAIN), "schema_version": 2}, 10, None, 0)


if __name__ == "__main__":
    unittest.main()
