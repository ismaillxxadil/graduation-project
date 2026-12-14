"""python3 -I datasets/cic-ids2017/test_score.py: the scorer on a tiny made-up twin (no real data)."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from score import score, version_match  # noqa: E402

TRUTH = {"hosts": {"10.0.0.1": {"role": "dc", "os": "Windows", "os_version": "Server 2016"},
                   "10.0.0.2": {"role": "web", "os": "Linux", "os_version": "Ubuntu 16.04"},
                   "10.0.0.3": {"role": "pc", "os": "Windows", "os_version": "7"}},
         "attacks": [{"day": "mon", "name": "ssh", "from": "9.9.9.9", "to": ["10.0.0.2"], "ports": [22],
                      "cve": "CVE-1"},
                     {"day": "mon", "name": "bot", "from": "9.9.9.9", "to": ["10.0.0.3", "all"], "ports": []}]}
GRAPH = {"assets": [{"asset_id": "a1", "ips": ["10.0.0.1"], "os": "Windows", "os_flavor": "7 or 8"},
                    {"asset_id": "a2", "ips": ["10.0.0.2"], "os": "Linux", "os_flavor": "Ubuntu 16.04"},
                    {"asset_id": "x", "ips": ["9.9.9.9"], "os": "unknown"},
                    {"asset_id": "g", "ips": ["10.0.0.9"], "ghost": True}],
         "services": [{"asset_id": "a2", "port": 22}],
         "observed_edges": [{"source": "x", "target": "a2"}], "attempted_edges": []}


class Score(unittest.TestCase):
    def test_version_words(self):
        self.assertFalse(version_match("Ubuntu", "Ubuntu 16.04"))        # no number is no version
        self.assertTrue(version_match("Ubuntu 16.04", "Ubuntu 16"))
        self.assertFalse(version_match("Ubuntu 14.04", "Ubuntu 16"))
        self.assertTrue(version_match("10", "10 Pro 32-bit"))
        self.assertTrue(version_match("Vista", "Vista"))
        self.assertFalse(version_match("7 or 8", "Server 2016"))
        self.assertIsNone(version_match(None, "7"))

    def test_counts_hosts_os_and_attacks(self):
        r = score(TRUTH, GRAPH, {"observed": {"reachable": {"a2": "user"}}},
                  {"vulnerabilities": [{"asset_id": "a2", "cve": "CVE-1"}]}, None)
        self.assertEqual(r["nodes"]["detected"], 2)
        self.assertEqual(r["nodes"]["missing"], ["10.0.0.3"])
        self.assertEqual(r["nodes"]["extra"], ["9.9.9.9"])  # the ghost is not counted
        self.assertEqual(r["os"]["family_correct_of_labelled"], 2)
        self.assertEqual(r["os"]["version_correct"], 1)
        ssh, bot = r["attacks"]  # "all" is skipped: it is not one host
        self.assertTrue(ssh["traffic_seen"] and ssh["service_known"] and ssh["cve_found"])
        self.assertTrue(ssh["reachable_observed"])
        self.assertFalse(bot["victim_in_twin"])
        self.assertIsNone(bot["service_known"])


if __name__ == "__main__":
    unittest.main()
