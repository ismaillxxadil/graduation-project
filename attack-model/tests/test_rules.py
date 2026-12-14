import json
import unittest
from pathlib import Path

from attack.main import attack_model
from attack.rules import build_actions, closure, cvss_probability

MODEL = json.loads((Path(__file__).resolve().parents[1] / "config/model.json").read_text())
RCE = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"


def asset(aid, zone, ip):
    return {"asset_id": aid, "zones": [zone], "ips": [ip], "hostnames": [aid], "ghost": False}


def service(aid, port, protocol="http"):
    return {"service_id": f"{aid}:{port}", "asset_id": aid, "port": port, "transport": "tcp",
            "application_protocol": protocol, "evidence_ids": []}


def vuln(sid, cve, vector, av="network", pr="none", ui=False, applicable="verified"):
    return {"target_id": sid, "cve": cve, "applicable": applicable,
            "cvss": {"version": "3.1", "vector": vector, "attack_vector": av, "privileges_required": pr,
                     "user_interaction": ui}}


def edge(src, dst, port):
    return {"source": src, "target": dst, "port": port, "transport": "tcp", "flows_per_hour": 3.0, "evidence_ids": ["e"]}


def net():
    """user1 -> web (RCE) -> db (needs PR:L, so only a credential works); user2 shares user1's zone."""
    return {
        "snapshot_id": "s",
        "assets": [asset("user1", "users", "10.0.0.1"), asset("user2", "users", "10.0.0.2"),
                   asset("web", "dmz", "10.0.1.1"), asset("db", "data", "10.0.2.1"), asset("app", "app", "10.0.3.1")],
        "services": [service("web", 80), service("db", 5432, "postgresql"), service("app", 3000)],
        "observed_edges": [edge("user1", "web", 80), edge("web", "db", 5432)],
        "attempted_edges": [{"source": "user2", "ip": "10.0.2.1", "port": 5432}],
        "vulnerabilities": [vuln("web:80", "CVE-RCE", RCE),
                            vuln("web:80", "CVE-DOS", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"),
                            vuln("web:80", "CVE-LPE", "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", av="local", pr="low"),
                            vuln("db:5432", "CVE-AUTH", "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", pr="low")],
        "vulnerability_layer": {"status": "attached", "targets": [
            {"target_id": "web:80", "status": "enriched"}, {"target_id": "db:5432", "status": "enriched"},
            {"target_id": "app:3000", "status": "unresolved", "reason": "unknown_version"}]},
    }


class RuleTests(unittest.TestCase):
    def setUp(self):
        self.actions, self.excluded = build_actions(net(), MODEL)

    def find(self, kind, src, dst):
        return [a for a in self.actions if (a["kind"], a["source"], a["target"]) == (kind, src, dst)]

    def test_probability_is_the_scaled_exploitability(self):
        self.assertEqual(cvss_probability({"version": "3.1", "vector": RCE}), 1.0)
        self.assertLess(cvss_probability({"version": "3.1", "vector": RCE.replace("AC:L", "AC:H")}), 1.0)
        self.assertEqual(cvss_probability({"version": "2.0", "vector": "AV:N/AC:L/Au:N/C:C/I:C/A:C"}), 1.0)

    def test_reach_levels(self):
        [observed] = self.find("exploit_remote", "user1", "web")
        [peer] = self.find("exploit_remote", "user2", "web")
        self.assertEqual(observed["prerequisites"][1]["evidence"], "observed")
        self.assertEqual(observed["alpha"], 3.0)
        self.assertEqual((peer["prerequisites"][1]["evidence"], peer["alpha"]), ("zone_peer", 0))

    def test_dos_only_cve_never_gives_control(self):
        [action] = self.find("exploit_remote", "user1", "web")
        self.assertEqual([c["cve"] for c in action["cves"]], ["CVE-RCE"])

    def test_local_exploit_gives_root(self):
        [action] = self.find("exploit_local", "web", "web")
        self.assertEqual(action["effects"], [{"type": "privilege", "asset": "web", "level": "root"}])

    def test_pr_low_cve_is_not_a_remote_exploit_but_the_login_is_a_credential(self):
        self.assertFalse(self.find("exploit_remote", "web", "db"))
        [login] = self.find("valid_account", "web", "db")
        self.assertEqual(login["assumed_probability"], MODEL["credential_probability"])

    def test_unresolved_service_gives_no_action_and_says_why(self):
        self.assertFalse([a for a in self.actions if a["target"] == "app"])
        self.assertIn({"service_id": "app:3000", "asset_id": "app", "port": 3000,
                       "reason": "unresolved:unknown_version"}, self.excluded)

    def test_closure_follows_privileges(self):
        state = closure(self.actions, {"user1": "user"})
        self.assertEqual((state["web"], state["db"]), ("root", "user"))
        self.assertNotIn("app", state)


class ModelTests(unittest.TestCase):
    def config(self, **scenario):
        return {**MODEL, "scenario": {"entry": ["user1"], "entry_privilege": "user", "targets": ["db"], **scenario}}

    def test_target_feasibility_and_state(self):
        doc = attack_model(net(), self.config())
        self.assertEqual(doc["targets_feasible"], {"db": True})
        self.assertEqual(doc["initial_state"]["privileges"], {"user1": "user"})
        self.assertIn("web", doc["initial_state"]["known"])
        self.assertFalse(attack_model(net(), self.config(targets=["app"]))["targets_feasible"]["app"])

    def test_graph_without_vulnerabilities_is_refused(self):
        snapshot = {**net(), "vulnerability_layer": {"status": "stale"}}
        with self.assertRaisesRegex(ValueError, "Module 7"):
            attack_model(snapshot, self.config())

    def test_unknown_scenario_asset_is_refused(self):
        with self.assertRaisesRegex(ValueError, "matches no asset"):
            attack_model(net(), self.config(targets=["nope"]))


if __name__ == "__main__":
    unittest.main()
