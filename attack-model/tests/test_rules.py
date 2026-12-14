import json
import unittest
from pathlib import Path

from attack.main import attack_model
from attack.rules import build_actions, closure, cvss_probability, priv_level

MODEL = json.loads((Path(__file__).resolve().parents[1] / "config/model.json").read_text())
RCE = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"


def asset(aid, zone, ip):
    return {"asset_id": aid, "zones": [zone], "ips": [ip], "hostnames": [aid], "ghost": False}


def service(aid, port, protocol="http"):
    return {"service_id": f"{aid}:{port}", "asset_id": aid, "port": port, "transport": "tcp",
            "application_protocol": protocol, "evidence_ids": []}


def vuln(sid, cve, vector, av="network", pr="none", ui=False, applicable="verified", assumption=None):
    return {"target_id": sid, "cve": cve, "applicable": applicable, "assumption": assumption,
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
        "observed_edges": [edge("user1", "web", 80), {**edge("web", "db", 5432), "login_evidence_ids": ["login"]},
                           edge("web", "app", 3000)],
        "attempted_edges": [{"source": "user2", "ip": "10.0.2.1", "port": 5432}],
        "vulnerabilities": [vuln("web:80", "CVE-RCE", RCE),
                            vuln("web:80", "CVE-DOS", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"),
                            vuln("web:80", "CVE-LPE", "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", av="local", pr="low"),
                            vuln("db:5432", "CVE-AUTH", "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", pr="low"),
                            vuln("app:3000", "CVE-NODE", RCE, applicable="possible", assumption="inferred_platform:Express")],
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

    def test_portless_icmp_edge_does_not_break_the_model(self):
        snapshot = net()
        snapshot["observed_edges"].append({**edge("web", "db", None), "transport": "icmp"})
        actions, _ = build_actions(snapshot, MODEL)
        self.assertEqual(len(actions), len(self.actions))

    def test_local_exploit_gives_root(self):
        [action] = self.find("exploit_local", "web", "web")
        self.assertEqual(action["effects"], [{"type": "privilege", "asset": "web", "level": "root"}])

    def test_pr_low_cve_is_not_a_remote_exploit_but_the_login_is_a_credential(self):
        self.assertFalse(self.find("exploit_remote", "web", "db"))
        [login] = self.find("valid_account", "web", "db")
        self.assertEqual(login["assumed_probability"], MODEL["credential_probability"])

    def test_a_login_without_proof_is_no_credential(self):
        snapshot = net()
        snapshot["observed_edges"][1].pop("login_evidence_ids")
        actions, _ = build_actions(snapshot, MODEL)
        self.assertFalse([a for a in actions if a["kind"] == "valid_account"])
        [login] = self.find("valid_account", "web", "db")
        self.assertIn("login", login["evidence_ids"])

    def test_client_cve_is_exploited_from_the_server_the_victim_fetches_from(self):
        snapshot = net()
        ui_rce = vuln("user1:client:Firefox@45.0", "CVE-FF", RCE.replace("UI:N", "UI:R"), ui=True)
        snapshot["vulnerabilities"].append({**ui_rce, "asset_id": "user1", "source": "client_software",
                                            "protocol": "http", "evidence_ids": ["sw"]})
        actions, _ = build_actions(snapshot, MODEL)
        [client] = [a for a in actions if a["kind"] == "exploit_client"]
        self.assertEqual((client["source"], client["target"]), ("web", "user1"))
        self.assertEqual(client["prerequisites"][1]["source"], "user1")     # the victim connected out
        self.assertTrue(client["probability_basis"].endswith("assumed:user_interaction"))
        self.assertLess(client["assumed_probability"], 1.0)                  # UI:R costs probability

    def test_os_cves_count_only_in_worst_case(self):
        snapshot = net()
        snapshot["services"].append(service("db", 445, "smb"))
        snapshot["observed_edges"].append(edge("user1", "db", 445))
        for cve, vector, av, pr in (("CVE-SMB", RCE, "network", "none"),
                                    ("CVE-KERN", "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", "local", "low")):
            snapshot["vulnerabilities"].append({**vuln("db:os", cve, vector, av=av, pr=pr, applicable="possible"),
                                                "asset_id": "db", "source": "os_fingerprint", "evidence_ids": ["os"]})
        observed, _ = build_actions(snapshot, MODEL)
        self.assertFalse([a for a in observed if any(c["cve"] in ("CVE-SMB", "CVE-KERN") for c in a["cves"])])
        worst, _ = build_actions(snapshot, MODEL, worst_case=True)
        [smb] = [a for a in worst if a["kind"] == "exploit_remote" and a["service_id"] == "db:445"
                 and a["source"] == "user1"]
        self.assertEqual(smb["cves"][0]["cve"], "CVE-SMB")
        self.assertFalse([a for a in worst if a["service_id"] == "db:5432" and a["kind"] == "exploit_remote"])
        [kern] = [a for a in worst if a["service_id"] == "db:os"]
        self.assertEqual((kern["kind"], kern["effects"][0]["level"]), ("exploit_local", "root"))

    def test_unresolved_service_gives_no_action_and_says_why(self):
        self.assertFalse([a for a in self.actions if a["target"] == "app"])
        self.assertIn({"service_id": "app:3000", "asset_id": "app", "port": 3000,
                       "reason": "unresolved:unknown_version"}, self.excluded)

    def test_worst_case_uses_possible_cves_labelled_and_down_weighted(self):
        actions, excluded = build_actions(net(), MODEL, worst_case=True)
        [action] = [a for a in actions if (a["kind"], a["target"]) == ("exploit_remote", "app")]
        self.assertEqual(action["assumed_probability"], MODEL["possible_factor"])
        self.assertEqual(action["probability_basis"], "cvss_exploitability:CVE-NODE*possible_factor:inferred_platform:Express")
        self.assertEqual(action["cves"][0]["assumption"], "inferred_platform:Express")
        self.assertNotIn("app:3000", [e["service_id"] for e in excluded])
        self.assertEqual(closure(actions, {"user1": "user"})["app"], "user")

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
        worst = attack_model(net(), self.config(targets=["app"]), worst_case=True)
        self.assertEqual((doc["mode"], worst["mode"], worst["targets_feasible"]), ("observed", "worst_case", {"app": True}))

    def test_priv_level_is_the_highest_of_os_and_services_and_zone_wins(self):
        pc = {**asset("pc", "users", "10.0.0.9"), "os": "Windows"}
        self.assertEqual(priv_level(pc, [], MODEL), (3, "os:Windows"))
        self.assertEqual(priv_level({**pc, "os": "Linux"}, [service("pc", 22, "ssh")], MODEL), (4, "ssh"))
        self.assertEqual(priv_level({**pc, "os": "unknown"}, [], MODEL), (MODEL["priv_level_default"], "default"))
        self.assertEqual(priv_level({**pc, "zones": ["iot"]}, [], MODEL), (1, "zone:iot"))

    def test_graph_without_vulnerabilities_is_refused(self):
        snapshot = {**net(), "vulnerability_layer": {"status": "stale"}}
        with self.assertRaisesRegex(ValueError, "Module 7"):
            attack_model(snapshot, self.config())

    def test_unknown_scenario_asset_is_refused(self):
        with self.assertRaisesRegex(ValueError, "matches no asset"):
            attack_model(net(), self.config(targets=["nope"]))


if __name__ == "__main__":
    unittest.main()
