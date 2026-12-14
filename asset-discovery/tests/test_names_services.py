"""Hostnames (DHCP, DNS, NTLM), confirmed services (known_services) and network-agnostic scopes."""

import json
import tempfile
import unittest
from pathlib import Path

from discovery.engine import run
from discovery.export import snapshot, write_snapshot
from discovery.rules import names_rule, scope_for
from test_fixes import T0, FakeModule4

PC = "10.10.10.120"
WEB = "10.10.20.20"


class NamesAndServicesTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        root = Path(self.tmp.name)
        self.m4 = FakeModule4(root / "notline.db")
        self.state = str(root / "module5.db")

    def tearDown(self):
        self.tmp.cleanup()

    def dns(self, seen, query, answers, rcode="NOERROR"):
        self.m4.add("protocol_observation", seen, {
            "src_ip": PC, "dst_ip": "10.10.10.2", "src_port": 5000, "dst_port": 53, "protocol": "dns",
            "fields": {"query": query, "qtype_name": "A", "rcode_name": rcode, "answers": answers}})

    def snap(self):
        run(str(self.m4.path), self.state)
        return snapshot(self.state)

    def hostnames(self):
        return {row["ip"]: row["hostname"] for row in self.snap()["addresses"]}

    def test_dns_answer_names_an_address_seen_later_but_creates_no_asset(self):
        self.dns(T0, "Frontend.Enterprise.Local.", [WEB, "cname.example"])
        self.assertEqual(self.snap()["assets"], [])
        self.m4.flow(T0 + 1, src=PC, dst=WEB)
        self.assertEqual(self.hostnames()[WEB], "frontend.enterprise.local")

    def test_failed_lookup_names_nothing(self):
        self.dns(T0, "web1", [WEB], rcode="NXDOMAIN")
        self.m4.flow(T0 + 1, src=PC, dst=WEB)
        self.assertIsNone(self.hostnames()[WEB])

    def test_name_a_host_gives_itself_beats_a_dns_name(self):
        self.m4.add("dhcp_observation", T0, {"client_mac": "aa:bb:cc:00:00:09", "assigned_ip": PC,
                                             "message_types": ["REQUEST", "ACK"], "hostname": "PC1"})
        self.dns(T0 + 1, "workstation.enterprise.local", [PC])
        self.assertEqual(self.hostnames()[PC], "pc1")

    def test_ntlm_names_client_and_server(self):
        self.m4.flow(T0, src=PC, dst="10.10.35.40", dst_port=445, service_hints=["smb"])
        self.m4.add("protocol_observation", T0 + 1, {
            "src_ip": PC, "dst_ip": "10.10.35.40", "src_port": 46232, "dst_port": 445, "protocol": "ntlm",
            "fields": {"hostname": "PC1", "server_nb_computer_name": "FILES1",
                       "server_dns_computer_name": "files1"}})
        self.assertEqual(self.hostnames(), {PC: "pc1", "10.10.35.40": "files1"})

    def test_streamed_snapshot_file_equals_the_snapshot(self):
        self.dns(T0, "web1.enterprise.local", [WEB])
        self.m4.flow(T0 + 1, src=PC, dst=WEB, dst_port=80, service_hints=["http"])
        expected = self.snap()
        path = Path(self.tmp.name) / "snapshot.json"
        write_snapshot(self.state, str(path))
        written = json.loads(path.read_text())
        self.assertTrue(written["events"] and written["changes"] and written["assets"])
        self.assertNotIn("data", written["events"][0])
        self.assertEqual({k: v for k, v in written.items() if k != "generated_at"},
                         {k: v for k, v in expected.items() if k != "generated_at"})

    def test_known_service_is_confirmed_and_never_downgraded(self):
        self.m4.add("service_observation", T0, {"host_ip": "10.10.30.10", "port": 5432, "transport": "tcp",
                                                "services": ["POSTGRESQL"]})
        self.m4.flow(T0 + 1, src="10.10.25.30", dst="10.10.30.10", dst_port=5432, service_hints=[])
        [service] = self.snap()["services"]
        self.assertEqual((service["port"], service["protocol"], service["state"]),
                         (5432, "postgresql", "confirmed"))

    def test_other_protocol_logs_are_processed_without_state(self):
        self.m4.add("protocol_observation", T0, {"src_ip": PC, "dst_ip": WEB, "src_port": 1, "dst_port": 80,
                                                 "protocol": "http", "fields": {"host": "web1"}})
        snap = self.snap()
        self.assertEqual((snap["assets"], snap["events"][0]["disposition"]), ([], "processed"))

    def test_scope_does_not_depend_on_one_network(self):
        self.assertEqual([scope_for(ip) for ip in ("10.10.20.20", "192.168.1.5", "fd00::1", "8.8.8.8", None)],
                         ["internal", "internal", "internal", "external", "unscoped"])

    def test_names_rule_ignores_names_that_are_not_hostnames(self):
        data = {"protocol": "dns", "fields": {"query": "bad name!", "rcode_name": "NOERROR", "answers": [WEB]}}
        self.assertEqual(names_rule(data), [])


if __name__ == "__main__":
    unittest.main()
