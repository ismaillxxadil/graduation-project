import unittest

from discovery.rules import connection_rule, dhcp_rule, login_rule, software_rule


class RuleTests(unittest.TestCase):
    def test_unanswered_connection_is_target_only(self):
        result = connection_rule({
            "src_ip": "10.10.10.112", "dst_ip": "10.10.35.10", "src_port": 40000,
            "dst_port": 22, "transport": "tcp", "conn_state": "S0", "resp_pkts": 0,
            "resp_bytes": 0, "service_hints": [],
        })
        self.assertFalse(result["responder_seen"])
        self.assertFalse(result["service_supported"])

    def test_ftp_data_channel_is_not_a_service(self):
        flow = {"src_ip": "10.0.0.5", "dst_ip": "10.0.0.9", "src_port": 40000, "dst_port": 50123,
                "transport": "tcp", "conn_state": "SF", "resp_pkts": 4, "service_hints": ["ftp-data"]}
        self.assertTrue(connection_rule(flow)["responder_seen"])
        self.assertFalse(connection_rule(flow)["service_supported"])
        self.assertTrue(connection_rule({**flow, "service_hints": ["ftp"]})["service_supported"])

    def test_only_an_accepted_login_is_a_login(self):
        base = {"src_ip": "10.0.0.5", "dst_ip": "10.0.0.9", "dst_port": 445, "protocol": "ntlm"}
        self.assertEqual(login_rule({**base, "fields": {"success": True}}),
                         {"protocol": "ntlm", "source_ip": "10.0.0.5", "target_ip": "10.0.0.9", "target_port": 445})
        self.assertIsNone(login_rule({**base, "fields": {"success": False}}))
        self.assertIsNone(login_rule({**base, "fields": {}}))
        self.assertIsNotNone(login_rule({**base, "protocol": "ssh", "dst_port": 22, "fields": {"auth_success": True}}))
        self.assertIsNone(login_rule({**base, "protocol": "http", "fields": {"success": True}}))

    def test_dhcp_request_is_not_assignment(self):
        result = dhcp_rule({
            "client_mac": "aa:bb:cc:dd:ee:ff", "requested_ip": "10.10.20.20",
            "assigned_ip": None, "hostname": None,
        })
        self.assertEqual(result["requested_ip"], "10.10.20.20")
        self.assertIsNone(result["assigned_ip"])

    def test_software_roles_and_versions_are_unchanged(self):
        version = {"major": 1, "minor": 30, "minor2": 7}
        result = software_rule({
            "host_ip": "10.10.20.20", "host_port": 80, "software_type": "HTTP::SERVER",
            "software_name": "nginx", "version": version, "unparsed_version": "nginx/1.30.7",
        })
        self.assertEqual(result["role"], "server")
        self.assertEqual(result["version"], version)
        self.assertEqual(result["unparsed_version"], "nginx/1.30.7")

    def test_an_embedded_http_library_is_not_a_browser(self):
        ua = "Mozilla/4.0 (compatible; MSIE 6.0; Windows NT 10.0; IDCRL 11.10; App svchost.exe, 10.0.10240.16384, {DF60})"
        row = {"host_ip": "10.0.0.5", "software_type": "HTTP::BROWSER", "software_name": "MSIE", "unparsed_version": ua}
        self.assertEqual(software_rule(row)["role"], "unknown")
        row["unparsed_version"] = "Mozilla/5.0 (Windows NT 6.3; Trident/7.0; rv:11.0) like Gecko"
        self.assertEqual(software_rule(row)["role"], "client")


if __name__ == "__main__":
    unittest.main()
