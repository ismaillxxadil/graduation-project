import json
import unittest

from graph.builder import Zones, build, version_text
from graph.export import graph_snapshot
from graph.vulns import attach_vulnerabilities
from graph.weights import edge_weights
from tests.helpers import HOUR, T0, Snap, small_lab, vuln_evidence


class BuilderTests(unittest.TestCase):
    def setUp(self):
        self.snap, self.ids = small_lab()
        self.model = build(self.snap.doc())

    def asset(self, key):
        return next(a for a in self.model.node_list("Asset") if a["asset_id"] == self.ids[key])

    def test_cross_probe_sightings_count_as_one_flow(self):
        [edge] = [e for e in self.model.edges_of("COMMUNICATES_WITH") if e.source == self.ids["pc"]]
        self.assertEqual(edge.props["sightings"], 6)
        self.assertEqual(edge.props["flows"], 3)
        self.assertEqual(edge.props["bytes_orig"], 300)       # the larger sighting, counted once
        self.assertEqual(edge.props["bytes_total"], 1500)
        self.assertEqual(edge.props["probes"], ["probe1", "probe2"])
        self.assertEqual(edge.props["service_id"], self.ids["svc"])

    def test_latency_is_never_invented(self):
        for edge in self.model.edges_of("COMMUNICATES_WITH"):
            self.assertIsNone(edge.props["latency_us"])

    def test_latency_is_the_mean_handshake_rtt_ignoring_unknown(self):
        rows = [{"interaction_id": str(i), "observed_at_us": i, "rtt_us": rtt} for i, rtt in enumerate([100, None, 300])]
        self.assertEqual(edge_weights(rows)["latency_us"], 200)
        self.assertIsNone(edge_weights(rows[1:2])["latency_us"])

    def test_no_answer_is_attempted_never_communicates(self):
        attempted = self.model.edges_of("ATTEMPTED")
        self.assertEqual([e.props["port"] for e in attempted], [5432])  # multicast dropped
        [endpoint] = self.model.node_list("Endpoint")
        self.assertEqual((endpoint["ip"], endpoint["zone"], endpoint["confirmed"]), ("10.10.30.10", "database", False))
        targets = {e.props["port"] for e in self.model.edges_of("COMMUNICATES_WITH")}
        self.assertNotIn(5432, targets)

    def test_dormant_is_ghost_and_expired_leaves_the_graph(self):
        self.assertTrue(self.asset("iot")["ghost"])
        self.assertTrue(self.asset("iot")["in_graph"])
        self.assertFalse(self.asset("old")["in_graph"])
        edge = next(e for e in self.model.edges_of("COMMUNICATES_WITH") if e.source == self.ids["old"])
        self.assertFalse(edge.props["in_graph"])
        doc = graph_snapshot(self.model)
        self.assertNotIn(self.ids["old"], {a["asset_id"] for a in doc["assets"]})
        self.assertEqual(len(doc["observed_edges"]), 1)

    def test_include_expired_keeps_history_in_the_graph(self):
        model = build(self.snap.doc(), include_expired=True)
        doc = graph_snapshot(model)
        self.assertIn(self.ids["old"], {a["asset_id"] for a in doc["assets"]})
        self.assertEqual(len(doc["observed_edges"]), 2)

    def test_state_vector_and_zones(self):
        pc = self.asset("pc")
        self.assertEqual(pc["ips"], ["10.10.10.127"])
        self.assertEqual(pc["zones"], ["users"])
        self.assertEqual(pc["cpe"], [])
        self.assertEqual(pc["vulnerabilities"], [])
        self.assertEqual(pc["tau_last"], T0 + 2 * HOUR)       # last activity, including the attempt
        self.assertEqual(self.asset("iot")["macs"], ["aa:bb:cc:00:00:01"])
        self.assertTrue(pc["evidence_ids"])

    def test_product_and_version_only_when_software_proves_it(self):
        [service] = self.model.node_list("Service")
        self.assertIsNone(service["product"])
        self.assertIsNone(service["version"])
        s, ids = small_lab()
        s.software(ids["web"], "10.10.20.20", 80, "nginx", {"major": 1, "minor": 30, "minor2": 7})
        [service] = build(s.doc()).node_list("Service")
        self.assertEqual((service["product"], service["version"]), ("nginx", "1.30.7"))

    def test_server_and_framework_layers_are_not_a_conflict(self):
        s, ids = small_lab()
        s.software(ids["web"], "10.10.20.20", 80, "nginx", {"major": 1, "minor": 30, "minor2": 7})
        s.software(ids["web"], "10.10.20.20", 80, "Express", None, role="application_server")
        model = build(s.doc())
        [service] = model.node_list("Service")
        self.assertEqual((service["product"], service["version"]), ("nginx", "1.30.7"))
        self.assertEqual(service["app_frameworks"], ["Express"])
        self.assertNotIn("conflicting_software", [f["kind"] for f in model.flags])

    def test_headers_a_proxy_passes_along_stay_on_their_real_host(self):
        s, ids = small_lab()
        app = s.asset("ip:10.10.25.30", ip="10.10.25.30", state="responder_observed")
        s.flow(ids["web"], app, "10.10.20.20", "10.10.25.30", 3000)
        s.software(ids["web"], "10.10.20.20", 80, "nginx", None)
        s.software(ids["web"], "10.10.20.20", 80, "Express", None, role="application_server")
        s.software(app, "10.10.25.30", 3000, "Express", None, role="application_server")
        s.software(ids["pc"], "10.10.10.127", None, "Wget", None, role="client")
        s.software(ids["web"], "10.10.20.20", None, "Wget", None, role="client")
        model = build(s.doc())
        web_service = next(r for r in model.node_list("Service") if r["port"] == 80)
        self.assertEqual((web_service["product"], web_service["app_frameworks"]), ("nginx", []))
        self.assertEqual(sorted((c["asset_id"], c["name"]) for c in model.node_list("Software")),
                         sorted([(ids["web"], "nginx"), (app, "Express"), (ids["pc"], "Wget")]))
        relayed = sorted((f["asset_id"], f["name"], f["from_asset_id"]) for f in model.flags
                         if f["kind"] == "relayed_software")
        self.assertEqual(relayed, sorted([(ids["web"], "Express", app), (ids["web"], "Wget", ids["pc"])]))

    def test_os_prefers_stated_then_specific_then_generic_then_fuzzy(self):
        s, ids = small_lab()
        s.os_claim(ids["pc"], "fuzzy", "Windows", cls="win", seen=T0 + HOUR)
        s.os_claim(ids["pc"], "generic", "Linux", "2.2.x-3.x")
        s.change("os", s.os_claim(ids["pc"], "specific", "Linux", "3.11 and newer"), "ev0001")
        s.os_claim(ids["web"], "none")
        s.os_claim(ids["iot"], "specific", "Linux", "3.x", method="tcp_synack")
        s.os_claim(ids["iot"], "stated", "Linux", "Alpine", method="software")
        assets = {a["asset_id"]: a for a in build(s.doc()).node_list("Asset")}
        pick = lambda aid: tuple(assets[aid][k] for k in ("os", "os_flavor", "os_basis"))
        self.assertEqual(pick(ids["pc"]), ("Linux", "3.11 and newer", "tcp_syn:specific"))
        self.assertEqual(assets[ids["pc"]]["os_evidence_ids"], ["ev0001"])
        self.assertEqual(pick(ids["iot"]), ("Linux", "Alpine", "software:stated"))
        self.assertEqual(pick(ids["web"]), ("unknown", None, "unmatched_fingerprint"))
        self.assertEqual(pick(ids["old"]), ("unknown", None, "none"))

    def test_os_versioned_flavor_beats_a_bare_one(self):
        s, ids = small_lab()
        s.os_claim(ids["pc"], "stated", "Windows", "7", method="software", cls="win")
        s.os_claim(ids["pc"], "stated", "Windows", None, method="software", cls="win", seen=T0 + HOUR)
        assets = {a["asset_id"]: a for a in build(s.doc()).node_list("Asset")}
        self.assertEqual(assets[ids["pc"]]["os_flavor"], "7")

    def test_accepted_login_marks_only_its_edge(self):
        s, ids = small_lab()
        login = s.event(T0, event_type="protocol_observation")
        s.evidence.append({"evidence_id": "e-login", "event_id": login, "kind": "login", "subject_id": None,
                           "claim": {"protocol": "ntlm", "source_ip": "10.10.10.127", "target_ip": "10.10.20.20",
                                     "target_port": 80}, "observed_at_us": T0})
        edges = {(e.source, e.props["port"]): e.props for e in build(s.doc()).edges if e.type == "COMMUNICATES_WITH"}
        self.assertEqual(edges[(ids["pc"], 80)]["login_evidence_ids"], [login])
        self.assertEqual(edges[(ids["old"], 80)]["login_evidence_ids"], [])

    def test_os_generic_match_has_no_flavor_and_tools_are_ignored(self):
        s, ids = small_lab()
        s.os_claim(ids["pc"], "specific", "NMap", "SYN scan", cls="!")
        s.os_claim(ids["pc"], "generic", "Linux", "2.2.x-3.x")
        [pc] = [a for a in build(s.doc()).node_list("Asset") if a["asset_id"] == ids["pc"]]
        self.assertEqual((pc["os"], pc["os_flavor"], pc["os_basis"]), ("Linux", None, "tcp_syn:generic"))

    def test_two_os_names_are_a_conflict_and_fuzzy_never_conflicts(self):
        s, ids = small_lab()
        a = s.os_claim(ids["pc"], "generic", "Linux")
        b = s.os_claim(ids["pc"], "stated", "Windows", method="software", cls="win")
        s.os_claim(ids["web"], "generic", "Linux")
        s.os_claim(ids["web"], "fuzzy", "Windows", cls="win")
        model = build(s.doc())
        conflicts = [f for f in model.flags if f["kind"] == "conflicting_os"]
        self.assertEqual(conflicts, [{"kind": "conflicting_os", "asset_id": ids["pc"], "claims": sorted([a, b])}])
        [pc] = [x for x in model.node_list("Asset") if x["asset_id"] == ids["pc"]]
        self.assertEqual(pc["os"], "Windows")

    def test_os_text_a_proxy_only_relayed_is_not_the_proxy_os(self):
        s, ids = small_lab()
        s.software(ids["pc"], "10.10.10.127", None, "Firefox", None, role="client")
        relayed = s.software(ids["web"], "10.10.20.20", None, "Firefox", None, role="client")
        s.flow(ids["pc"], ids["web"], "10.10.10.127", "10.10.20.20", 80)
        s.os_claim(ids["web"], "stated", "Windows", method="software", cls="win", source_claim_id=relayed)
        s.os_claim(ids["web"], "generic", "Linux")
        [web] = [a for a in build(s.doc()).node_list("Asset") if a["asset_id"] == ids["web"]]
        self.assertEqual((web["os"], web["os_basis"]), ("Linux", "tcp_syn:generic"))

    def test_same_user_agent_over_a_non_web_hop_is_not_relayed(self):
        s, ids = small_lab()
        s.software(ids["web"], "10.10.20.20", None, "Debian APT-HTTP", None, role="client")
        own = s.software(ids["pc"], "10.10.10.127", None, "Debian APT-HTTP", None, role="client")
        s.flow(ids["web"], ids["pc"], "10.10.20.20", "10.10.10.127", 22, protocol="ssh")
        s.os_claim(ids["pc"], "stated", "Linux", method="software", source_claim_id=own)
        [pc] = [a for a in build(s.doc()).node_list("Asset") if a["asset_id"] == ids["pc"]]
        self.assertEqual(pc["os_basis"], "software:stated")

    def test_framework_alone_names_the_product(self):
        s, ids = small_lab()
        s.software(ids["web"], "10.10.20.20", 80, "Express", None, role="application_server")
        [service] = build(s.doc()).node_list("Service")
        self.assertEqual((service["product"], service["version"]), ("Express", None))

    def test_same_raw_software_without_parsed_version_is_not_a_conflict(self):
        s, ids = small_lab()
        s.software(ids["web"], "10.10.20.20", 80, "nginx", None)
        s.software(ids["web"], "10.10.20.20", 80, "nginx", {"major": 1, "minor": 30, "minor2": 7})
        model = build(s.doc())
        [service] = model.node_list("Service")
        self.assertEqual((service["product"], service["version"]), ("nginx", "1.30.7"))
        self.assertNotIn("conflicting_software", [f["kind"] for f in model.flags])

    def test_conflicting_software_is_flagged_not_picked(self):
        s, ids = small_lab()
        s.software(ids["web"], "10.10.20.20", 80, "nginx", {"major": 1})
        s.software(ids["web"], "10.10.20.20", 80, "Apache", {"major": 2})
        model = build(s.doc())
        [service] = model.node_list("Service")
        self.assertIsNone(service["product"])
        self.assertIn("conflicting_software", [f["kind"] for f in model.flags])

    def test_upgrade_replaces_the_old_version_and_is_no_conflict(self):
        s, ids = small_lab()
        s.software(ids["web"], "10.10.20.20", 80, "nginx", {"major": 1, "minor": 30}, seen=(T0, T0 + HOUR))
        s.software(ids["web"], "10.10.20.20", 80, "Apache", {"major": 2}, seen=(T0 + 2 * HOUR, T0 + 3 * HOUR))
        model = build(s.doc())
        [service] = model.node_list("Service")
        self.assertEqual((service["product"], service["version"]), ("Apache", "2"))
        self.assertNotIn("conflicting_software", [f["kind"] for f in model.flags])
        current = {c["name"]: c["current"] for c in model.node_list("Software")}
        self.assertEqual(current, {"nginx": False, "Apache": True})   # the old version stays as history

    def test_upgraded_client_program_is_current_only_in_its_newest_version(self):
        s, ids = small_lab()
        s.software(ids["pc"], "10.10.10.127", None, "OpenSSH", {"major": 9, "minor": 9}, role="client",
                   seen=(T0, T0 + HOUR))
        s.software(ids["pc"], "10.10.10.127", None, "OpenSSH", {"major": 9, "minor": 0}, role="client",
                   seen=(T0 + 2 * HOUR, T0 + 2 * HOUR))
        s.software(ids["pc"], "10.10.10.127", None, "Wget", None, role="client")   # another program stays
        current = sorted((c["name"], c["version"], c["current"]) for c in build(s.doc()).node_list("Software"))
        self.assertEqual(current, [("OpenSSH", "9.0", True), ("OpenSSH", "9.9", False), ("Wget", None, True)])

    def test_merged_asset_is_reported_removed(self):
        s, ids = small_lab()
        event = s.event(T0, event_type="dhcp_observation")
        s.change("asset", ids["iot"], event, "identity_merged",
                 {"from_asset_id": "asset-gone", "to_asset_id": ids["iot"]})
        self.assertEqual(build(s.doc()).removed, {"asset-gone": f"merged_into:{ids['iot']}"})

    def test_requested_only_pc_is_may_be_same_not_merged(self):
        s, ids = small_lab()
        mac = s.asset("mac:aa:bb:cc:00:00:02", lifecycle="dormant")
        s.address(mac, "10.10.10.127", "requested", "aa:bb:cc:00:00:02")
        model = build(s.doc())
        [edge] = model.edges_of("MAY_BE_SAME")
        self.assertEqual((edge.source, edge.target, edge.props["inferred"]), (mac, ids["pc"], True))
        self.assertEqual(len(model.node_list("Asset")), 5)
        doc = graph_snapshot(model)
        self.assertEqual(len(doc["inferred_edges"]), 1)
        self.assertNotIn("MAY_BE_SAME", {e["type"] for e in doc["observed_edges"]})

    def test_build_is_deterministic(self):
        first = graph_snapshot(build(self.snap.doc()))
        second = graph_snapshot(build(json.loads(json.dumps(self.snap.doc()))))
        self.assertEqual(first["snapshot_id"], second["snapshot_id"])
        first.pop("generated_at"), second.pop("generated_at")
        self.assertEqual(first, second)


class WeightTests(unittest.TestCase):
    def test_flows_per_hour_uses_edge_window_with_one_hour_floor(self):
        rows = [{"interaction_id": f"i{n}", "communication_id": f"c{n}", "observed_at_us": T0,
                 "orig_bytes": None, "resp_bytes": None} for n in range(4)]
        self.assertEqual(edge_weights(rows)["flows_per_hour"], 4.0)
        rows[-1]["observed_at_us"] = T0 + 2 * HOUR
        self.assertEqual(edge_weights(rows)["flows_per_hour"], 2.0)
        self.assertIsNone(edge_weights(rows)["bytes_total"])

    def test_version_text(self):
        self.assertEqual(version_text({"major": 9, "minor": 9, "addl": "p1"}), "9.9-p1")
        self.assertIsNone(version_text(None))


class VulnerabilityLayerTests(unittest.TestCase):
    def setUp(self):
        self.model = build(small_lab()[0].doc())
        self.topology_id = graph_snapshot(self.model)["snapshot_id"]
        self.evidence = vuln_evidence(self.model, self.topology_id)

    def test_matching_evidence_is_attached_without_changing_the_topology_id(self):
        attach_vulnerabilities(self.model, self.evidence)
        doc = graph_snapshot(self.model)
        self.assertEqual(doc["snapshot_id"], self.topology_id)
        self.assertEqual(doc["vulnerability_layer"]["status"], "attached")
        web = next(a for a in doc["assets"] if a["vulnerabilities"])
        self.assertEqual((web["vulnerabilities"], web["cpe"]), (["CVE-2021-23017"], [self.evidence["targets"][0]["cpe"]]))
        [node] = self.model.node_list("Vulnerability")
        self.assertEqual(node["cvss_base_score"], 7.7)
        self.assertEqual(len(self.model.edges_of("AFFECTED_BY")), 1)

    def test_assumed_cves_are_kept_labelled_but_not_in_the_asset_v_list(self):
        assumed = {**self.evidence["vulnerabilities"][0], "cve": "CVE-NODE", "applicable": "possible",
                   "assumption": "inferred_platform:Express"}
        attach_vulnerabilities(self.model, {**self.evidence, "vulnerabilities": self.evidence["vulnerabilities"] + [assumed]})
        doc = graph_snapshot(self.model)
        self.assertEqual(len(doc["vulnerabilities"]), 2)
        self.assertEqual(next(a for a in doc["assets"] if a["vulnerabilities"])["vulnerabilities"], ["CVE-2021-23017"])
        edges = {e.target: e.props.get("assumption") for e in self.model.edges_of("AFFECTED_BY")}
        self.assertEqual(edges, {"CVE-2021-23017": None, "CVE-NODE": "inferred_platform:Express"})

    def test_evidence_for_another_topology_is_not_attached(self):
        attach_vulnerabilities(self.model, {**self.evidence, "input_snapshot_id": "other"})
        doc = graph_snapshot(self.model)
        self.assertEqual(doc["vulnerability_layer"]["status"], "stale")
        self.assertEqual(doc["vulnerabilities"], [])
        self.assertFalse(self.model.edges_of("AFFECTED_BY"))


class ZoneTests(unittest.TestCase):
    def test_default_lab_zones(self):
        zones = Zones.load()
        self.assertEqual(zones.of("10.10.30.10"), "database")
        self.assertEqual(zones.of("8.8.8.8"), "external")
        self.assertEqual(zones.of("fe80::1"), "external")


if __name__ == "__main__":
    unittest.main()
