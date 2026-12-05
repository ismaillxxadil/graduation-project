import json
import unittest

from graph.builder import Zones, build, version_text
from graph.export import graph_snapshot
from graph.weights import edge_weights
from tests.helpers import HOUR, T0, Snap, small_lab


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


class ZoneTests(unittest.TestCase):
    def test_default_lab_zones(self):
        zones = Zones.load()
        self.assertEqual(zones.of("10.10.30.10"), "database")
        self.assertEqual(zones.of("8.8.8.8"), "external")
        self.assertEqual(zones.of("fe80::1"), "external")


if __name__ == "__main__":
    unittest.main()
