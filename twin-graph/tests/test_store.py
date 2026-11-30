"""Neo4j integration tests. They run only when NEO4J_URI and NEO4J_PASSWORD are set,
and they wipe the target database, so point them at a throwaway instance."""

import os
import unittest

from graph.builder import build
from graph.export import graph_snapshot
from tests.helpers import small_lab

URI = os.environ.get("NEO4J_URI")
PASSWORD = os.environ.get("NEO4J_PASSWORD")

try:
    import networkx  # noqa: F401
    HAVE_NETWORKX = True
except ImportError:
    HAVE_NETWORKX = False


@unittest.skipUnless(URI and PASSWORD and os.environ.get("NEO4J_TEST_WIPE_OK") == "1",
                     "needs NEO4J_URI, NEO4J_PASSWORD and NEO4J_TEST_WIPE_OK=1")
class StoreTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from graph.store import connect, init_schema

        cls.driver = connect(URI, os.environ.get("NEO4J_USER", "neo4j"), PASSWORD)
        init_schema(cls.driver)

    @classmethod
    def tearDownClass(cls):
        # Leave no test fixtures behind; re-run `sync --force` afterwards for real data.
        cls.driver.execute_query("MATCH (n) DETACH DELETE n")
        cls.driver.close()

    def setUp(self):
        self.driver.execute_query("MATCH (n) DETACH DELETE n")

    def count(self, cypher):
        records, _, _ = self.driver.execute_query(cypher)
        return records[0][0]

    def test_sync_twice_creates_no_duplicates(self):
        from graph.store import sync

        snap, _ = small_lab()
        model = build(snap.doc())
        self.assertEqual(sync(self.driver, model)["status"], "synced")
        nodes = self.count("MATCH (n) RETURN count(n)")
        rels = self.count("MATCH ()-[r]->() RETURN count(r)")
        self.assertEqual(sync(self.driver, model)["status"], "unchanged")
        self.assertEqual(sync(self.driver, model, force=True)["status"], "synced")
        self.assertEqual(self.count("MATCH (n) WHERE NOT n:GraphVersion RETURN count(n)"),
                         nodes - 1)  # only GraphVersion nodes grow
        self.assertEqual(self.count("MATCH ()-[r]->() RETURN count(r)"), rels)

    def test_failed_sync_rolls_back_everything(self):
        from graph.store import sync

        snap, _ = small_lab()
        with self.assertRaises(RuntimeError):
            sync(self.driver, build(snap.doc()), fail_after="Service")
        self.assertEqual(self.count("MATCH (n) RETURN count(n)"), 0)
        self.assertEqual(sync(self.driver, build(snap.doc()))["status"], "synced")

    def test_gone_asset_is_soft_removed_with_reason(self):
        from graph.store import sync

        snap, ids = small_lab()
        sync(self.driver, build(snap.doc()))
        snap.assets = [a for a in snap.assets if a["asset_id"] != ids["iot"]]
        snap.addresses = [a for a in snap.addresses if a["asset_id"] != ids["iot"]]
        event = snap.event(0, event_type="dhcp_observation")
        snap.change("asset", ids["pc"], event, "identity_merged",
                    {"from_asset_id": ids["iot"], "to_asset_id": ids["pc"]})
        sync(self.driver, build(snap.doc()))
        records, _, _ = self.driver.execute_query(
            "MATCH (a:Asset {asset_id:$id}) RETURN a.in_graph AS live, a.removed_reason AS reason", id=ids["iot"])
        self.assertEqual((records[0]["live"], records[0]["reason"]), (False, f"merged_into:{ids['pc']}"))

    def test_older_snapshot_is_ignored(self):
        from graph.store import sync

        snap, _ = small_lab()
        sync(self.driver, build(snap.doc(watermark=50)))
        self.assertEqual(sync(self.driver, build(snap.doc(watermark=10)))["status"], "older_snapshot_ignored")


@unittest.skipUnless(HAVE_NETWORKX, "networkx not installed")
class NetworkxTests(unittest.TestCase):
    def test_snapshot_loads_into_multidigraph(self):
        from graph.export import to_networkx

        snap, ids = small_lab()
        document = graph_snapshot(build(snap.doc()))
        graph = to_networkx(document)
        self.assertEqual(graph.number_of_nodes(), len(document["assets"]))
        self.assertEqual(graph.number_of_edges(), len(document["observed_edges"]))
        [(_, _, data)] = graph.edges(ids["pc"], data=True)
        self.assertEqual(data["flows"], 3)
        self.assertTrue(graph.nodes[ids["web"]]["services"])


if __name__ == "__main__":
    unittest.main()
