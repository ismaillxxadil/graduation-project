"""Neo4j persistence: one write transaction per sync, replay-safe, history kept."""

from __future__ import annotations

import json
import time

from .export import graph_snapshot
from .model import EDGE_ENDS, NODE_KEYS, GraphModel

CONSUMER = "module6"

CONSTRAINTS = [
    f"CREATE CONSTRAINT {label.lower()}_{key}_unique IF NOT EXISTS FOR (n:{label}) REQUIRE n.{key} IS UNIQUE"
    for label, key in NODE_KEYS.items()
] + [
    "CREATE CONSTRAINT syncstate_consumer_unique IF NOT EXISTS FOR (n:SyncState) REQUIRE n.consumer IS UNIQUE",
    "CREATE CONSTRAINT graphversion_seq_unique IF NOT EXISTS FOR (n:GraphVersion) REQUIRE n.seq IS UNIQUE",
    "CREATE INDEX asset_in_graph IF NOT EXISTS FOR (n:Asset) ON (n.in_graph)",
]


def connect(uri: str, user: str, password: str):
    from neo4j import GraphDatabase

    driver = GraphDatabase.driver(uri, auth=(user, password))
    driver.verify_connectivity()
    return driver


def init_schema(driver, database: str = "neo4j") -> None:
    with driver.session(database=database) as session:
        for statement in CONSTRAINTS:
            session.run(statement).consume()


def _sync_tx(tx, model: GraphModel, snapshot_id: str, sync_key: str, force: bool, fail_after: str | None) -> dict:
    state = tx.run("MATCH (s:SyncState {consumer:$c}) RETURN s", c=CONSUMER).single()
    state = dict(state["s"]) if state else {}
    watermark = model.meta["source_change_watermark"]
    if not force and state.get("sync_key") == sync_key:
        return {"status": "unchanged", "seq": state.get("seq"), "watermark": watermark}
    if not force and watermark < state.get("watermark", 0):
        return {"status": "older_snapshot_ignored", "seq": state.get("seq"),
                "watermark": watermark, "saved_watermark": state["watermark"]}

    seq = state.get("seq", 0) + 1
    now = int(time.time() * 1_000_000)
    counts = {}
    for label, key in NODE_KEYS.items():
        rows = model.node_list(label)
        counts[label] = len(rows)
        tx.run(
            f"UNWIND $rows AS row MERGE (n:{label} {{{key}: row.{key}}}) "
            "SET n += row, n.sync_seq=$seq, n.removed_at=null, n.removed_reason=null",
            rows=rows, seq=seq,
        ).consume()
        if fail_after == label:
            raise RuntimeError(f"injected failure after {label}")
    for edge_type, (source_label, target_label) in EDGE_ENDS.items():
        rows = [{"edge_id": e.edge_id, "source": e.source, "target": e.target, "props": e.props}
                for e in model.edges_of(edge_type)]
        counts[edge_type] = len(rows)
        tx.run(
            f"UNWIND $rows AS row "
            f"MATCH (a:{source_label} {{{NODE_KEYS[source_label]}: row.source}}) "
            f"MATCH (b:{target_label} {{{NODE_KEYS[target_label]}: row.target}}) "
            f"MERGE (a)-[r:{edge_type} {{edge_id: row.edge_id}}]->(b) "
            "SET r += row.props, r.sync_seq=$seq, r.removed_at=null, r.removed_reason=null",
            rows=rows, seq=seq,
        ).consume()

    # Anything this build no longer contains leaves G_t but is never deleted (history).
    removed = 0
    for label, key in NODE_KEYS.items():
        removed += tx.run(
            f"MATCH (n:{label}) WHERE n.sync_seq < $seq AND n.removed_at IS NULL "
            f"SET n.removed_at=$now, n.in_graph=false, "
            f"n.removed_reason=coalesce($reasons[n.{key}], 'gone') RETURN count(n) AS c",
            seq=seq, now=now, reasons=model.removed,
        ).single()["c"]
    for edge_type in EDGE_ENDS:
        removed += tx.run(
            f"MATCH ()-[r:{edge_type}]->() WHERE r.sync_seq < $seq AND r.removed_at IS NULL "
            "SET r.removed_at=$now, r.in_graph=false, r.removed_reason='gone' RETURN count(r) AS c",
            seq=seq, now=now,
        ).single()["c"]

    tx.run(
        "CREATE (:GraphVersion {seq:$seq, watermark:$w, snapshot_id:$sid, synced_at:$now, counts:$counts})",
        seq=seq, w=watermark, sid=snapshot_id, now=now, counts=json.dumps(counts, sort_keys=True),
    ).consume()
    tx.run(
        "MERGE (s:SyncState {consumer:$c}) SET s.seq=$seq, s.watermark=$w, s.snapshot_id=$sid, s.sync_key=$key, s.synced_at=$now",
        c=CONSUMER, seq=seq, w=watermark, sid=snapshot_id, key=sync_key, now=now,
    ).consume()
    return {"status": "synced", "seq": seq, "watermark": watermark, "removed": removed, "counts": counts}


def sync(driver, model: GraphModel, database: str = "neo4j", force: bool = False,
         fail_after: str | None = None) -> dict:
    """Apply the whole model in one transaction. A failure rolls everything back,
    including the watermark, so the next run simply retries."""
    snapshot_id = graph_snapshot(model)["snapshot_id"]
    # A new Module 7 run changes V(v) but not the topology id, and must still be synced.
    sync_key = f"{snapshot_id}|{model.meta.get('vulnerability_layer', {}).get('generated_at')}"
    with driver.session(database=database) as session:
        return session.execute_write(_sync_tx, model, snapshot_id, sync_key, force, fail_after)
