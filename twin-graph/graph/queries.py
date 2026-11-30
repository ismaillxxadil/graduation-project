"""Read-only questions the twin can answer (team handbook: asset list, service list, links)."""

from __future__ import annotations

QUERIES = {
    "assets": (
        "Every device in the live graph (G_t), with its identity, zone and status.",
        "MATCH (a:Asset {in_graph:true}) "
        "RETURN coalesce(a.ips[0], a.identity_key) AS device, a.identity_state AS identity, "
        "a.lifecycle AS lifecycle, a.ghost AS ghost, a.zones AS zones, a.macs AS macs "
        "ORDER BY device",
    ),
    "services": (
        "Services that really answered, with product/version when software proved it.",
        "MATCH (a:Asset {in_graph:true})-[:RUNS_SERVICE]->(s:Service {in_graph:true}) "
        "RETURN coalesce(a.ips[0], a.identity_key) AS device, s.port AS port, s.transport AS transport, "
        "s.application_protocol AS protocol, s.product AS product, s.version AS version "
        "ORDER BY device, port",
    ),
    "links": (
        "Who talks to whom: observed conversations with their weights W(e).",
        "MATCH (a:Asset)-[r:COMMUNICATES_WITH {in_graph:true}]->(b:Asset) "
        "RETURN coalesce(a.ips[0], a.identity_key) AS source, coalesce(b.ips[0], b.identity_key) AS target, "
        "r.port AS port, r.protocol AS protocol, r.flows AS flows, r.flows_per_hour AS flows_per_hour, "
        "r.bytes_total AS bytes ORDER BY flows DESC",
    ),
    "paths": (
        "Observed paths between two devices (by IP), up to 5 hops: --param src=IP --param dst=IP",
        "MATCH (a:Asset {in_graph:true}), (b:Asset {in_graph:true}) "
        "WHERE $src IN a.ips AND $dst IN b.ips "
        "MATCH p = (a)-[:COMMUNICATES_WITH*1..5]->(b) "
        "WHERE all(r IN relationships(p) WHERE r.in_graph) "
        "RETURN [n IN nodes(p) | coalesce(n.ips[0], n.identity_key)] AS path, length(p) AS hops "
        "ORDER BY hops LIMIT 25",
    ),
    "reachable": (
        "Services reachable from a zone over observed conversations (paper 4.3): --param zone=users",
        "MATCH (z:Zone {name:$zone})<-[:IN_ZONE]-(a:Asset {in_graph:true}) "
        "MATCH p = (a)-[:COMMUNICATES_WITH*1..4]->(b:Asset {in_graph:true}) "
        "WHERE all(r IN relationships(p) WHERE r.in_graph) "
        "MATCH (b)-[:RUNS_SERVICE]->(s:Service {in_graph:true}) "
        "WITH b, s, min(length(p)) AS hops "
        "RETURN coalesce(b.ips[0], b.identity_key) AS device, b.zones AS zones, s.port AS port, "
        "s.application_protocol AS protocol, s.product AS product, s.version AS version, hops "
        "ORDER BY hops, device, port",
    ),
    "attempts": (
        "Contacts that got no answer (kept apart from the simulation graph).",
        "MATCH (a:Asset)-[r:ATTEMPTED]->(e:Endpoint) WHERE r.in_graph "
        "RETURN coalesce(a.ips[0], a.identity_key) AS source, e.ip AS target, e.zone AS zone, "
        "r.port AS port, r.attempts AS attempts ORDER BY attempts DESC",
    ),
    "history": (
        "Sync history: one GraphVersion per applied Module 5 snapshot.",
        "MATCH (v:GraphVersion) RETURN v.seq AS seq, v.watermark AS watermark, v.synced_at AS synced_at, "
        "v.counts AS counts ORDER BY seq DESC LIMIT 20",
    ),
}


def run_query(driver, name: str, params: dict | None = None, database: str = "neo4j") -> list[dict]:
    _, cypher = QUERIES[name]
    records, _, _ = driver.execute_query(cypher, params or {}, database_=database, routing_="r")
    return [record.data() for record in records]
