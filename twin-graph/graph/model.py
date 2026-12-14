"""Plain records for the graph. Every value is a JSON and Neo4j friendly primitive or list."""

from __future__ import annotations

from dataclasses import dataclass, field

# Node label -> its stable id property.
NODE_KEYS = {
    "Asset": "asset_id",
    "Service": "service_id",
    "Software": "claim_id",
    "Zone": "name",
    "Endpoint": "endpoint_id",
    "Vulnerability": "cve",
}

# Relationship type -> (source label, target label).
EDGE_ENDS = {
    "RUNS_SERVICE": ("Asset", "Service"),
    "RUNS_SOFTWARE": ("Service", "Software"),
    "HAS_SOFTWARE": ("Asset", "Software"),
    "IN_ZONE": ("Asset", "Zone"),
    "COMMUNICATES_WITH": ("Asset", "Asset"),
    "ATTEMPTED": ("Asset", "Endpoint"),
    "MAY_BE_SAME": ("Asset", "Asset"),
    "AFFECTED_BY": ("Service", "Vulnerability"),
}


@dataclass
class Edge:
    type: str
    edge_id: str
    source: str
    target: str
    props: dict = field(default_factory=dict)


@dataclass
class GraphModel:
    """The whole desired graph for one Module 5 snapshot.

    Every node and edge carries ``in_graph``: true when it belongs to G_t (the live
    graph the simulation sees), false when it is kept only as history (expired).
    """

    meta: dict
    nodes: dict[str, list[dict]]          # label -> rows, sorted by key
    edges: list[Edge]                     # sorted by (type, edge_id)
    removed: dict[str, str]               # asset_id -> reason, for assets gone from Module 5
    flags: list[dict]                     # uncertainty flags for consumers

    def node_list(self, label: str) -> list[dict]:
        return self.nodes.get(label, [])

    def edges_of(self, edge_type: str) -> list[Edge]:
        return [edge for edge in self.edges if edge.type == edge_type]
