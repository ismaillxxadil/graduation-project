"""GraphSnapshot: the hand-off file for Modules 7, 8 and 9."""

from __future__ import annotations

import hashlib
import json
import os
from datetime import datetime, timezone
from pathlib import Path

from .model import GraphModel

SIMULATION_EDGES = {"COMMUNICATES_WITH"}


def _live(rows: list[dict]) -> list[dict]:
    return [row for row in rows if row.get("in_graph")]


def graph_snapshot(model: GraphModel) -> dict:
    """G_t as JSON. Only elements in the live graph; history stays in Neo4j.

    ``observed_edges`` is the simulation graph (answered conversations only).
    ``attempted_edges`` and ``inferred_edges`` are separate so a consumer has to opt in.
    """
    assets = _live(model.node_list("Asset"))
    live_assets = {row["asset_id"] for row in assets}

    def edge_rows(types: set[str]) -> list[dict]:
        rows = []
        for edge in model.edges:
            if edge.type in types and edge.props.get("in_graph"):
                rows.append({"edge_id": edge.edge_id, "type": edge.type, "source": edge.source,
                             "target": edge.target, **{k: v for k, v in edge.props.items() if k != "in_graph"}})
        return rows

    body = {
        "schema_version": model.meta["schema_version"],
        "source_change_watermark": model.meta["source_change_watermark"],
        "capture_start_us": model.meta["capture_start_us"],
        "capture_end_us": model.meta["capture_end_us"],
        "lifecycle_policy": {
            "source": model.meta["lifecycle_source"],
            "include_expired": model.meta["include_expired"],
            "ghost": "dormant assets stay in the graph with ghost=true (paper 5.2)",
        },
        "assets": assets,
        "services": _live(model.node_list("Service")),
        "software": _live(model.node_list("Software")),
        "zones": model.node_list("Zone"),
        "observed_edges": edge_rows(SIMULATION_EDGES),
        "attempted_edges": edge_rows({"ATTEMPTED"}),
        "inferred_edges": edge_rows({"MAY_BE_SAME"}),
        "uncertainty_flags": [flag for flag in model.flags
                              if not flag.get("asset_ids") or set(flag["asset_ids"]) <= live_assets],
    }
    content = json.dumps(body, sort_keys=True, separators=(",", ":"))
    body["snapshot_id"] = hashlib.sha256(content.encode("utf-8")).hexdigest()
    body["generated_at"] = datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
    # V(v) comes after the hash: Module 7 names the topology it matched by this snapshot_id.
    layer = dict(model.meta.get("vulnerability_layer", {"status": "missing"}))
    records = layer.pop("vulnerabilities", [])
    body["vulnerability_layer"], body["vulnerabilities"] = layer, records
    body["assets"] = [{**asset,  # copies: the model's rows must keep hashing the same
                       "vulnerabilities": sorted({r["cve"] for r in records if r["asset_id"] == asset["asset_id"]
                                                   and not r.get("assumption")}),  # assumed CVEs: vulnerabilities[] only
                       "cpe": sorted({t["cpe"] for t in layer.get("targets", [])
                                      if t["asset_id"] == asset["asset_id"] and t.get("cpe")})}
                      for asset in assets]
    return body


def write_graph_snapshot(model: GraphModel, path: str | Path) -> dict:
    """Write atomically: readers never see a half-written file."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    document = graph_snapshot(model)
    temporary = path.with_suffix(path.suffix + ".tmp")
    with open(temporary, "w", encoding="utf-8") as handle:
        json.dump(document, handle, indent=2, sort_keys=True)
        handle.write("\n")
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(temporary, path)
    return document


def to_networkx(snapshot: dict):
    """Load a GraphSnapshot into a NetworkX MultiDiGraph for Modules 8/9.

    Nodes are assets (with their services and zones as attributes); edges are the
    observed conversations keyed by edge_id, carrying the W(e) weights.
    """
    import networkx as nx

    graph = nx.MultiDiGraph(snapshot_id=snapshot["snapshot_id"],
                            source_change_watermark=snapshot["source_change_watermark"])
    services: dict[str, list[dict]] = {}
    for row in snapshot["services"]:
        services.setdefault(row["asset_id"], []).append(row)
    for row in snapshot["assets"]:
        graph.add_node(row["asset_id"], **row, services=services.get(row["asset_id"], []))
    for row in snapshot["observed_edges"]:
        graph.add_edge(row["source"], row["target"], key=row["edge_id"], **row)
    return graph
