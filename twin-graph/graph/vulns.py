"""V(v): attach Module 7's vulnerability evidence to G_t (paper 5, S(v) = (ID, CPE, V, tau_last))."""

from __future__ import annotations

from .export import graph_snapshot
from .model import Edge, GraphModel


def attach_vulnerabilities(model: GraphModel, evidence: dict | None) -> None:
    """Add Vulnerability nodes and Service-[AFFECTED_BY]->Vulnerability edges to the model.

    Only evidence computed for this exact topology is attached; anything else would put CVEs
    on services they were never matched against. The topology snapshot_id does not change.
    """
    if evidence is None:
        model.meta["vulnerability_layer"] = {"status": "missing"}
        return
    snapshot_id = graph_snapshot(model)["snapshot_id"]
    if evidence.get("input_snapshot_id") != snapshot_id:
        model.meta["vulnerability_layer"] = {"status": "stale", "input_snapshot_id": evidence.get("input_snapshot_id"),
                                             "generated_at": evidence.get("generated_at")}
        return
    services = {row["service_id"] for row in model.node_list("Service")}
    nodes, edges = {}, []
    for row in evidence["vulnerabilities"]:
        cvss = row.get("cvss") or {}
        # Neo4j properties cannot be maps, so CVSS is stored flat.
        nodes[row["cve"]] = {"cve": row["cve"], "in_graph": True, "url": row["kb"].get("url"),
                             **{f"cvss_{k}": v for k, v in cvss.items()}}
        if row["target_id"] in services:  # inventory-only software has no Service node; JSON keeps it
            edges.append(Edge("AFFECTED_BY", f"{row['target_id']}:{row['cve']}", row["target_id"], row["cve"], {
                "applicable": row["applicable"], "assumption": row.get("assumption"), "cpe": row["cpe"], "matched": row["matched"],
                "source": row["source"], "kb_fetched_at": row["kb"].get("fetched_at"),
                "evidence_ids": row["evidence_ids"], "in_graph": True}))
    model.nodes["Vulnerability"] = [nodes[cve] for cve in sorted(nodes)]
    model.edges += sorted(edges, key=lambda edge: edge.edge_id)
    model.meta["vulnerability_layer"] = {
        "status": "attached", "generated_at": evidence.get("generated_at"), "kb": evidence.get("kb", {}),
        "targets": evidence.get("targets", []), "vulnerabilities": evidence["vulnerabilities"]}
