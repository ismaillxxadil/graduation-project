"""Module 7: attach CVEs to discovered software. NOTLINE Eq. 4, V(v) = M(CPE, KB_CVE).

Reads Module 6's graph_snapshot.json (plus an optional package inventory) and writes
vulnerability_evidence.json. It never imports another module.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from pathlib import Path

from .kb import KnowledgeBase
from .match import applicability, name

HERE = Path(__file__).resolve().parents[1]


def targets(graph: dict, inventory: list) -> list[dict]:
    """One target per service. An inventory entry overrides the banner on the same ip:port, or adds asset software."""
    out = [{"target_id": s["service_id"], "asset_id": s["asset_id"], "ip": s["ip"], "port": s["port"],
            "product": s["product"], "version": s["version"], "source": "passive_banner",
            "evidence_ids": s["evidence_ids"]} for s in graph["services"]]
    asset_of = {ip: a["asset_id"] for a in graph["assets"] for ip in a["ips"]}
    for item in inventory:
        found = {"product": item["product"], "version": item.get("version"), "ecosystem": item.get("ecosystem"),
                 "source": "package_inventory", "evidence_ids": [item.get("evidence_id", "package_inventory")]}
        same = item.get("port") is not None and next(
            (t for t in out if (t["ip"], t["port"]) == (item["ip"], item["port"])), None)
        if same:
            same.update(found, evidence_ids=same["evidence_ids"] + found["evidence_ids"])
        elif item["ip"] in asset_of:
            out.append({"target_id": f"{asset_of[item['ip']]}:{item['product']}@{item.get('version')}", "asset_id": asset_of[item["ip"]],
                        "ip": item["ip"], "port": item.get("port"), **found})
        else:
            print(f"inventory: {item['ip']} is not an asset in the graph, skipped", file=sys.stderr)
    return out


def resolve(product: str, kb: KnowledgeBase, overrides: dict) -> list[str]:
    """CPE vendor:product names for a software name, current name first.

    From the NVD CPE dictionary: the exact-name products, grouped through their rename (deprecatedBy) links,
    keeping the largest group (cpe-guesser's "most common" ranking). products.json pins ("use") or extends ("add").
    """
    rule = overrides.get(name(product), {})
    if "use" in rule:
        return rule["use"]
    items = {i["vendor_product"]: i for i in kb.cpe_products(product.lower().replace(" ", "_"))["items"]}
    links: dict[str, set] = {}
    for k, item in items.items():
        for other in item["renamed_to"]:
            links.setdefault(k, set()).add(other)
            links.setdefault(other, set()).add(k)

    def group(start: str) -> set:
        seen, todo = set(), [start]
        while todo:
            if (k := todo.pop()) not in seen:
                seen.add(k)
                todo += links.get(k, ())
        return seen

    info = lambda k: items.get(k, {"count": 0, "deprecated": True})
    groups = [group(k) for k in items if name(k.split(":")[1]) == name(product)]
    best = max(groups, key=lambda g: sum(info(k)["count"] for k in g), default=set())
    found = sorted(best, key=lambda k: (info(k)["deprecated"], -info(k)["count"], k))
    return found + [k for k in rule.get("add", []) if k not in found]


def enrich(target: dict, products: dict, kb: KnowledgeBase) -> tuple[dict, list]:
    """(status fields, CVE records) for one target. Without a proven version nothing is matched."""
    product, version = target["product"], target["version"]
    if not product or not version:
        return {"status": "unresolved", "reason": "unknown_version" if product else "unknown_product"}, []
    base = {k: target[k] for k in ("target_id", "asset_id", "ip", "port", "product", "version", "source")}
    if target.get("ecosystem"):
        doc, status = kb.osv(target["ecosystem"], product, version), {}
        records = [{**base, "cpe": None, "cve": next((a for a in v["aliases"] if a.startswith("CVE-")), v["id"]),
                    "advisory": v["id"], "applicable": "verified", "matched": [f"{target['ecosystem']}:{product}@{version}"],
                    "cvss": {"vector": [s["score"] for s in v["severity"]]} if v["severity"] else None,
                    "kb": {"source": "osv", "url": f"https://osv.dev/vulnerability/{v['id']}",
                           "fetched_at": doc["fetched_at"]}} for v in doc["items"]]
    else:
        prefixes = resolve(product, kb, products)
        if not prefixes:
            return {"status": "unresolved", "reason": "no_cpe_mapping", "cpe_products": []}, []
        status = {"cpe": f"cpe:2.3:a:{prefixes[0]}:{version}:*:*:*:*:*:*:*", "cpe_products": prefixes}
        cves = {c["id"]: (c, d["fetched_at"]) for d in map(kb.nvd, prefixes) for c in d["items"]}
        records = []
        for cve_id, (cve, fetched_at) in sorted(cves.items()):
            result, matched = applicability(cve, set(prefixes), version, target["source"] == "package_inventory")
            if result is not False:
                records.append({**base, "cpe": status["cpe"], "cve": cve_id,
                                "applicable": "verified" if result else "possible", "matched": matched,
                                "cvss": cve["cvss"], "kb": {"source": "nvd", "fetched_at": fetched_at,
                                                            "url": f"https://nvd.nist.gov/vuln/detail/{cve_id}"}})
    for record in records:
        record["evidence_ids"] = target["evidence_ids"]
    records.sort(key=lambda r: -((r["cvss"] or {}).get("base_score") or 0))
    return {"status": "enriched", **status}, records


def run(graph: dict, products: dict, kb: KnowledgeBase, inventory: list = ()) -> dict:
    statuses, records = [], []
    for target in targets(graph, list(inventory)):
        try:
            status, found = enrich(target, products, kb)
        except LookupError as error:               # degrade, never skip silently
            status, found = {"status": "lookup_failed", "reason": str(error)}, []
        statuses.append({k: target[k] for k in ("target_id", "asset_id", "ip", "port", "product", "version", "source")}
                        | {"cpe": None, "cpe_products": None, "reason": None, **status, "cve_count": len(found)})
        records += found
    return {"schema_version": 2, "generated_at": time.time(), "input_snapshot_id": graph.get("snapshot_id"),
            "kb": kb.used, "targets": statuses, "vulnerabilities": records}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Module 7: software identity and CVE enrichment")
    parser.add_argument("--graph", type=Path, default=HERE.parent / "twin-graph/data/graph_snapshot.json")
    parser.add_argument("--inventory", type=Path, help="optional JSON list of {ip, port, product, version[, ecosystem]}")
    parser.add_argument("--products", type=Path, default=HERE / "config/products.json")
    parser.add_argument("--kb", type=Path, default=HERE / "data/kb", help="KB_CVE cache folder")
    parser.add_argument("--max-age-hours", type=float, default=24, help="refetch cache entries older than this")
    parser.add_argument("--offline", action="store_true", help="use only the cache, never the network")
    parser.add_argument("--out", type=Path, default=HERE / "data/vulnerability_evidence.json")
    args = parser.parse_args(argv)

    graph = json.loads(args.graph.read_text(encoding="utf-8"))
    products = {name(k): v for k, v in json.loads(args.products.read_text(encoding="utf-8")).items()
                if not k.startswith("_")}
    inventory = json.loads(args.inventory.read_text(encoding="utf-8")) if args.inventory else []
    kb = KnowledgeBase(args.kb, args.max_age_hours * 3600, args.offline, os.environ.get("NVD_API_KEY"))
    doc = run(graph, products, kb, inventory)

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.with_suffix(".tmp").write_text(json.dumps(doc, indent=2), encoding="utf-8")
    os.replace(args.out.with_suffix(".tmp"), args.out)
    for t in doc["targets"]:
        print(f"{t['ip']}:{t['port']} {t['product'] or '-'} {t['version'] or '-'} -> {t['status']}"
              f" ({t['reason'] or str(t['cve_count']) + ' CVEs'})")
    print(f"wrote {args.out} ({len(doc['vulnerabilities'])} CVE records)")
    return 1 if any(t["status"] == "lookup_failed" for t in doc["targets"]) else 0


if __name__ == "__main__":
    sys.exit(main())
