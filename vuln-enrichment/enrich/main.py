"""Module 7: attach CVEs to discovered software. NOTLINE Eq. 4, V(v) = M(CPE, KB_CVE).

Reads Module 6's graph_snapshot.json (plus an optional package inventory) and writes
vulnerability_evidence.json. It never imports another module.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
from pathlib import Path

from .kb import KnowledgeBase
from .match import affected_criteria, applicability, name

HERE = Path(__file__).resolve().parents[1]


def os_product(asset: dict) -> tuple[str, str | None]:
    """(product, version) for the OS a host named itself: 'Windows'+'7' -> ('Windows 7', None),
    'Linux'+'Ubuntu 14.04' -> ('Ubuntu', '14.04'). NVD keeps one product per Windows release, versionless."""
    flavor = asset.get("os_flavor") or ""
    if asset["os"] == "Windows":
        return f"Windows {flavor}".strip(), None
    found = re.fullmatch(r"(\D*?)\s*(\d[\d.]*)", flavor)
    return ((found[1] or asset["os"]), found[2]) if found else (flavor or asset["os"], None)


def targets(graph: dict, inventory: list) -> list[dict]:
    """One target per service, per self-named OS and per versioned client program.
    An inventory entry overrides the banner on the same ip:port, or adds asset software."""
    out = [{"target_id": s["service_id"], "asset_id": s["asset_id"], "ip": s["ip"], "port": s["port"],
            "product": s["product"], "version": s["version"], "source": "passive_banner",
            "evidence_ids": s["evidence_ids"]} for s in graph["services"]]
    for a in graph["assets"]:
        # Only an OS the host names in its own text (os_basis software:stated); a TCP fingerprint names a
        # kernel family, not a product release.
        if a.get("os_basis", "").endswith(":stated") and not a.get("ghost"):
            product, version = os_product(a)
            out.append({"target_id": f"{a['asset_id']}:os", "asset_id": a["asset_id"], "ip": (a["ips"] or [None])[0],
                        "port": None, "product": product, "version": version, "source": "os_fingerprint",
                        "evidence_ids": a.get("os_evidence_ids", [])})
    clients = {}
    for c in graph.get("software", []):
        if c["role"] == "client" and c.get("current", True) and c["name"] and c["version"]:
            row = clients.setdefault((c["asset_id"], c["name"], c["version"]), {
                "target_id": f"{c['asset_id']}:client:{c['name']}@{c['version']}", "asset_id": c["asset_id"],
                "ip": c["ip"], "port": None, "product": c["name"], "version": c["version"], "source": "client_software",
                "protocol": (c.get("software_type") or "").split("::")[0].lower() or None, "evidence_ids": []})
            row["evidence_ids"] = sorted(set(row["evidence_ids"]) | set(c["evidence_ids"]))
    out += clients.values()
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
    slug = product.lower().replace(" ", "_")
    if not re.fullmatch(r"[\w.~-]+", slug):   # e.g. "Software Update (unknown version) CFNetwork": no CPE name has these
        return rule.get("add", [])
    items = {i["vendor_product"]: i for i in kb.cpe_products(slug)["items"]}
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


def nvd_records(base: dict, prefixes: list, kb: KnowledgeBase, version: str | None, exact: bool,
                assumption: str | None, part: str = "a") -> list:
    """CVE records for one product. Without a version every CVE that names it is only 'possible',
    labelled with the assumption that put it there."""
    cpe = f"cpe:2.3:{part}:{prefixes[0]}:{version or '*'}:*:*:*:*:*:*:*"
    cves = {c["id"]: (c, d["fetched_at"]) for d in (kb.nvd(p, part) for p in prefixes) for c in d["items"]}
    records = []
    for cve_id, (cve, fetched_at) in sorted(cves.items()):
        if version:
            result, matched = applicability(cve, set(prefixes), version, exact)
        else:
            matched = affected_criteria(cve, set(prefixes))
            result = None if matched else False
        if result is not False:
            records.append({**base, "cpe": cpe, "cve": cve_id, "applicable": "verified" if result else "possible",
                            "assumption": assumption, "matched": matched, "cvss": cve["cvss"], "kev": cve.get("kev"),
                            "kb": {"source": "nvd", "fetched_at": fetched_at,
                                   "url": f"https://nvd.nist.gov/vuln/detail/{cve_id}"}})
    return records


# A CVE record links to a few of its target's source events; the full list sits once on the target.
# Copying all of an OS's ~1,000 sightings into each of its thousands of CVEs made a 1.2 GB file.
EVIDENCE_SAMPLE = 5


def enrich(target: dict, products: dict, kb: KnowledgeBase) -> tuple[dict, list]:
    """(status fields, CVE records) for one target. Only a proven version gives 'verified' records;
    an unknown version, or a runtime inferred from the framework (products.json runs_on), gives 'possible' ones."""
    product, version = target["product"], target["version"]
    if not product:
        return {"status": "unresolved", "reason": "unknown_product"}, []
    base = {k: target[k] for k in ("target_id", "asset_id", "ip", "port", "product", "version", "source")}
    if target.get("protocol"):
        base["protocol"] = target["protocol"]     # the client protocol: Module 8's client-side exploits need it
    if target["source"] == "os_fingerprint":
        return enrich_os(target, base, products, kb)
    records = []
    for runtime in products.get(name(product), {}).get("runs_on", []):
        if prefixes := resolve(runtime, kb, products):
            records += nvd_records({**base, "product": runtime, "version": None}, prefixes, kb, None, False,
                                   f"inferred_platform:{product}")
    prefixes = [] if target.get("ecosystem") else resolve(product, kb, products)
    if not version:
        status = {"status": "unresolved", "reason": "unknown_version", "cpe_products": prefixes}
        records += nvd_records(base, prefixes, kb, None, False, "unknown_version") if prefixes else []
    elif target.get("ecosystem"):
        doc, status = kb.osv(target["ecosystem"], product, version), {"status": "enriched"}
        records += [{**base, "cpe": None, "cve": next((a for a in v["aliases"] if a.startswith("CVE-")), v["id"]),
                     "advisory": v["id"], "applicable": "verified", "assumption": None,
                     "matched": [f"{target['ecosystem']}:{product}@{version}"],
                     "cvss": {"vector": [s["score"] for s in v["severity"]]} if v["severity"] else None,
                     "kb": {"source": "osv", "url": f"https://osv.dev/vulnerability/{v['id']}",
                            "fetched_at": doc["fetched_at"]}} for v in doc["items"]]
    elif not prefixes:
        status = {"status": "unresolved", "reason": "no_cpe_mapping", "cpe_products": []}
    else:
        status = {"status": "enriched", "cpe": f"cpe:2.3:a:{prefixes[0]}:{version}:*:*:*:*:*:*:*", "cpe_products": prefixes}
        records += nvd_records(base, prefixes, kb, version, target["source"] == "package_inventory", None)
    for record in records:
        record["evidence_ids"] = target["evidence_ids"][:EVIDENCE_SAMPLE]
    records.sort(key=lambda r: -((r["cvss"] or {}).get("base_score") or 0))
    return status, records


def enrich_os(target: dict, base: dict, products: dict, kb: KnowledgeBase) -> tuple[dict, list]:
    """An OS release: its CVEs are only ever 'possible'. The wire shows the release, never its patch level."""
    rule = products.get(name(target["product"]), {})
    prefixes = rule.get("use", []) if rule.get("part") == "o" else []
    if not prefixes:
        return {"status": "unresolved", "reason": "no_cpe_mapping", "cpe_products": []}, []
    records = nvd_records(base, prefixes, kb, target["version"], False, "os_patch_level_unknown", part="o")
    for record in records:
        record.update(applicable="possible", evidence_ids=target["evidence_ids"][:EVIDENCE_SAMPLE])
    records.sort(key=lambda r: -((r["cvss"] or {}).get("base_score") or 0))
    cpe = f"cpe:2.3:o:{prefixes[0]}:{target['version'] or '*'}:*:*:*:*:*:*:*"
    return {"status": "enriched", "cpe": cpe, "cpe_products": prefixes}, records


def priority_key(record: dict) -> tuple:
    """Look first at: proven, known exploited (CISA KEV date from NVD), usable from the network with no
    login and no victim action, then the higher CVSS score."""
    c = record["cvss"] or {}
    network = c.get("attack_vector") == "network"
    open_door = network and c.get("privileges_required") == "none"
    # CVSS v2 has no user-interaction field (None): rank it with the no-interaction flaws, the cautious side
    reach = 0 if open_door and c.get("user_interaction") is not True else 1 if open_door else 2 if network else 3
    return record["applicable"] != "verified", not record.get("kev"), reach, -(c.get("base_score") or 0), record["cve"]


def prioritize(records: list) -> None:
    """Rank each host's CVEs 1, 2, ... (the same CVE from two products shares a rank). Ordering only:
    every record is kept, so nothing is lost to the ranking."""
    rank: dict[tuple, int] = {}
    seen: dict = {}
    for r in sorted(records, key=priority_key):
        host = r.get("asset_id") or r.get("ip")
        if (host, r["cve"]) not in rank:
            seen[host] = seen.get(host, 0) + 1
            rank[host, r["cve"]] = seen[host]
    for r in records:
        r["priority"] = rank[r.get("asset_id") or r.get("ip"), r["cve"]]


def run(graph: dict, products: dict, kb: KnowledgeBase, inventory: list = ()) -> dict:
    statuses, records = [], []
    for target in targets(graph, list(inventory)):
        try:
            status, found = enrich(target, products, kb)
        except LookupError as error:               # degrade, never skip silently
            status, found = {"status": "lookup_failed", "reason": str(error)}, []
        statuses.append({k: target[k] for k in ("target_id", "asset_id", "ip", "port", "product", "version", "source")}
                        | {"cpe": None, "cpe_products": None, "reason": None, **status, "cve_count": len(found),
                           "evidence_ids": target["evidence_ids"]})
        records += found
    try:
        kev = {v["id"]: v["added"] for v in kb.kev()["items"]}
    except LookupError:                            # no catalogue: keep NVD's own cisaExploitAdd where cached
        kev = {}
    for r in records:
        r["kev"] = r.get("kev") or kev.get(r["cve"])
    prioritize(records)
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
              f" ({t['reason'] + ', ' if t['reason'] else ''}{t['cve_count']} CVEs)")
    print(f"wrote {args.out} ({len(doc['vulnerabilities'])} CVE records)")
    return 1 if any(t["status"] == "lookup_failed" for t in doc["targets"]) else 0


if __name__ == "__main__":
    sys.exit(main())
