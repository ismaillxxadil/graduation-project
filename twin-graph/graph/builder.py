"""Phi: Module 5 snapshot -> GraphModel. Pure and deterministic (NOTLINE Eq. 3).

Reads only the Module 5 snapshot JSON contract (asset-discovery/CONTRACT.md); it never
imports Module 5 code. Same snapshot in, same graph out.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
from collections import defaultdict
from pathlib import Path

from . import SCHEMA_VERSION
from .model import Edge, GraphModel
from .weights import edge_weights, representatives

DEFAULT_ZONES = Path(__file__).resolve().parents[1] / "config" / "zones.json"
SERVER_ROLES = {"server", "application_server"}


def stable_id(*parts: object) -> str:
    value = "\0".join("" if part is None else str(part) for part in parts)
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def usable_ip(value: str | None) -> bool:
    if not value:
        return False
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return False
    return not (ip.is_unspecified or ip.is_multicast or ip.is_loopback or ip.is_link_local
                or ip == ipaddress.ip_address("255.255.255.255"))


class Zones:
    def __init__(self, config: dict):
        self.default = config.get("default_zone", "external")
        self.zones = []
        for zone in config.get("zones", []):
            networks = [ipaddress.ip_network(cidr) for cidr in zone["cidrs"]]
            self.zones.append((zone, networks))

    @classmethod
    def load(cls, path: str | Path | None = None) -> "Zones":
        with open(path or DEFAULT_ZONES, encoding="utf-8") as handle:
            return cls(json.load(handle))

    def of(self, ip: str) -> str:
        try:
            address = ipaddress.ip_address(ip)
        except ValueError:
            return self.default
        for zone, networks in self.zones:
            if any(address.version == net.version and address in net for net in networks):
                return zone["name"]
        return self.default

    def rows(self, used: set[str]) -> list[dict]:
        rows = []
        for zone, _ in self.zones:
            if zone["name"] in used:
                rows.append({"name": zone["name"], "cidrs": list(zone["cidrs"]),
                             "description": zone.get("description"), "noise": bool(zone.get("noise"))})
        if self.default in used:
            rows.append({"name": self.default, "cidrs": [], "description": "no configured zone",
                         "noise": False})
        return rows


def version_text(version) -> str | None:
    """Zeek's structured version {major, minor, minor2, minor3, addl} -> '1.30.7'."""
    if not isinstance(version, dict):
        return None
    numbers = [version.get(key) for key in ("major", "minor", "minor2", "minor3")]
    parts = []
    for number in numbers:
        if number is None:
            break
        parts.append(str(number))
    text = ".".join(parts)
    if version.get("addl"):
        text = f"{text}-{version['addl']}" if text else str(version["addl"])
    return text or None


def _sorted_unique(values) -> list:
    return sorted({value for value in values if value is not None})


def relayed_claims(snapshot: dict) -> dict[str, str]:
    """claim_id -> asset it really belongs to, for software a proxy only passed along.

    A reverse proxy forwards the client's User-Agent to the backend and the backend's
    X-Powered-By back to the client, so Zeek also sees those headers on the proxy. A claim is
    relayed when the asset across one answered hop holds the same software: a client claim
    also held by an asset that talks to this one, an application-server claim also held by an
    asset this one talks to. Server banners are left alone: proxies replace them.
    """
    holders: dict[tuple, set[str]] = defaultdict(set)
    for claim in snapshot.get("software", []):
        holders[(claim["role"], claim["name"], claim.get("unparsed_version"))].add(claim["asset_id"])
    peers = {"client": defaultdict(set), "application_server": defaultdict(set)}
    for row in snapshot.get("interactions", []):
        src, dst = row.get("source_asset_id"), row.get("target_asset_id")
        # Only a web hop relays headers: two hosts of one release send the same APT User-Agent and
        # may also talk SSH or NetBIOS, which must not make one a proxy for the other.
        web = any(p in (row.get("protocol") or "") for p in ("http", "ssl"))
        if row["outcome"] == "response_observed" and src and dst and web:
            peers["client"][dst].add(src)
            peers["application_server"][src].add(dst)
    relayed = {}
    for claim in snapshot.get("software", []):
        role, aid = claim["role"], claim["asset_id"]
        if role in peers:
            origin = peers[role][aid] & holders[(role, claim["name"], claim.get("unparsed_version"))]
            if origin - {aid}:
                relayed[claim["claim_id"]] = min(origin - {aid})
    return relayed


def replaced_claims(claims: list[dict]) -> set[str]:
    """claim_ids a newer claim in the same slot replaced (upgrade, reinstall); kept as history.

    A slot is one server layer on one port, or one named program on an asset. A claim last seen
    before the newest claim in its slot was first seen is no longer what runs there.
    """
    slots: dict[tuple, list[dict]] = defaultdict(list)
    for c in claims:
        slot = c["port"] if c["role"] in SERVER_ROLES and c["port"] is not None else c["name"]
        slots[(c["asset_id"], c["role"], slot)].append(c)
    replaced = set()
    for group in slots.values():
        newest_start = max(c["first_seen_us"] for c in group)
        replaced |= {c["claim_id"] for c in group if c["last_seen_us"] < newest_start}
    return replaced


OS_RANK = {"stated": 4, "specific": 3, "generic": 2, "fuzzy": 1}


def choose_os(claims: list[dict]) -> tuple[dict, list[str]]:
    """One OS per asset from Module 5's OS claims -> (asset props, claim_ids in conflict).

    Text that names the OS beats an exact specific p0f match, which beats a generic one, which
    beats a fuzzy one; the newest wins a tie. Two different OS names at generic rank or better
    are a conflict (NAT, a shared IP, a spoofed banner); the best one is still used.
    """
    matched = [c for c in claims if c["match"] in OS_RANK and c.get("os_name") and c.get("os_class") != "!"]
    if not matched:
        return {"os": "unknown", "os_flavor": None,
                "os_basis": "unmatched_fingerprint" if claims else "none"}, []
    # A flavor with a version ("Ubuntu 16.04", "7") beats a bare one ("Ubuntu", None) at the same rank.
    best = max(matched, key=lambda c: (OS_RANK[c["match"]], any(ch.isdigit() for ch in c.get("os_flavor") or ""),
                                       c["last_seen_us"]))
    strong = [c for c in matched if OS_RANK[c["match"]] >= OS_RANK["generic"]]
    conflict = sorted(c["claim_id"] for c in strong) if len({c["os_name"] for c in strong}) > 1 else []
    return {"os": best["os_name"],
            "os_flavor": best["os_flavor"] if best["match"] in ("stated", "specific") else None,
            "os_basis": f'{best["method"]}:{best["match"]}'}, conflict


def build(snapshot: dict, zones: Zones | None = None, include_expired: bool = False) -> GraphModel:
    zones = zones or Zones.load()
    events = {row["event_id"]: row for row in snapshot.get("events", [])}
    source_events = {eid for eid, row in events.items() if row.get("event_type") != "lifecycle_maintenance"}
    times = [row["observed_at_us"] for eid, row in events.items() if eid in source_events]
    capture_start = min(times) if times else None
    capture_end = max(times) if times else None

    # Entity -> Module 4 event ids, from the change log (every fact points to its source).
    merged_into: dict[str, str] = {}
    entity_events: dict[tuple[str, str], set[str]] = defaultdict(set)
    for change in sorted(snapshot.get("changes", []), key=lambda c: c["change_id"]):
        if change["event_id"] in source_events:
            entity_events[(change["entity_type"], change["entity_id"])].add(change["event_id"])
        if change["action"] == "identity_merged":
            payload = json.loads(change["payload_json"]) if isinstance(change.get("payload_json"), str) \
                else change.get("payload", {})
            merged_into[payload["from_asset_id"]] = payload["to_asset_id"]

    def final(asset_id: str) -> str:
        seen = set()
        while asset_id in merged_into and asset_id not in seen:
            seen.add(asset_id)
            asset_id = merged_into[asset_id]
        return asset_id

    asset_events: dict[str, set[str]] = defaultdict(set)
    for (entity_type, entity_id), ids in entity_events.items():
        if entity_type == "asset":
            asset_events[final(entity_id)] |= ids

    assets = {row["asset_id"]: row for row in snapshot.get("assets", [])}
    in_graph = {aid: include_expired or row["lifecycle_state"] != "expired" for aid, row in assets.items()}
    flags: list[dict] = []

    # ---- addresses -> identity tuple (MAC, IP, hostname) ----
    proven_ips: dict[str, set[str]] = defaultdict(set)
    requested_ips: dict[str, set[str]] = defaultdict(set)
    macs: dict[str, set[str]] = defaultdict(set)
    hostnames: dict[str, set[str]] = defaultdict(set)
    for row in snapshot.get("addresses", []):
        aid = row["asset_id"]
        (requested_ips if row["association_state"] == "requested" else proven_ips)[aid].add(row["ip"])
        if row.get("mac"):
            macs[aid].add(row["mac"].lower())
        if row.get("hostname"):
            hostnames[aid].add(row["hostname"])
    for aid, row in assets.items():
        if row["identity_key"].startswith("mac:"):
            macs[aid].add(row["identity_key"][4:].lower())

    # ---- activity time tau_last: conversations, service answers, software (never DHCP) ----
    activity: dict[str, int] = {}

    def touch(aid, seen):
        if aid and seen is not None:
            activity[aid] = max(activity.get(aid, seen), seen)

    for row in snapshot.get("interactions", []):
        touch(row.get("source_asset_id"), row["observed_at_us"])
        touch(row.get("target_asset_id"), row["observed_at_us"])
    for row in snapshot.get("services", []):
        touch(row["asset_id"], row["last_seen_us"])
    for row in snapshot.get("software", []):
        touch(row["asset_id"], row["last_seen_us"])

    # ---- software ----
    software_rows = []
    server_claims: dict[tuple[str, int], list[dict]] = defaultdict(list)
    relayed = relayed_claims(snapshot)
    for row in snapshot.get("software", []):
        if row["claim_id"] in relayed:
            flags.append({"kind": "relayed_software", "claim_id": row["claim_id"], "asset_id": row["asset_id"],
                          "name": row["name"], "from_asset_id": relayed[row["claim_id"]]})
            continue
        version = version_text(row.get("version"))
        software_rows.append({
            "claim_id": row["claim_id"], "asset_id": row["asset_id"], "ip": row["ip"], "port": row["port"],
            "role": row["role"], "software_type": row["software_type"], "name": row["name"],
            "version": version, "raw_version": row.get("unparsed_version"),
            "attribution": row["attribution"], "first_seen_us": row["first_seen_us"],
            "last_seen_us": row["last_seen_us"], "in_graph": in_graph.get(row["asset_id"], False),
            "evidence_ids": sorted(entity_events.get(("software", row["claim_id"]), ())),
        })
    replaced = replaced_claims(software_rows)
    for claim in software_rows:
        claim["current"] = claim["claim_id"] not in replaced
        if claim["role"] in SERVER_ROLES and claim["port"] is not None:
            server_claims[(claim["asset_id"], claim["port"])].append(claim)

    # ---- services (Module 7's input: product/version only when software proves it) ----
    service_rows = []
    service_by_endpoint: dict[tuple[str, int, str], str] = {}
    edges: list[Edge] = []
    for row in snapshot.get("services", []):
        claims = server_claims.get((row["asset_id"], row["port"]), [])
        # Two layers: the server itself (Zeek HTTP::SERVER, e.g. nginx) and the app framework
        # behind it (HTTP::APPSERVER from X-Powered-By, e.g. Express). Both can be true at once.
        # product/version come from the server layer; a framework is used only when no server
        # claim exists. Only current claims count (replaced ones are history); two different
        # current claims on one layer are a conflict. Claims are compared by the raw text Zeek
        # saw, so an older parse with no structured version is the same software, not a conflict.
        current = [c for c in claims if c["current"]]
        frameworks = sorted({c["name"] for c in current if c["role"] == "application_server" and c["name"]})
        product = version = None
        for layer in ("server", "application_server"):
            layer_claims = [c for c in current if c["role"] == layer]
            identities = {(c["name"], c["raw_version"]) for c in layer_claims}
            if len(identities) == 1:
                best = max(layer_claims, key=lambda c: c["version"] is not None)
                product, version = best["name"], best["version"]
                break
            if len(identities) > 1:
                flags.append({"kind": "conflicting_software", "service_id": row["service_id"], "layer": layer,
                              "claims": sorted(c["claim_id"] for c in layer_claims)})
                break
        service_rows.append({
            "service_id": row["service_id"], "asset_id": row["asset_id"], "ip": row["ip"],
            "port": row["port"], "transport": row["transport"],
            "protocols": sorted(p for p in (row.get("protocol") or "").split(",") if p),
            "application_protocol": row.get("protocol"), "state": row["state"],
            "product": product, "version": version, "app_frameworks": frameworks,
            "first_seen_us": row["first_seen_us"], "last_seen_us": row["last_seen_us"],
            "in_graph": in_graph.get(row["asset_id"], False),
            "evidence_ids": sorted(entity_events.get(("service", row["service_id"]), ())),
        })
        service_by_endpoint[(row["asset_id"], row["port"], row["transport"])] = row["service_id"]
        edges.append(Edge("RUNS_SERVICE", stable_id("RUNS_SERVICE", row["asset_id"], row["service_id"]),
                          row["asset_id"], row["service_id"], {"in_graph": in_graph.get(row["asset_id"], False)}))
        for claim in claims:
            edges.append(Edge("RUNS_SOFTWARE", stable_id("RUNS_SOFTWARE", row["service_id"], claim["claim_id"]),
                              row["service_id"], claim["claim_id"], {"in_graph": claim["in_graph"]}))
    for claim in software_rows:
        if claim["role"] not in SERVER_ROLES:
            edges.append(Edge("HAS_SOFTWARE", stable_id("HAS_SOFTWARE", claim["asset_id"], claim["claim_id"]),
                              claim["asset_id"], claim["claim_id"], {"in_graph": claim["in_graph"]}))

    # ---- interactions -> COMMUNICATES_WITH (answered) and ATTEMPTED (no answer) ----
    probes = {eid: row.get("probe_id") for eid, row in events.items()}
    talks: dict[tuple, list[dict]] = defaultdict(list)
    attempts: dict[tuple, list[dict]] = defaultdict(list)
    for row in snapshot.get("interactions", []):
        src, dst = row.get("source_asset_id"), row.get("target_asset_id")
        if not src or src not in assets:
            continue
        if row["outcome"] == "response_observed" and dst in assets:
            talks[(src, dst, row.get("target_port"), row["transport"])].append(row)
        elif row["outcome"] == "target_contact_only" and usable_ip(row.get("target_ip")):
            attempts[(src, row["target_ip"], row.get("target_port"), row["transport"])].append(row)

    # Logins the server accepted (Module 5 'login' evidence): proof the client holds a credential.
    logins: dict[tuple, set[str]] = defaultdict(set)
    for row in snapshot.get("evidence", []):
        if row["kind"] == "login" and row["event_id"] in source_events:
            claim = row["claim"]
            logins[(claim["source_ip"], claim["target_ip"], claim["target_port"])].add(row["event_id"])

    for (src, dst, port, transport), rows in sorted(talks.items(), key=lambda item: tuple(map(str, item[0]))):
        weights = edge_weights(rows)
        login_ids = set().union(*(logins.get((r["source_ip"], r["target_ip"], port), ()) for r in rows))
        edges.append(Edge("COMMUNICATES_WITH", stable_id("COMMUNICATES_WITH", src, dst, port, transport), src, dst, {
            **weights, "port": port, "transport": transport,
            "service_id": service_by_endpoint.get((dst, port, transport)),
            "probes": _sorted_unique(probes.get(row["event_id"]) for row in rows),
            "in_graph": in_graph[src] and in_graph[dst], "inferred": False,
            "evidence_ids": sorted(row["event_id"] for row in rows),
            "login_evidence_ids": sorted(login_ids),
        }))

    endpoints: dict[str, dict] = {}
    for (src, ip, port, transport), rows in sorted(attempts.items(), key=lambda item: tuple(map(str, item[0]))):
        endpoint_id = stable_id("endpoint", ip)
        endpoints.setdefault(endpoint_id, {"endpoint_id": endpoint_id, "ip": ip, "zone": zones.of(ip),
                                           "confirmed": False, "in_graph": False})
        endpoints[endpoint_id]["in_graph"] = endpoints[endpoint_id]["in_graph"] or in_graph[src]
        flows = representatives(rows)
        edges.append(Edge("ATTEMPTED", stable_id("ATTEMPTED", src, ip, port, transport), src, endpoint_id, {
            "ip": ip, "port": port, "transport": transport, "attempts": len(flows), "sightings": len(rows),
            "first_seen_us": min(r["observed_at_us"] for r in rows),
            "last_seen_us": max(r["observed_at_us"] for r in rows),
            "in_graph": in_graph[src], "inferred": False,
            "evidence_ids": sorted(row["event_id"] for row in rows),
        }))

    # ---- zones ----
    used_zones: set[str] = set()
    asset_zones: dict[str, list[str]] = {}
    for aid in assets:
        names = sorted({zones.of(ip) for ip in proven_ips[aid]})
        asset_zones[aid] = names
        used_zones |= set(names)
        for name in names:
            edges.append(Edge("IN_ZONE", stable_id("IN_ZONE", aid, name), aid, name,
                              {"in_graph": in_graph[aid], "inferred": False}))
    used_zones |= {row["zone"] for row in endpoints.values()}
    zone_rows = [dict(row, in_graph=True) for row in zones.rows(used_zones)]

    # ---- inferred: the same device seen twice when its DHCP lease was never proven ----
    owners: dict[str, list[str]] = defaultdict(list)
    for aid, ips in proven_ips.items():
        for ip in ips:
            owners[ip].append(aid)
    for aid, ips in sorted(requested_ips.items()):
        for ip in sorted(ips):
            for other in sorted(owners.get(ip, [])):
                if other == aid:
                    continue
                edges.append(Edge("MAY_BE_SAME", stable_id("MAY_BE_SAME", aid, other, ip), aid, other, {
                    "reason": "dhcp_requested_ip_matches_observed_ip", "ip": ip, "inferred": True,
                    "in_graph": in_graph[aid] and in_graph[other],
                }))
                flags.append({"kind": "possible_duplicate_device", "asset_ids": [aid, other], "ip": ip})

    # ---- OS (paper 4.2 passive fingerprinting); OS text a proxy only relayed is not its own ----
    os_claims: dict[str, list[dict]] = defaultdict(list)
    for row in snapshot.get("os", []):
        if row.get("source_claim_id") not in relayed:
            os_claims[row["asset_id"]].append(row)

    # ---- assets: state vector S(v) = (ID, CPE, V, tau_last) ----
    asset_rows = []
    for aid, row in sorted(assets.items()):
        cpe = []  # Module 7 derives CPE names; the graph never guesses them.
        os_props, conflict = choose_os(os_claims[aid])
        if conflict:
            flags.append({"kind": "conflicting_os", "asset_id": aid, "claims": conflict})
        backing = [c["claim_id"] for c in os_claims[aid] if c.get("os_name") == os_props["os"]]
        asset_rows.append({
            "asset_id": aid, "identity_key": row["identity_key"], "identity_state": row["identity_state"],
            "scope": row["scope"], "lifecycle": row["lifecycle_state"],
            "ghost": row["lifecycle_state"] == "dormant", "in_graph": in_graph[aid],
            "macs": sorted(macs[aid]), "ips": sorted(proven_ips[aid]), "requested_ips": sorted(requested_ips[aid]),
            "hostnames": sorted(hostnames[aid]), "zones": asset_zones[aid], "cpe": cpe, "vulnerabilities": [],
            **os_props, "os_evidence_ids": sorted({e for c in backing for e in entity_events.get(("os", c), ())}),
            "tau_last": activity.get(aid), "first_seen_us": row["first_seen_us"], "last_seen_us": row["last_seen_us"],
            "evidence_ids": sorted(asset_events.get(aid, ())),
        })

    removed = {old: f"merged_into:{final(old)}" for old in sorted(merged_into) if old not in assets}
    edges.sort(key=lambda edge: (edge.type, edge.edge_id))
    flags.sort(key=lambda flag: json.dumps(flag, sort_keys=True))
    meta = {
        "schema_version": SCHEMA_VERSION,
        "source_change_watermark": snapshot.get("change_watermark", 0),
        "source_schema_version": snapshot.get("schema_version"),
        "capture_start_us": capture_start, "capture_end_us": capture_end,
        "include_expired": include_expired, "lifecycle_source": "module5",
    }
    return GraphModel(
        meta=meta,
        nodes={
            "Asset": asset_rows,
            "Service": sorted(service_rows, key=lambda r: r["service_id"]),
            "Software": sorted(software_rows, key=lambda r: r["claim_id"]),
            "Zone": sorted(zone_rows, key=lambda r: r["name"]),
            "Endpoint": sorted(endpoints.values(), key=lambda r: r["endpoint_id"]),
        },
        edges=edges,
        removed=removed,
        flags=flags,
    )


def load_snapshot(path: str | Path) -> dict:
    with open(path, encoding="utf-8") as handle:
        return json.load(handle)
