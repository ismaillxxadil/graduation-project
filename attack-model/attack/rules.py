"""Module 8 rules: feasible attack actions over G_t (NotLine 6.1), MulVAL-style, no I/O."""

from __future__ import annotations

import hashlib
from collections import Counter

RANK = {"none": 0, "user": 1, "root": 2}

# CVSS exploitability coefficients (FIRST specs). v4 has no sub-score, so it reuses v3.1's.
V3 = {"AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}, "AC": {"L": 0.77, "H": 0.44},
      "PR": {"N": 0.85, "L": 0.62, "H": 0.27}, "UI": {"N": 0.85, "R": 0.62, "P": 0.62, "A": 0.62}}
V2 = {"AV": {"N": 1.0, "A": 0.646, "L": 0.395}, "AC": {"L": 0.71, "M": 0.61, "H": 0.35},
      "Au": {"N": 0.704, "S": 0.56, "M": 0.45}}


def cvss_probability(cvss: dict) -> float:
    """Assumed success probability: the CVSS exploitability sub-score scaled to (0, 1].
    A ranking weight from AV/AC/PR/UI as in NotLine, not a measured probability."""
    m = dict(part.split(":", 1) for part in cvss["vector"].split("/") if ":" in part)
    if str(cvss.get("version")).startswith("2"):
        return round(V2["AV"][m["AV"]] * V2["AC"][m["AC"]] * V2["Au"][m["Au"]] / (1.0 * 0.71 * 0.704), 4)
    ac = "H" if m.get("AC") == "H" or m.get("AT") == "P" else "L"  # v4 attack requirements = harder
    # shortcut: v3 scope-changed PR weights (0.68/0.5) are ignored; they only matter for PR:L/H.
    score = 8.22 * V3["AV"][m["AV"]] * V3["AC"][ac] * V3["PR"][m.get("PR", "N")] * V3["UI"][m.get("UI", "N")]
    return round(min(1.0, score / 3.887), 4)


def _control(cvss: dict) -> bool:
    """Only a high confidentiality or integrity impact can hand over the host; availability-only is DoS."""
    m = dict(part.split(":", 1) for part in cvss["vector"].split("/") if ":" in part)
    return "H" in (m.get("C"), m.get("I"), m.get("VC"), m.get("VI")) or "C" in (m.get("C"), m.get("I"))  # v2: C = complete


def _remote(cvss: dict) -> str | None:
    """Why a CVE cannot be a remote exploit, or None if it can."""
    if not _control(cvss):
        return "no_control_impact"
    if cvss["attack_vector"] not in ("network", "adjacent"):
        return cvss["attack_vector"] or "unknown_vector"
    if cvss["privileges_required"] != "none":
        return "requires_privileges"
    return "requires_user_interaction" if cvss.get("user_interaction") else None


def _client(cvss: dict) -> bool:
    """A flaw in client software the victim triggers by fetching attacker content (MulVAL's client exploit)."""
    return (cvss["attack_vector"] == "network" and cvss["privileges_required"] == "none"
            and bool(cvss.get("user_interaction")) and _control(cvss))


def _local(cvss: dict) -> bool:
    return cvss["attack_vector"] == "local" and cvss["privileges_required"] in ("none", "low") and _control(cvss)


def _ranked(records: list[dict], factor: float = 1.0) -> list[dict]:
    """Best CVE first. A 'possible' CVE (worst case only) is down-weighted by the assumed factor and keeps its label."""
    rows = [{"cve": r["cve"], "vector": r["cvss"]["vector"],
             "p": round(cvss_probability(r["cvss"]) * (1.0 if r["applicable"] == "verified" else factor), 4),
             **({"assumption": r.get("assumption") or "possible"} if r["applicable"] != "verified" else {})}
            for r in records]
    return sorted(rows, key=lambda row: (-row["p"], row["cve"]))


def _basis(best: dict) -> str:
    return f"cvss_exploitability:{best['cve']}" + (f"*possible_factor:{best['assumption']}" if "assumption" in best else "")


def _id(*parts) -> str:
    return hashlib.sha256("|".join(map(str, parts)).encode()).hexdigest()


def _action(kind, src, dst, service, reach, probability, basis, alpha, evidence_ids, cves=(), level="user"):
    prerequisites = [{"type": "privilege", "asset": src, "at_least": "user"}]
    if src != dst:
        prerequisites.append({"type": "reach", "source": src, "target": dst, "port": service["port"],
                              "transport": service["transport"], "evidence": reach})
    return {"action_id": _id(kind, src, dst, service["service_id"]), "kind": kind, "source": src, "target": dst,
            "service_id": service["service_id"], "port": service["port"], "prerequisites": prerequisites,
            "effects": [{"type": "privilege", "asset": dst, "level": level}],
            "assumed_probability": probability, "probability_basis": basis, "alpha": alpha,
            "cves": list(cves), "evidence_ids": sorted(evidence_ids)}


def build_actions(snapshot: dict, model: dict, worst_case: bool = False) -> tuple[list[dict], list[dict]]:
    """Every feasible action in G_t, plus why each service yields none.
    worst_case also uses 'possible' CVEs (unknown version, inferred runtime), labelled and down-weighted."""
    factor, wanted = model["possible_factor"], ("verified", "possible") if worst_case else ("verified",)
    assets = {a["asset_id"]: a for a in snapshot["assets"]}
    zones = {aid: set(a["zones"]) for aid, a in assets.items()}
    ips = {aid: set(a["ips"]) for aid, a in assets.items()}
    observed = {(e["source"], e["target"], e["port"], e["transport"]): e for e in snapshot["observed_edges"]}
    blocked = {(e["source"], e.get("ip"), e["port"]) for e in snapshot["attempted_edges"]}
    zone_reached: dict[tuple, set] = {}
    for (src, *key) in observed:
        zone_reached.setdefault(tuple(key), set()).update(zones.get(src, ()))

    def reach(src, svc):
        key = (svc["asset_id"], svc["port"], svc["transport"])
        if (src, *key) in observed:
            return "observed"
        if any((src, ip, svc["port"]) in blocked for ip in ips[svc["asset_id"]]):
            return None  # the network answered "no" to this source
        if zones[src] & zone_reached.get(key, set()):
            return "zone_peer"
        return "same_zone" if zones[src] & zones[svc["asset_id"]] else None

    records: dict[str, list[dict]] = {}
    os_records: dict[str, list[dict]] = {}
    for r in snapshot["vulnerabilities"]:
        records.setdefault(r["target_id"], []).append(r)
        if r.get("source") == "os_fingerprint" and r["applicable"] in wanted and r.get("cvss"):
            os_records.setdefault(r["asset_id"], []).append(r)
    targets = {t["target_id"]: t for t in snapshot["vulnerability_layer"].get("targets", [])}
    auth, os_protocols = set(model["auth_protocols"]), set(model["os_protocols"])
    actions, excluded = [], []
    for aid, rows in sorted(os_records.items()):
        local = _ranked([r for r in rows if _local(r["cvss"])], factor)
        if local:
            os_svc = {"service_id": f"{aid}:os", "port": None, "transport": None}
            actions.append(_action("exploit_local", aid, aid, os_svc, None, local[0]["p"], _basis(local[0]),
                                   0, rows[0]["evidence_ids"], local, level="root"))
    for svc in snapshot["services"]:
        dst = svc["asset_id"]
        protocols = set((svc.get("application_protocol") or "").split(","))
        verified = [r for r in records.get(svc["service_id"], []) if r["applicable"] in wanted and r.get("cvss")]
        # shortcut: an OS's remote CVE is assumed reachable through the OS's own network services
        # (model os_protocols); NVD does not say which port a kernel or system flaw listens on.
        verified += [r for r in os_records.get(dst, []) if protocols & os_protocols and _remote(r["cvss"]) is None]
        remote = [r for r in verified if _remote(r["cvss"]) is None]
        local = _ranked([r for r in verified if _local(r["cvss"])], factor)
        mine = []
        if local:
            mine.append(_action("exploit_local", dst, dst, svc, None, local[0]["p"], _basis(local[0]),
                                0, svc["evidence_ids"], local, level="root"))
        for src in sorted(assets):
            level = remote and src != dst and reach(src, svc)
            # AV:adjacent needs the same network segment, not just a routed path.
            usable = _ranked([r for r in remote if r["cvss"]["attack_vector"] == "network"
                              or zones[src] & zones[dst]], factor) if level else []
            if usable:
                edge = observed.get((src, dst, svc["port"], svc["transport"]), {})
                mine.append(_action("exploit_remote", src, dst, svc, level, usable[0]["p"],
                                    _basis(usable[0]), edge.get("flows_per_hour", 0),
                                    edge.get("evidence_ids", []), usable))
        # ICMP edges have no port (None), so sort on the text form: the order only needs to be stable.
        for (src, target, port, transport), edge in sorted(observed.items(), key=lambda item: repr(item[0])):
            # Only a login the server accepted (NTLM success, SSH auth_success) proves a credential;
            # a reply on an auth port is just as likely a scanner.
            if ((target, port, transport) == (dst, svc["port"], svc["transport"]) and protocols & auth
                    and edge.get("login_evidence_ids")):
                mine.append(_action("valid_account", src, dst, svc, "observed", model["credential_probability"],
                                    "assumed:credential_probability", edge["flows_per_hour"],
                                    edge["evidence_ids"] + edge["login_evidence_ids"]))
        actions += mine
        if not mine:
            excluded.append({"service_id": svc["service_id"], "asset_id": dst, "port": svc["port"],
                             **_why(targets.get(svc["service_id"]), records.get(svc["service_id"], []), verified, remote)})
    actions += _client_actions(snapshot, records, wanted, factor)
    return sorted(actions, key=lambda a: a["action_id"]), excluded


def _client_actions(snapshot: dict, records: dict, wanted: tuple, factor: float) -> list[dict]:
    """exploit_client: the victim's client program fetched from a server the attacker holds (watering hole).
    Needs an observed victim -> server edge on the client's protocol, and a user who opens the content."""
    services = {(s["asset_id"], s["port"], s["transport"]): s for s in snapshot["services"]}
    out = []
    for target_id, rows in sorted(records.items()):
        if rows[0].get("source") != "client_software":
            continue
        usable = _ranked([r for r in rows if r["applicable"] in wanted and r.get("cvss") and _client(r["cvss"])], factor)
        victim, protocol = rows[0]["asset_id"], rows[0].get("protocol")
        for edge in snapshot["observed_edges"]:
            svc = services.get((edge["target"], edge["port"], edge["transport"]))
            if not usable or edge["source"] != victim or not svc or edge["target"] == victim \
                    or protocol not in (svc.get("application_protocol") or "").split(","):
                continue
            action = _action("exploit_client", edge["target"], victim, {**svc, "service_id": target_id},
                             None, usable[0]["p"], _basis(usable[0]) + "*assumed:user_interaction",
                             edge["flows_per_hour"], edge["evidence_ids"], usable)
            action["action_id"] = _id("exploit_client", edge["target"], victim, target_id, svc["service_id"])
            action["prerequisites"][1] = {"type": "reach", "source": victim, "target": edge["target"],
                                          "port": svc["port"], "transport": svc["transport"], "evidence": "observed"}
            out.append(action)
    return out


def _why(target: dict | None, records: list[dict], verified: list[dict], remote: list[dict]) -> dict:
    if target is None:
        return {"reason": "not_enriched"}
    if target["status"] != "enriched":
        return {"reason": f"{target['status']}:{target.get('reason') or target.get('error')}"}
    if not records:
        return {"reason": "no_cve"}
    if not verified:
        return {"reason": "possible_only"}
    if not remote:
        return {"reason": "no_remote_cve", "blockers": dict(Counter(_remote(r["cvss"]) for r in verified))}
    return {"reason": "unreachable"}


def priv_level(asset: dict, services: list[dict], model: dict) -> tuple[int, str]:
    """NotLine PrivLevel(v) in 1..5 from the node's OS and role (its services); zone overrides win."""
    for zone in asset["zones"]:
        if zone in model["zone_priv_level"]:
            return model["zone_priv_level"][zone], f"zone:{zone}"
    levels = [(model["priv_level"][p], p) for s in services
              for p in (s.get("application_protocol") or "").split(",") if p in model["priv_level"]]
    if asset.get("os") in model["os_priv_level"]:
        levels.append((model["os_priv_level"][asset["os"]], f'os:{asset["os"]}'))
    return max(levels) if levels else (model["priv_level_default"], "default")


def resolve(selector: str, assets: list[dict]) -> list[str]:
    """Asset ids for an asset_id, IP, hostname or zone:<name>."""
    if selector.startswith("zone:"):
        return sorted(a["asset_id"] for a in assets if selector[5:] in a["zones"])
    return sorted(a["asset_id"] for a in assets
                  if selector == a["asset_id"] or selector in a["ips"] or selector in a["hostnames"])


def closure(actions: list[dict], privileges: dict[str, str]) -> dict[str, str]:
    """MulVAL fixed point: the highest privilege reachable on each asset, ignoring probability."""
    state, changed = dict(privileges), True
    while changed:
        changed = False
        for action in actions:
            if all(RANK[state.get(p["asset"], "none")] >= RANK[p["at_least"]]
                   for p in action["prerequisites"] if p["type"] == "privilege"):
                for effect in action["effects"]:
                    if RANK[effect["level"]] > RANK[state.get(effect["asset"], "none")]:
                        state[effect["asset"]], changed = effect["level"], True
    return state
