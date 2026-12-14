"""Direct observation-to-state processing for Module 5."""

from __future__ import annotations

import json
import time
from datetime import datetime, timezone

from .db import (
    VOLUME_COLUMNS,
    add_change,
    add_evidence,
    connect_module4,
    connect_state,
    finish_event,
    get_cursor,
    insert_event,
    read_batch,
    save_cursor,
    stable_id,
    transaction,
)
from .osfp import from_syn, from_text
from .rules import (
    connection_rule,
    connection_volume,
    dhcp_rule,
    login_rule,
    names_rule,
    scope_for,
    service_rule,
    software_rule,
    ssdp_rule,
    usable_ip,
)

IDENTITY_WINDOW_US = 10_000_000
CORRELATION_WINDOW_US = 100_000
LEASE_CONTINUITY_US = 3_600 * 1_000_000
DEFAULT_DORMANT_AFTER_US = 3_600 * 1_000_000
DEFAULT_EXPIRED_AFTER_US = 24 * 3_600 * 1_000_000
SERVICE_STATES = ("announced", "response_observed", "protocol_observed", "confirmed")   # weakest first
BOUND = ("assigned", "link_bound")   # an address its MAC owns: a DHCP ACK, or the host's own ARP
SERVER_ROLES = {"server", "application_server"}


def _identity_key(ip: str | None = None, mac: str | None = None) -> str:
    return f"mac:{mac.lower()}" if mac else f"ip:{ip}"


def _ensure_asset(con, scope: str, key: str, state: str, seen: int, ip: str | None = None,
                  initial_lifecycle: str = "active") -> str:
    row = None
    if ip and key.startswith("ip:"):
        # A DHCP ACK or the host's own ARP proves which MAC owns this IP from that moment
        # on, so traffic observed after it belongs to the MAC device (problem 2).
        row = con.execute(
            "SELECT x.asset_id FROM addresses x JOIN assets a ON a.asset_id=x.asset_id "
            "WHERE x.scope=? AND x.ip=? AND x.association_state IN ('assigned','link_bound') "
            "AND a.identity_key LIKE 'mac:%' AND x.first_seen_us <= ? "
            "ORDER BY x.first_seen_us DESC LIMIT 1",
            (scope, ip, seen),
        ).fetchone()
    if row is None:
        row = con.execute("SELECT asset_id FROM assets WHERE scope=? AND identity_key=?", (scope, key)).fetchone()
    if row:
        asset_id = row[0]
    else:
        asset_id = None
        if key.startswith("mac:") and scope != "unscoped":
            row = con.execute(
                "SELECT a.asset_id FROM assets a "
                "WHERE a.identity_key=? AND a.scope='unscoped' "
                "AND NOT EXISTS (SELECT 1 FROM addresses x WHERE x.asset_id=a.asset_id) "
                "LIMIT 1",
                (key,),
            ).fetchone()
            if row:
                asset_id = row[0]
                con.execute("UPDATE assets SET scope=? WHERE asset_id=?", (scope, asset_id))
        if asset_id is None and key.startswith("mac:") and scope == "unscoped":
            rows = con.execute(
                "SELECT asset_id FROM assets WHERE identity_key=? AND scope!='unscoped'",
                (key,),
            ).fetchall()
            if len(rows) == 1:
                asset_id = rows[0][0]
        if asset_id is None and ip and key.startswith("ip:"):
            row = con.execute(
                "SELECT a.asset_id FROM assets a JOIN addresses x ON x.asset_id=a.asset_id "
                "WHERE x.scope=? AND x.ip=? AND x.association_state!='requested' "
                "ORDER BY x.last_seen_us DESC LIMIT 1",
                (scope, ip),
            ).fetchone()
            asset_id = row[0] if row else None
        if asset_id is None:
            asset_id = stable_id("asset", scope, key)
            con.execute(
                "INSERT INTO assets(asset_id,scope,identity_key,identity_state,lifecycle_state,first_seen_us,last_seen_us) "
                "VALUES (?,?,?,?,?,?,?)",
                (asset_id, scope, key, state, initial_lifecycle, seen, seen),
            )
    con.execute(
        "UPDATE assets SET first_seen_us=MIN(first_seen_us,?), last_seen_us=MAX(last_seen_us,?) WHERE asset_id=?",
        (seen, seen, asset_id),
    )
    return asset_id


def _address(con, asset_id: str, scope: str, ip: str, seen: int, event_id: str,
             state: str, mac: str | None = None) -> str:
    address_id = stable_id("address", asset_id, scope, ip)
    con.execute(
        "INSERT INTO addresses(address_id,asset_id,scope,ip,mac,hostname,association_state,first_seen_us,last_seen_us) "
        "VALUES (?,?,?,?,?,?,?,?,?) ON CONFLICT(asset_id,scope,ip) DO UPDATE SET "
        "mac=COALESCE(excluded.mac,mac), hostname=COALESCE(excluded.hostname,hostname), "
        "association_state=CASE WHEN excluded.association_state='assigned' THEN 'assigned' "
        "WHEN excluded.association_state='link_bound' AND association_state!='assigned' THEN 'link_bound' "
        "WHEN association_state='requested' THEN excluded.association_state ELSE association_state END, "
        "first_seen_us=MIN(first_seen_us,excluded.first_seen_us), "
        "last_seen_us=MAX(last_seen_us,excluded.last_seen_us)",
        (address_id, asset_id, scope, ip, mac, _best_name(con, scope, ip), state, seen, seen),
    )
    add_change(con, "address", address_id, event_id, "observed", seen, {
        "asset_id": asset_id, "scope": scope, "ip": ip, "state": state,
    })
    return address_id


def _best_name(con, scope: str, ip: str) -> str | None:
    """A name the host gave itself (DHCP, NTLM) beats one a resolver gave it; then the newest."""
    row = con.execute(
        "SELECT hostname FROM names WHERE scope=? AND ip=? "
        "ORDER BY self_declared DESC, last_seen_us DESC, hostname LIMIT 1",
        (scope, ip),
    ).fetchone()
    return row[0] if row else None


def _name(con, obs: dict, ip: str, hostname: str, self_declared: bool) -> None:
    """Remember a name for an IP (also for addresses not seen yet) and relabel the addresses it has now."""
    scope, seen = scope_for(ip), obs["observed_at_us"]
    con.execute(
        "INSERT INTO names(scope,ip,hostname,self_declared,first_seen_us,last_seen_us) VALUES (?,?,?,?,?,?) "
        "ON CONFLICT(scope,ip,hostname) DO UPDATE SET self_declared=MAX(self_declared,excluded.self_declared), "
        "first_seen_us=MIN(first_seen_us,excluded.first_seen_us), last_seen_us=MAX(last_seen_us,excluded.last_seen_us)",
        (scope, ip, hostname, int(self_declared), seen, seen),
    )
    con.execute("UPDATE addresses SET hostname=? WHERE scope=? AND ip=?", (_best_name(con, scope, ip), scope, ip))
    add_change(con, "name", stable_id("name", scope, ip, hostname), obs["event_id"], "observed", seen,
               {"ip": ip, "hostname": hostname, "self_declared": self_declared})


def _observe_ip(con, obs: dict, ip: str, state: str, role: str) -> str:
    """The asset an IP belongs to at this moment, with the address recorded on it."""
    scope, seen = scope_for(ip), obs["observed_at_us"]
    asset_id = _ensure_asset(con, scope, _identity_key(ip=ip), "provisional", seen, ip)
    _address(con, asset_id, scope, ip, seen, obs["event_id"], state)
    add_change(con, "asset", asset_id, obs["event_id"], "observed", seen, {"role": role, "ip": ip})
    return asset_id


def _service(con, obs: dict, asset_id: str, ip: str, port: int, transport: str,
             protocol: str | None, state: str) -> str:
    """Record a service. Protocols accumulate and the state only gets stronger."""
    scope, seen = scope_for(ip), obs["observed_at_us"]
    key = (asset_id, scope, ip, port, transport)
    old = con.execute(
        "SELECT service_id,protocol,state FROM services WHERE asset_id=? AND scope=? AND ip=? AND port=? AND transport=?",
        key,
    ).fetchone()
    service_id = old["service_id"] if old else stable_id("service", *key)
    if old:
        protocol = ",".join(sorted({p for p in f"{old['protocol'] or ''},{protocol or ''}".split(",") if p})) or None
        state = max(old["state"], state, key=SERVICE_STATES.index)
    con.execute(
        "INSERT INTO services(service_id,asset_id,scope,ip,port,transport,protocol,state,first_seen_us,last_seen_us) "
        "VALUES (?,?,?,?,?,?,?,?,?,?) ON CONFLICT(asset_id,scope,ip,port,transport) DO UPDATE SET "
        "protocol=excluded.protocol, state=excluded.state, "
        "first_seen_us=MIN(first_seen_us,excluded.first_seen_us), last_seen_us=MAX(last_seen_us,excluded.last_seen_us)",
        (service_id, *key, protocol, state, seen, seen),
    )
    add_change(con, "service", service_id, obs["event_id"], "observed", seen,
               {"asset_id": asset_id, "ip": ip, "port": port, "protocol": protocol, "state": state})
    return service_id


def _merge_asset(con, source_id: str, target_id: str, event_id: str, seen: int,
                 ip: str, mac: str) -> None:
    source = con.execute(
        "SELECT first_seen_us,last_seen_us FROM assets WHERE asset_id=?", (source_id,)
    ).fetchone()
    con.execute(
        "UPDATE assets SET first_seen_us=MIN(first_seen_us,?), last_seen_us=MAX(last_seen_us,?) "
        "WHERE asset_id=?",
        (source[0], source[1], target_id),
    )
    con.execute(
        "DELETE FROM addresses WHERE asset_id=? AND EXISTS ("
        "SELECT 1 FROM addresses a WHERE a.asset_id=? AND a.scope=addresses.scope AND a.ip=addresses.ip)",
        (source_id, target_id),
    )
    con.execute("UPDATE addresses SET asset_id=? WHERE asset_id=?", (target_id, source_id))
    con.execute(
        "DELETE FROM services WHERE asset_id=? AND EXISTS ("
        "SELECT 1 FROM services s WHERE s.asset_id=? AND s.scope=services.scope AND s.ip=services.ip "
        "AND s.port=services.port AND s.transport=services.transport)",
        (source_id, target_id),
    )
    con.execute("UPDATE services SET asset_id=? WHERE asset_id=?", (target_id, source_id))
    con.execute("UPDATE software_claims SET asset_id=? WHERE asset_id=?", (target_id, source_id))
    con.execute("UPDATE os_claims SET asset_id=? WHERE asset_id=?", (target_id, source_id))
    con.execute(
        "UPDATE interactions SET source_asset_id=CASE WHEN source_asset_id=? THEN ? ELSE source_asset_id END, "
        "target_asset_id=CASE WHEN target_asset_id=? THEN ? ELSE target_asset_id END "
        "WHERE source_asset_id=? OR target_asset_id=?",
        (source_id, target_id, source_id, target_id, source_id, source_id),
    )
    con.execute("UPDATE evidence SET subject_id=? WHERE subject_id=?", (target_id, source_id))
    con.execute("DELETE FROM assets WHERE asset_id=?", (source_id,))
    add_change(con, "asset", target_id, event_id, "identity_merged", seen, {
        "from_asset_id": source_id, "to_asset_id": target_id, "ip": ip, "mac": mac,
    })


def _reconcile_assignment(con, target_id: str, scope: str, ip: str, mac: str,
                          seen: int, event_id: str) -> str:
    row = con.execute(
        "SELECT a.asset_id,a.first_seen_us,a.last_seen_us FROM assets a "
        "JOIN addresses x ON x.asset_id=a.asset_id "
        "WHERE a.scope=? AND a.identity_key=? AND a.identity_state='provisional' "
        "AND x.scope=? AND x.ip=? AND x.association_state!='requested' LIMIT 1",
        (scope, _identity_key(ip=ip), scope, ip),
    ).fetchone()
    if not row or row["asset_id"] == target_id:
        return target_id
    prior_state = con.execute(
        "SELECT 1 FROM services WHERE asset_id=? AND first_seen_us < ? "
        "UNION ALL SELECT 1 FROM software_claims WHERE asset_id=? AND first_seen_us < ? "
        "UNION ALL SELECT 1 FROM interactions WHERE (source_asset_id=? OR target_asset_id=?) "
        "AND observed_at_us < ? LIMIT 1",
        (row["asset_id"], seen, row["asset_id"], seen, row["asset_id"], row["asset_id"], seen),
    ).fetchone()
    if not prior_state:
        compatible = (row["first_seen_us"] <= seen + IDENTITY_WINDOW_US and
                      row["last_seen_us"] >= seen - IDENTITY_WINDOW_US)
    else:
        # The IP device talked before this ACK (e.g. Module 5 started on a running
        # network). Its history fits the lease when it was still talking close to the
        # ACK and no other MAC has ever been linked to this IP. A long silence before
        # the ACK, or another MAC, means the IP was probably reused: keep the conflict.
        other_mac = con.execute(
            "SELECT 1 FROM addresses WHERE scope=? AND ip=? AND mac IS NOT NULL AND lower(mac)!=? "
            "AND asset_id NOT IN (?,?) LIMIT 1",
            (scope, ip, mac.lower(), row["asset_id"], target_id),
        ).fetchone()
        compatible = row["last_seen_us"] >= seen - LEASE_CONTINUITY_US and not other_mac
    if compatible:
        _merge_asset(con, row["asset_id"], target_id, event_id, seen, ip, mac)
    else:
        add_change(con, "asset", target_id, event_id, "identity_conflict", seen, {
            "candidate_asset_id": row["asset_id"], "ip": ip, "mac": mac,
            "reason": "incompatible_assignment_context",
        })
    return target_id


def _os_claim(con, obs: dict, asset_id: str, ip: str, method: str, observation: str,
              found: dict | None, source_claim_id: str | None = None) -> None:
    """One OS observation of an asset; an unmatched fingerprint is kept as match 'none'."""
    scope, seen = scope_for(ip), obs["observed_at_us"]
    found = found or {"cls": None, "name": None, "flavor": None, "match": "none"}
    claim_id = stable_id("os", asset_id, scope, ip, method, observation)
    con.execute(
        "INSERT INTO os_claims(claim_id,asset_id,scope,ip,method,observation,source_claim_id,os_class,os_name,"
        "os_flavor,match,first_seen_us,last_seen_us) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?) "
        "ON CONFLICT(claim_id) DO UPDATE SET first_seen_us=MIN(first_seen_us,excluded.first_seen_us), "
        "last_seen_us=MAX(last_seen_us,excluded.last_seen_us)",
        (claim_id, asset_id, scope, ip, method, observation, source_claim_id, found["cls"], found["name"],
         found["flavor"], found["match"], seen, seen),
    )
    add_change(con, "os", claim_id, obs["event_id"], "observed", seen,
               {"asset_id": asset_id, "ip": ip, "method": method, "observation": observation, **found})


def _communication_id(con, obs: dict, rule: dict, outcome: str) -> tuple[str, bool]:
    seen = obs["observed_at_us"]
    rows = con.execute(
        "SELECT DISTINCT i.communication_id FROM interactions i "
        "JOIN events e ON e.event_id=i.event_id "
        "WHERE e.probe_id!=? AND i.source_ip IS ? AND i.target_ip IS ? "
        "AND i.source_port IS ? AND i.target_port IS ? AND i.transport=? "
        "AND i.protocol IS ? AND i.outcome=? "
        "AND i.observed_at_us BETWEEN ? AND ? "
        "AND NOT EXISTS (SELECT 1 FROM interactions s JOIN events se ON se.event_id=s.event_id "
        "WHERE s.communication_id=i.communication_id AND se.probe_id=?) "
        "ORDER BY ABS(i.observed_at_us-?) LIMIT 2",
        (obs["probe_id"], rule["source_ip"], rule["target_ip"], rule["source_port"],
         rule["target_port"], rule["transport"], rule["protocol"], outcome,
         seen - CORRELATION_WINDOW_US, seen + CORRELATION_WINDOW_US, obs["probe_id"], seen),
    ).fetchall()
    if len(rows) == 1:
        return rows[0][0], True
    return stable_id("communication", obs["event_id"]), False


def _connection(con, obs: dict) -> None:
    rule = connection_rule(obs["data"])
    seen, event_id = obs["observed_at_us"], obs["event_id"]
    source_ok = usable_ip(rule["source_ip"])
    source_id = _observe_ip(con, obs, rule["source_ip"], "source_observed", "source") if source_ok else None
    target_id = None
    if usable_ip(rule["target_ip"]) and rule["responder_seen"]:
        target_id = _observe_ip(con, obs, rule["target_ip"], "responder_observed", "responder")
    outcome = "response_observed" if rule["responder_seen"] else "target_contact_only"
    communication_id, correlated = _communication_id(con, obs, rule, outcome)
    claim = {"rule": rule, "communication_id": communication_id, "correlated_sighting": correlated}
    evidence_id = add_evidence(con, event_id, "connection", target_id, claim, seen)
    data = obs["data"]
    if source_id and data.get("orig_syn"):
        _os_claim(con, obs, source_id, rule["source_ip"], "tcp_syn", data["orig_syn"], from_syn(data["orig_syn"]))
    if target_id and data.get("resp_syn"):
        _os_claim(con, obs, target_id, rule["target_ip"], "tcp_synack", data["resp_syn"],
                  from_syn(data["resp_syn"], response=True))
    if rule["service_supported"] and target_id and rule["target_port"] is not None:
        _service(con, obs, target_id, rule["target_ip"], rule["target_port"], rule["transport"],
                 rule["protocol"], rule["service_state"])
    interaction_id = stable_id("interaction", event_id)
    volume = connection_volume(obs["data"])
    con.execute(
        "INSERT OR IGNORE INTO interactions(interaction_id,communication_id,event_id,evidence_id,scope,source_asset_id,"
        "target_asset_id,source_ip,target_ip,source_port,target_port,transport,protocol,outcome,observed_at_us,"
        "orig_bytes,resp_bytes,orig_pkts,resp_pkts,duration_us,rtt_us) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (interaction_id, communication_id, event_id, evidence_id,
         scope_for(rule["source_ip"] if source_ok else rule["target_ip"]), source_id, target_id,
         rule["source_ip"], rule["target_ip"], rule["source_port"], rule["target_port"], rule["transport"],
         rule["protocol"], outcome, seen, *(volume[c] for c in VOLUME_COLUMNS)),
    )
    add_change(con, "interaction", interaction_id, event_id, "observed", seen,
               {"outcome": outcome, "communication_id": communication_id,
                "correlated_sighting": correlated, **volume})


def _dhcp(con, obs: dict) -> None:
    rule = dhcp_rule(obs["data"])
    seen, event_id = obs["observed_at_us"], obs["event_id"]
    ip, mac = rule["assigned_ip"], rule["mac"]
    asset_id = None
    if mac or ip:
        asset_id = _ensure_asset(con, rule["scope"], _identity_key(ip=ip or rule["requested_ip"], mac=mac),
                                 "identified" if mac else "provisional", seen, ip, initial_lifecycle="dormant")
        if mac and usable_ip(ip):
            asset_id = _reconcile_assignment(con, asset_id, rule["scope"], ip, mac, seen, event_id)
    evidence_id = add_evidence(con, event_id, "dhcp", asset_id, {"rule": rule}, seen)
    if asset_id:
        add_change(con, "asset", asset_id, event_id, "dhcp_observed", seen,
                   {"mac": mac, "assigned_ip": ip, "requested_ip": rule["requested_ip"]})
        if usable_ip(ip):
            _address(con, asset_id, rule["scope"], ip, seen, event_id, "assigned", mac)
            if rule["hostname"]:
                _name(con, obs, ip, rule["hostname"], self_declared=True)
        elif mac and usable_ip(rule["requested_ip"]):
            _address(con, asset_id, rule["scope"], rule["requested_ip"], seen, event_id, "requested", mac)
    add_change(con, "evidence", evidence_id, event_id, "recorded", seen, {"kind": "dhcp", "asset_id": asset_id})


def _arp(con, obs: dict) -> None:
    """ARP: a host states its own MAC and IP on the link (NotLine 4.1, entity resolution by MAC).
    It binds the IP to the MAC as a DHCP ACK does, and keeps a host that opens no connection seen."""
    data, seen, event_id = obs["data"], obs["observed_at_us"], obs["event_id"]
    ip, mac = data.get("src_ip"), data.get("src_mac")
    if not (mac and usable_ip(ip)):
        return   # an address probe (0.0.0.0) claims no address yet
    # shortcut: a proxy-ARP router answers with its own MAC for other hosts' IPs; trust ARP only
    # on links without proxy ARP, or add a per-network "proxy_arp" list if one is ever needed.
    scope = scope_for(ip)
    asset_id = _ensure_asset(con, scope, _identity_key(mac=mac), "identified", seen, ip)
    asset_id = _reconcile_assignment(con, asset_id, scope, ip, mac, seen, event_id)
    add_evidence(con, event_id, "arp", asset_id, {"ip": ip, "mac": mac, "operation": data.get("operation")}, seen)
    _address(con, asset_id, scope, ip, seen, event_id, "link_bound", mac)


def _ssdp(con, obs: dict) -> None:
    """A UPnP device's own NOTIFY: the port it serves, its OS and its software, all as it states them."""
    rule = ssdp_rule(obs["data"])
    ip = rule["ip"]
    if not usable_ip(ip):
        return
    asset_id = _observe_ip(con, obs, ip, "source_observed", "ssdp_device")
    add_evidence(con, obs["event_id"], "ssdp", asset_id, {"rule": rule}, obs["observed_at_us"])
    if rule["port"] is not None:
        _service(con, obs, asset_id, ip, rule["port"], "tcp", "upnp", "announced")
    if rule["os"] and (found := from_text(rule["os"])):
        _os_claim(con, obs, asset_id, ip, "ssdp", rule["os"], found)
    if rule["software"]["software_name"]:
        _software(con, {**obs, "data": rule["software"]})


def _compatible_service(con, asset_id: str, scope: str, ip: str, port: int,
                        protocol: str | None) -> str | None:
    rows = con.execute(
        "SELECT service_id, protocol FROM services WHERE asset_id=? AND scope=? AND ip=? AND port=?",
        (asset_id, scope, ip, port),
    ).fetchall()
    compatible = [
        row[0] for row in rows
        if not protocol or not row[1] or protocol in row[1].split(",")
    ]
    return compatible[0] if len(compatible) == 1 else None


def _software(con, obs: dict) -> None:
    rule = software_rule(obs["data"])
    ip, seen, event_id = rule["ip"], obs["observed_at_us"], obs["event_id"]
    asset_id = _observe_ip(con, obs, ip, "software_observed", "software_host") if usable_ip(ip) else None
    evidence_id = add_evidence(con, event_id, "software", asset_id, {"rule": rule}, seen)
    if not asset_id:
        add_change(con, "evidence", evidence_id, event_id, "recorded", seen, {"kind": "software", "asset_id": None})
        return
    scope = scope_for(ip)
    version_json = json.dumps(rule["version"], sort_keys=True) if rule["version"] is not None else ""
    name, raw = rule["name"] or "", rule["unparsed_version"] or ""
    port = rule["port"] if rule["port"] is not None else -1
    claim_id = stable_id("software", asset_id, scope, ip, port, rule["role"], rule["software_type"], name,
                         version_json, raw)
    con.execute(
        "INSERT INTO software_claims(claim_id,asset_id,scope,ip,port,role,software_type,name,version_json,"
        "raw_version,attribution,first_seen_us,last_seen_us) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?) "
        "ON CONFLICT(claim_id) DO UPDATE SET last_seen_us=MAX(last_seen_us,excluded.last_seen_us)",
        (claim_id, asset_id, scope, ip, port, rule["role"], rule["software_type"], name, version_json, raw,
         rule["attribution"], seen, seen),
    )
    add_change(con, "software", claim_id, event_id, "observed", seen, {
        "asset_id": asset_id, "ip": ip, "port": rule["port"], "role": rule["role"], "name": rule["name"],
        "version": rule["version"], "unparsed_version": rule["unparsed_version"], "attribution": rule["attribution"],
    })
    text = " ".join(t for t in (name, raw) if t)
    if found := from_text(text):
        _os_claim(con, obs, asset_id, ip, "software", text, found, claim_id)
    if rule["role"] in SERVER_ROLES and port != -1:
        protocol = rule["software_type"].split("::", 1)[0].lower() or None
        service_id = _compatible_service(con, asset_id, scope, ip, port, protocol)
        if service_id:
            add_change(con, "service", service_id, event_id, "software_observed", seen, {
                "asset_id": asset_id, "ip": ip, "port": port,
                "software_evidence": evidence_id, "software_claim_id": claim_id,
            })


def _known_service(con, obs: dict) -> None:
    """known_services.log: Zeek analysed the protocol, so the service is confirmed."""
    rule = service_rule(obs["data"])
    if not usable_ip(rule["ip"]) or rule["port"] is None:
        return
    asset_id = _observe_ip(con, obs, rule["ip"], "responder_observed", "service_host")
    add_evidence(con, obs["event_id"], "service", asset_id, {"rule": rule}, obs["observed_at_us"])
    _service(con, obs, asset_id, rule["ip"], rule["port"], rule["transport"], rule["protocol"], "confirmed")


def _protocol(con, obs: dict) -> None:
    """Protocol logs only label addresses with names; they never create assets, except a
    device's own SSDP announcement."""
    if obs["data"].get("protocol") == "ssdp":
        return _ssdp(con, obs)
    names = names_rule(obs["data"])
    if names:
        add_evidence(con, obs["event_id"], "names", None, {"names": names}, obs["observed_at_us"])
    for ip, hostname, self_declared in names:
        _name(con, obs, ip, hostname, self_declared)
    if login := login_rule(obs["data"]):
        add_evidence(con, obs["event_id"], "login", None, login, obs["observed_at_us"])


HANDLERS = {
    "network_connection": _connection,
    "dhcp_observation": _dhcp,
    "arp_observation": _arp,
    "software_observation": _software,
    "service_observation": _known_service,
    "protocol_observation": _protocol,
}


def _finish(con, obs: dict, disposition: str, error: str | None = None) -> str:
    finish_event(con, obs["event_id"], disposition, error)
    if error:
        add_change(con, "event", obs["event_id"], obs["event_id"], disposition, obs["observed_at_us"], {"error": error})
    return disposition


def _process_one(con, obs: dict) -> str:
    if not insert_event(con, obs):
        return "duplicate"
    handler = HANDLERS.get(obs["event_type"])
    if handler is None:
        return _finish(con, obs, "unsupported", f"unsupported event type: {obs['event_type']}")
    if obs["_decode_error"]:
        return _finish(con, obs, "failed", f"invalid Module 4 JSON: {obs['_decode_error']}")
    try:
        handler(con, obs)
    except (AttributeError, KeyError, TypeError, ValueError) as exc:
        return _finish(con, obs, "failed", f"observation interpretation failed: {exc}")
    return _finish(con, obs, "processed")


def run(module4_path: str, state_path: str, batch_size: int = 500) -> dict:
    """Process all currently available observations in producer sequence order."""
    if batch_size < 1:
        raise ValueError("batch_size must be positive")
    source = connect_module4(module4_path)
    state = connect_state(state_path)
    counts = {"processed": 0, "duplicate": 0, "unsupported": 0, "failed": 0}
    try:
        while True:
            after = get_cursor(state)
            batch = read_batch(source, after, batch_size)
            if not batch:
                break
            with transaction(state):
                for obs in batch:
                    counts[_process_one(state, obs)] += 1
                save_cursor(state, batch[-1]["sequence"])
    finally:
        source.close()
        state.close()
    return counts


def maintain(state_path: str, now_us: int | None = None,
             dormant_after_us: int = DEFAULT_DORMANT_AFTER_US,
             expired_after_us: int = DEFAULT_EXPIRED_AFTER_US) -> dict:
    """Apply explicit lifecycle policy using observation times, not ingest time."""
    if dormant_after_us < 1 or expired_after_us <= dormant_after_us:
        raise ValueError("lifecycle thresholds must be positive and ordered")
    now_us = time.time_ns() // 1000 if now_us is None else now_us
    state = connect_state(state_path)
    checked = changed = 0
    try:
        with transaction(state):
            rows = state.execute(
                "SELECT a.*, "
                "(SELECT MAX(i.observed_at_us) FROM interactions i "
                " WHERE i.source_asset_id=a.asset_id OR i.target_asset_id=a.asset_id) AS interaction_seen_us, "
                "(SELECT MAX(s.last_seen_us) FROM services s WHERE s.asset_id=a.asset_id) AS service_seen_us, "
                "(SELECT MAX(c.last_seen_us) FROM software_claims c WHERE c.asset_id=a.asset_id) AS software_seen_us, "
                "(SELECT MAX(v.observed_at_us) FROM evidence v WHERE v.kind='dhcp' AND v.subject_id=a.asset_id "
                " AND v.observed_at_us <= ?) AS dhcp_seen_us, "
                "(SELECT MAX(v.observed_at_us + CAST(json_extract(v.claim_json,'$.rule.lease_seconds') * 1000000 AS INTEGER)) "
                " FROM evidence v WHERE v.kind='dhcp' AND v.subject_id=a.asset_id AND v.observed_at_us <= ? "
                " AND json_extract(v.claim_json,'$.rule.assigned_ip') IS NOT NULL) AS lease_end_us "
                "FROM assets a ORDER BY a.asset_id",
                (now_us, now_us),
            ).fetchall()
            transitions = []
            for asset in rows:
                checked += 1
                activity_us = max(
                    asset["interaction_seen_us"] or 0,
                    asset["service_seen_us"] or 0,
                    asset["software_seen_us"] or 0,
                ) or None
                # A DHCP message is not activity (it never makes a device active), but a
                # renewal or an unexpired lease keeps a quiet device visible as dormant
                # instead of expired (paper 5.2, problem 1).
                presence_us = max(activity_us or 0, asset["dhcp_seen_us"] or 0) or asset["first_seen_us"]
                presence_age_us = max(0, now_us - presence_us)
                lease_valid = bool(asset["lease_end_us"]) and asset["lease_end_us"] > now_us
                expired = presence_age_us >= expired_after_us and not lease_valid
                if activity_us is not None and now_us - activity_us < dormant_after_us:
                    desired = "active"
                else:
                    desired = "expired" if expired else "dormant"
                if desired != asset["lifecycle_state"]:
                    transitions.append((asset, desired, activity_us))
            if transitions:
                event_id = stable_id("maintenance", now_us, dormant_after_us, expired_after_us)
                observed_at = datetime.fromtimestamp(
                    now_us / 1_000_000, tz=timezone.utc
                ).isoformat(timespec="microseconds").replace("+00:00", "Z")
                state.execute(
                    "INSERT OR IGNORE INTO events(sequence,event_id,event_type,probe_id,observed_at_us,observed_at,"
                    "data_json,quality_flags_json,provenance_json,disposition) VALUES (?,?,?,?,?,?,?,?,?,?)",
                    (-int(event_id[:15], 16), event_id, "lifecycle_maintenance", "module5", now_us,
                     observed_at, json.dumps({"dormant_after_us": dormant_after_us,
                                              "expired_after_us": expired_after_us}, sort_keys=True), "[]",
                     json.dumps({"source_id": "module5", "log_type": "lifecycle_maintenance",
                                 "operation": "maintenance"}, sort_keys=True), "processed"),
                )
                for asset, desired, activity_us in transitions:
                    state.execute(
                        "UPDATE assets SET lifecycle_state=? WHERE asset_id=?",
                        (desired, asset["asset_id"]),
                    )
                    add_change(
                        state, "asset", asset["asset_id"], event_id, "lifecycle_changed", now_us,
                        {"from": asset["lifecycle_state"], "to": desired,
                         "last_seen_us": asset["last_seen_us"], "activity_us": activity_us,
                         "evaluated_at_us": now_us, "dormant_after_us": dormant_after_us,
                         "expired_after_us": expired_after_us},
                    )
                changed = len(transitions)
    finally:
        state.close()
    return {"checked": checked, "changed": changed}
