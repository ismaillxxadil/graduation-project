"""Build small Module 5 snapshots by hand, in the shape of asset-discovery/CONTRACT.md."""

import json

T0 = 1_795_115_590_000_000
HOUR = 3_600 * 1_000_000


class Snap:
    def __init__(self):
        self.assets, self.addresses, self.services, self.claims = [], [], [], []
        self.interactions, self.events, self.changes, self.os, self.evidence = [], [], [], [], []
        self.seq = 0

    def event(self, seen, probe="probe1", event_type="network_connection"):
        self.seq += 1
        event_id = f"ev{self.seq:04d}"
        self.events.append({"sequence": self.seq, "event_id": event_id, "event_type": event_type,
                            "probe_id": probe, "observed_at_us": seen})
        return event_id

    def change(self, entity_type, entity_id, event_id, action="observed", payload=None):
        self.changes.append({"change_id": len(self.changes) + 1, "entity_type": entity_type,
                             "entity_id": entity_id, "event_id": event_id, "action": action,
                             "observed_at_us": T0, "payload_json": json.dumps(payload or {})})

    def asset(self, key, lifecycle="active", ip=None, state="source_observed", mac=None):
        asset_id = f"asset-{key}"
        self.assets.append({"asset_id": asset_id, "identity_key": key, "scope": "lab",
                            "identity_state": "identified" if key.startswith("mac:") else "provisional",
                            "lifecycle_state": lifecycle, "first_seen_us": T0, "last_seen_us": T0})
        if ip:
            self.address(asset_id, ip, state, mac)
        return asset_id

    def address(self, asset_id, ip, state="source_observed", mac=None):
        self.addresses.append({"asset_id": asset_id, "ip": ip, "association_state": state, "mac": mac,
                               "hostname": None, "scope": "lab"})

    def service(self, asset_id, ip, port, protocol="http", transport="tcp"):
        service_id = f"svc-{ip}-{port}"
        self.services.append({"service_id": service_id, "asset_id": asset_id, "ip": ip, "port": port,
                              "transport": transport, "protocol": protocol, "state": "protocol_observed",
                              "first_seen_us": T0, "last_seen_us": T0})
        return service_id

    def software(self, asset_id, ip, port, name, version, role="server", seen=(T0, T0)):
        claim_id = f"sw-{ip}-{port}-{name}-{len(self.claims)}"
        self.claims.append({"claim_id": claim_id, "asset_id": asset_id, "ip": ip, "port": port, "role": role,
                              "software_type": "HTTP::SERVER", "name": name, "version": version,
                              "unparsed_version": f"{name}/x", "attribution": "server_fingerprint",
                              "first_seen_us": seen[0], "last_seen_us": seen[1]})
        return claim_id

    def os_claim(self, asset_id, match, name=None, flavor=None, method="tcp_syn", cls="unix", seen=T0,
                 source_claim_id=None):
        claim_id = f"os-{len(self.os)}"
        self.os.append({"claim_id": claim_id, "asset_id": asset_id, "method": method, "observation": "sig",
                        "source_claim_id": source_claim_id, "os_class": cls if name else None,
                        "os_name": name, "os_flavor": flavor, "match": match,
                        "first_seen_us": seen, "last_seen_us": seen})
        return claim_id

    def flow(self, src, dst, src_ip, dst_ip, port, seen=T0, probe="probe1", answered=True, comm=None,
             orig=100, resp=400, protocol="http", duration_us=1000, rtt_us=None):
        event_id = self.event(seen, probe)
        self.interactions.append({
            "interaction_id": f"int-{event_id}", "communication_id": comm or f"comm-{event_id}",
            "event_id": event_id, "source_asset_id": src, "target_asset_id": dst if answered else None,
            "source_ip": src_ip, "target_ip": dst_ip, "source_port": 40000, "target_port": port,
            "transport": "tcp", "protocol": protocol,
            "outcome": "response_observed" if answered else "target_contact_only",
            "observed_at_us": seen, "orig_bytes": orig, "resp_bytes": resp if answered else 0,
            "orig_pkts": 3, "resp_pkts": 2 if answered else 0, "duration_us": duration_us,
            "rtt_us": rtt_us})
        return event_id

    def doc(self, watermark=None):
        return {"schema_version": 4, "change_watermark": watermark or len(self.changes),
                "assets": self.assets, "addresses": self.addresses, "services": self.services,
                "software": self.claims, "os": self.os, "interactions": self.interactions, "events": self.events,
                "changes": self.changes, "evidence": self.evidence}


def small_lab():
    """PC -> web (seen by two probes), PC -> silent DB port, one dormant IoT, one expired box."""
    s = Snap()
    pc = s.asset("ip:10.10.10.127", ip="10.10.10.127")
    web = s.asset("ip:10.10.20.20", ip="10.10.20.20", state="responder_observed")
    iot = s.asset("mac:aa:bb:cc:00:00:01", lifecycle="dormant", ip="10.10.40.136", state="assigned",
                  mac="aa:bb:cc:00:00:01")
    old = s.asset("ip:10.10.35.99", lifecycle="expired", ip="10.10.35.99")
    svc = s.service(web, "10.10.20.20", 80)
    for i in range(3):  # 3 real flows, each seen by probe1 and probe2
        seen = T0 + i * 60_000_000
        e1 = s.flow(pc, web, "10.10.10.127", "10.10.20.20", 80, seen, "probe1", comm=f"c{i}")
        s.flow(pc, web, "10.10.10.127", "10.10.20.20", 80, seen + 50, "probe2", comm=f"c{i}", orig=90)
        s.change("asset", pc, e1)
        s.change("service", svc, e1)
    s.flow(pc, None, "10.10.10.127", "10.10.30.10", 5432, T0 + 2 * HOUR, answered=False)
    s.flow(pc, None, "10.10.10.127", "ff02::fb", 5353, T0, answered=False)    # multicast noise
    s.flow(old, web, "10.10.35.99", "10.10.20.20", 80, T0)
    return s, {"pc": pc, "web": web, "iot": iot, "old": old, "svc": svc}


def vuln_evidence(model, topology_id, generated_at="t"):
    """Module 7 evidence with one verified CVE on the lab's only service."""
    [service] = model.node_list("Service")
    record = {"target_id": service["service_id"], "asset_id": service["asset_id"], "cve": "CVE-2021-23017",
              "cpe": "cpe:2.3:a:f5:nginx:1.20.0:*:*:*:*:*:*:*", "applicable": "verified", "matched": [],
              "source": "passive_banner", "evidence_ids": [], "kb": {"url": "u", "fetched_at": 1.0},
              "cvss": {"base_score": 7.7, "attack_vector": "network"}}
    target = {"target_id": service["service_id"], "asset_id": service["asset_id"], "cpe": record["cpe"]}
    return {"input_snapshot_id": topology_id, "generated_at": generated_at, "targets": [target],
            "vulnerabilities": [record]}
