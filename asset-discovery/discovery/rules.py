"""Pure, conservative interpretations of Module 4 observation data."""

from __future__ import annotations

import ipaddress
import string

_NAME_CHARS = set(string.ascii_lowercase + string.digits + "-._")


def usable_ip(value: str | None) -> bool:
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return False
    return not (ip.is_unspecified or ip.is_multicast or ip.is_loopback or ip.is_link_local
                or ip == ipaddress.ip_address("255.255.255.255"))


def scope_for(value: str | None) -> str:
    """Private and public address spaces never share an asset; nothing here is network-specific."""
    try:
        return "internal" if ipaddress.ip_address(value).is_private else "external"
    except ValueError:
        return "unscoped"


def hostname(value) -> str | None:
    """A plain DNS-style name, lower-cased without a trailing dot; None for anything else."""
    if not isinstance(value, str):
        return None
    value = value.strip().rstrip(".").lower()
    return value if 0 < len(value) <= 253 and set(value) <= _NAME_CHARS else None


def connection_rule(data: dict) -> dict:
    """Return endpoint roles without treating contact as a service."""
    state = data.get("conn_state")
    responder_seen = bool(data.get("resp_pkts") or data.get("resp_bytes") or state in {"SF", "S1", "S2", "S3"})
    hints = list(data.get("service_hints") or [])
    return {
        "source_ip": data.get("src_ip"),
        "target_ip": data.get("dst_ip"),
        "source_port": data.get("src_port"),
        "target_port": data.get("dst_port"),
        "transport": data.get("transport") or "unknown_transport",
        "protocol": ",".join(hints) or None,
        "responder_seen": responder_seen,
        "service_supported": responder_seen and bool(hints or state in {"SF", "S1", "S2", "S3"}),
        "service_state": "protocol_observed" if hints else "response_observed",
    }


def _number(value):
    return value if isinstance(value, (int, float)) and not isinstance(value, bool) else None


def connection_volume(data: dict) -> dict:
    """Edge weights from paper Eq. 2: volume and duration, kept as Zeek reported them."""
    duration = _number(data.get("duration_seconds"))
    return {
        "orig_bytes": _number(data.get("orig_bytes")),
        "resp_bytes": _number(data.get("resp_bytes")),
        "orig_pkts": _number(data.get("orig_pkts")),
        "resp_pkts": _number(data.get("resp_pkts")),
        "duration_us": None if duration is None else int(round(duration * 1_000_000)),
    }


def dhcp_rule(data: dict) -> dict:
    """Keep requested and assigned addresses as separate claims."""
    assigned = data.get("assigned_ip")
    requested = data.get("requested_ip")
    return {
        "mac": data.get("client_mac"),
        "assigned_ip": assigned,
        "requested_ip": requested,
        "hostname": hostname(data.get("hostname") or data.get("client_fqdn")),
        "lease_seconds": data.get("lease_seconds"),
        "scope": scope_for(assigned or requested),
    }


def service_rule(data: dict) -> dict:
    """A service Zeek confirmed by analysing its protocol (known_services.log)."""
    return {
        "ip": data.get("host_ip"),
        "port": data.get("port"),
        "transport": data.get("transport") or "unknown_transport",
        "protocol": ",".join(sorted({s.lower() for s in data.get("services") or []})) or None,
    }


def names_rule(data: dict) -> list[tuple[str, str, bool]]:
    """(ip, hostname, self_declared) stated by a protocol log.

    DNS answers name the address they point to (a resolver speaking about another host).
    NTLM carries the client's workstation name and the server's own computer name, so both
    are the host naming itself, like a DHCP hostname.
    """
    f = data.get("fields") or {}
    if data.get("protocol") == "dns" and f.get("rcode_name") == "NOERROR":
        pairs, self_declared = [(answer, f.get("query")) for answer in f.get("answers") or []], False
    elif data.get("protocol") == "ntlm":
        pairs = [(data.get("src_ip"), f.get("hostname")),
                 (data.get("dst_ip"), f.get("server_dns_computer_name") or f.get("server_nb_computer_name"))]
        self_declared = True
    else:
        return []
    return [(ip, hostname(name), self_declared) for ip, name in pairs if usable_ip(ip) and hostname(name)]


def software_role(software_type: str | None) -> str:
    value = (software_type or "").upper()
    if "APPSERVER" in value:
        return "application_server"
    if "SERVER" in value:
        return "server"
    if "CLIENT" in value or "BROWSER" in value:
        return "client"
    return "unknown"


ATTRIBUTION = {
    "server": "server_fingerprint",
    "application_server": "application_server_observation",
    "client": "client_observation",
    "unknown": "unclassified_observation",
}


def software_rule(data: dict) -> dict:
    role = software_role(data.get("software_type"))
    return {
        "ip": data.get("host_ip"),
        "port": data.get("host_port"),
        "software_type": data.get("software_type") or "",
        "role": role,
        "name": data.get("software_name"),
        "version": data.get("version"),
        "unparsed_version": data.get("unparsed_version"),
        "attribution": ATTRIBUTION[role],
    }
