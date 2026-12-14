"""Pure, conservative interpretations of Module 4 observation data."""

from __future__ import annotations

import ipaddress
import re
import string
from urllib.parse import urlsplit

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
    # An FTP data channel is a one-off port the control session opened, not a listening service.
    data_channel = hints == ["ftp-data"]
    return {
        "source_ip": data.get("src_ip"),
        "target_ip": data.get("dst_ip"),
        "source_port": data.get("src_port"),
        "target_port": data.get("dst_port"),
        "transport": data.get("transport") or "unknown_transport",
        "protocol": ",".join(hints) or None,
        "responder_seen": responder_seen,
        "service_supported": responder_seen and not data_channel and bool(hints or state in {"SF", "S1", "S2", "S3"}),
        "service_state": "protocol_observed" if hints else "response_observed",
    }


def _number(value):
    return value if isinstance(value, (int, float)) and not isinstance(value, bool) else None


def connection_volume(data: dict) -> dict:
    """Edge weights from paper Eq. 2: volume, duration and handshake latency, kept as Zeek reported them."""
    duration = _number(data.get("duration_seconds"))
    rtt = _number(data.get("rtt_seconds"))
    return {
        "orig_bytes": _number(data.get("orig_bytes")),
        "resp_bytes": _number(data.get("resp_bytes")),
        "orig_pkts": _number(data.get("orig_pkts")),
        "resp_pkts": _number(data.get("resp_pkts")),
        "duration_us": None if duration is None else int(round(duration * 1_000_000)),
        "rtt_us": None if rtt is None else int(round(rtt * 1_000_000)),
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
    An mDNS announcement is the host naming its own address.
    NTLM carries the client's workstation name and the server's own computer name, so both
    are the host naming itself, like a DHCP hostname.
    """
    f = data.get("fields") or {}
    if data.get("protocol") == "mdns":
        # The host announcing its own address names itself; a proxy answering for another does not.
        ip, name = f.get("address"), hostname(f.get("name"))
        return [(ip, name, ip == data.get("src_ip"))] if usable_ip(ip) and name else []
    if data.get("protocol") == "dns" and 5353 in (data.get("src_port"), data.get("dst_port")):
        return []   # mDNS in dns.log: `query` is the first record's name, not the answers' (mdns.log has them)
    if data.get("protocol") == "dns" and f.get("rcode_name") == "NOERROR":
        pairs, self_declared = [(answer, f.get("query")) for answer in f.get("answers") or []], False
    elif data.get("protocol") == "ntlm":
        pairs = [(data.get("src_ip"), f.get("hostname")),
                 (data.get("dst_ip"), f.get("server_dns_computer_name") or f.get("server_nb_computer_name"))]
        self_declared = True
    else:
        return []
    return [(ip, hostname(name), self_declared) for ip, name in pairs if usable_ip(ip) and hostname(name)]


def login_rule(data: dict) -> dict | None:
    """A login the server accepted (NTLM success, SSH auth_success): the client holds a credential for it."""
    f = data.get("fields") or {}
    accepted = {"ntlm": f.get("success"), "ssh": f.get("auth_success")}.get(data.get("protocol"))
    if accepted is not True or not (usable_ip(data.get("src_ip")) and usable_ip(data.get("dst_ip"))):
        return None
    return {"protocol": data["protocol"], "source_ip": data["src_ip"], "target_ip": data["dst_ip"],
            "target_port": data.get("dst_port")}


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


# Programs that embed Windows' HTTP library send a fixed "compatible; MSIE 6.0" User-Agent and name
# themselves ("App svchost.exe"): that is not the IE version the host runs (IE 6 cannot run on NT 10.0).
# shortcut: only embedders that name their .exe are caught; add a pattern when another one shows up.
EMBEDDED_CLIENT = re.compile(r"; App [^;,)]+\.exe\b", re.I)


def software_rule(data: dict) -> dict:
    role = software_role(data.get("software_type"))
    if role == "client" and EMBEDDED_CLIENT.search(data.get("unparsed_version") or ""):
        role = "unknown"
    return {
        "ip": data.get("host_ip"),
        "port": None if role == "client" else data.get("host_port"),  # a client's own port (DHCP 68) is no service
        "software_type": data.get("software_type") or "",
        "role": role,
        "name": data.get("software_name"),
        "version": data.get("version"),
        "unparsed_version": data.get("unparsed_version"),
        "attribution": ATTRIBUTION[role],
    }


SSDP_SERVER = re.compile(r"^(?P<os>.+?)[ ,]+UPnP/[\d.]+[ ,]+(?P<product>\S.*)$", re.I)
VERSION = re.compile(r"^(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:\.(\d+))?(.*)$")


def zeek_version(text: str) -> dict | None:
    """'2.3.7' -> {major: 2, minor: 3, minor2: 7}, the shape Zeek's software log uses."""
    found = VERSION.match(text or "")
    if not found:
        return None
    parts = dict(zip(("major", "minor", "minor2", "minor3"), found.groups()[:4]))
    version = {key: int(value) for key, value in parts.items() if value is not None}
    return {**version, "addl": found[5].lstrip(".-_ ")} if found[5].lstrip(".-_ ") else version


def ssdp_rule(data: dict) -> dict:
    """A UPnP NOTIFY. SERVER is 'OS/version UPnP/x.y product/version' (UPnP Device Architecture 2.0,
    1.1.2); LOCATION is the device's own description URL, so its port is a service the device states."""
    f, ip = data.get("fields") or {}, data.get("src_ip")
    found = SSDP_SERVER.match(f.get("server") or "")
    name, _, version = found["product"].rpartition("/") if found else ("", "", "")
    location = urlsplit(f.get("location") or "")
    try:
        port = location.port if location.hostname == ip else None   # a URL on another host is not a service here
    except ValueError:
        port = None
    usn = f.get("usn") or ""
    return {
        "ip": ip,
        "port": port,
        "os": found["os"] if found else None,
        "uuid": usn.split("::")[0] if usn.startswith("uuid:") else None,
        "software": {"host_ip": ip, "host_port": port, "software_type": "UPNP::SERVER",
                     "software_name": name or None, "version": zeek_version(version),
                     "unparsed_version": found["product"] if found else f.get("server")},
    }
