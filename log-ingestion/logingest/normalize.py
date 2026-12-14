"""Map a parsed Zeek record to the Observation v1 `data` fields.

Nothing is thrown away here. Problems with required fields are collected in
`problems` (validate.py turns them into a rejection). Problems with optional
fields set the value to None and add a quality flag. Noise (multicast,
link-local, broadcast, ...) is flagged, never filtered.

`LOGS` at the bottom is the one table of supported Zeek logs.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from decimal import ROUND_HALF_EVEN, Decimal, InvalidOperation
from functools import partial
from typing import Callable

CONN_PROTOS = {"tcp", "udp", "icmp", "unknown_transport"}
MAC_RE = re.compile(r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$")
MDNS_ADDRS = {ipaddress.ip_address("224.0.0.251"), ipaddress.ip_address("ff02::fb")}
LIMITED_BROADCAST = ipaddress.ip_address("255.255.255.255")
SOFTWARE_VERSION_KEYS = ("major", "minor", "minor2", "minor3", "addl")
FLOW_KEYS = {"ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p"}

_MISSING = object()


@dataclass
class Normalized:
    event_type: str | None
    observed_at_us: int | None = None
    data: dict = field(default_factory=dict)
    flags: list[str] = field(default_factory=list)
    problems: dict[str, str] = field(default_factory=dict)  # zeek field -> reason


# ---------- time helpers ----------

def us_to_iso(us: int) -> str:
    sec, frac = divmod(us, 1_000_000)
    dt = datetime.fromtimestamp(sec, tz=timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%S") + f".{frac:06d}Z"


def now_us() -> int:
    d = datetime.now(timezone.utc) - datetime(1970, 1, 1, tzinfo=timezone.utc)
    return (d.days * 86_400 + d.seconds) * 1_000_000 + d.microseconds


# ---------- value checkers: return (value, reason_or_None) ----------

def _is_int(v) -> bool:
    return type(v) is int  # bool is a subclass of int, so `isinstance` is not enough


def _is_number(v) -> bool:
    return _is_int(v) or (isinstance(v, Decimal) and v.is_finite())


def _ts_us(v):
    if not _is_number(v) or v < 0:
        return None, "must be a non-negative number"
    try:
        return int((Decimal(v) * 1_000_000).to_integral_value(ROUND_HALF_EVEN)), None
    except InvalidOperation:
        return None, "not a valid timestamp"


def _ip(v):
    if not isinstance(v, str):
        return None, "must be an IP address string"
    try:
        return ipaddress.ip_address(v), None
    except ValueError:
        return None, f"not a valid IP address: {v[:64]!r}"


def _int_range(v, lo, hi):
    if not _is_int(v) or not lo <= v <= hi:
        return None, f"must be an integer {lo}-{hi}"
    return v, None


def _port(v):
    return _int_range(v, 0, 65535)


def _count(v):
    return _int_range(v, 0, 2**63 - 1)


def _seconds(v):
    if not _is_number(v) or v < 0:
        return None, "must be a non-negative number"
    return float(v), None


def _bool(v):
    if type(v) is not bool:
        return None, "must be true/false"
    return v, None


def _str(v):
    if not isinstance(v, str) or not v:
        return None, "must be a non-empty string"
    return v, None


def _str_list(v):
    if not isinstance(v, list) or not v or not all(isinstance(x, str) and x for x in v):
        return None, "must be a non-empty list of strings"
    return list(v), None


def _mac(v):
    if not isinstance(v, str):
        return None, "must be a MAC address string"
    m = v.strip().lower().replace("-", ":")
    if not MAC_RE.match(m):
        return None, f"not a valid MAC address: {v[:32]!r}"
    return m, None


def _software_version(v):
    """Validate and copy Zeek's Software::Version record."""
    if not isinstance(v, dict):
        return None, "must be an object"
    unknown = sorted(set(v) - set(SOFTWARE_VERSION_KEYS))
    if unknown:
        return None, f"unknown version field(s): {', '.join(unknown)}"
    out = {}
    for key in SOFTWARE_VERSION_KEYS:
        if v.get(key) is None:
            continue
        value, why = _str(v[key]) if key == "addl" else _count(v[key])
        if why:
            return None, f"{key}: {why}"
        out[key] = value
    return out, None


def _plain(v):
    """A Zeek value as plain JSON (the parser reads floats as Decimal)."""
    if isinstance(v, list):
        return [_plain(x) for x in v]
    return float(v) if isinstance(v, Decimal) else v


def _ipstr(ip):
    return None if ip is None else str(ip)


# ---------- field reader ----------

class _Fields:
    """Reads one record's fields, recording problems and flags in `out`."""

    def __init__(self, rec: dict, out: Normalized):
        self.rec, self.out = rec, out

    def _read(self, key, check, args, on_bad):
        v = self.rec.get(key, _MISSING)
        if v is _MISSING or v is None:
            if on_bad == "reject_missing":
                self.out.problems[key] = "missing"
            return None
        val, why = check(v, *args)
        if why and on_bad == "flag":
            self.out.flags.append(f"invalid_optional:{key}")
            return None
        if why:
            self.out.problems[key] = why
        return val

    def required(self, key, check, *args):
        return self._read(key, check, args, "reject_missing")

    def strict_optional(self, key, check, *args):
        """Optional, but if present it must be valid (else the record is rejected)."""
        return self._read(key, check, args, "reject")

    def optional(self, key, check, *args):
        """Optional; a bad value becomes None plus a quality flag."""
        return self._read(key, check, args, "flag")

    def ip(self, key, side, required=True):
        """An address, plus its noise flags (`<side>_multicast`, ...)."""
        ip = self.required(key, _ip) if required else self.strict_optional(key, _ip)
        self.out.flags += address_flags(ip, side)
        return _ipstr(ip)

    def flow(self, ports=True) -> dict:
        """Zeek's connection uid and id.* 4-tuple, shared by conn.log and every protocol log."""
        flow = {"zeek_uid": self.required("uid", _str),
                "src_ip": self.ip("id.orig_h", "src"), "dst_ip": self.ip("id.resp_h", "dst"),
                "src_port": None, "dst_port": None}
        if ports:
            flow["src_port"] = self.required("id.orig_p", _port)
            flow["dst_port"] = self.required("id.resp_p", _port)
        return flow


def address_flags(ip, side: str) -> list[str]:
    if ip is None:
        return []
    flags = []
    # Check multicast first: Python calls ff02::fb and 224.0.0.251 "global".
    if ip in MDNS_ADDRS:
        flags.append("mdns")
    if ip.is_multicast:
        flags.append(f"{side}_multicast")
    elif ip == LIMITED_BROADCAST:
        flags.append(f"{side}_limited_broadcast")
    elif ip.is_unspecified:
        flags.append(f"{side}_unspecified")
    elif ip.is_loopback:
        flags.append(f"{side}_loopback")
    elif ip.is_link_local:
        flags.append(f"{side}_link_local")
    return flags


# ---------- one function per log: fields -> data ----------

def _conn(f: _Fields) -> dict:
    proto = f.required("proto", _str)
    if proto is not None and proto not in CONN_PROTOS:
        f.out.problems["proto"] = f"must be one of {sorted(CONN_PROTOS)}"
        proto = None
    icmp = proto == "icmp"
    flow = f.flow(ports=not icmp)
    if icmp:  # Zeek stores ICMP type/code in the port fields
        f.out.flags.append("icmp_pseudo_ports")
    service = f.optional("service", _str)
    conn_state = f.optional("conn_state", _str)
    history = f.optional("history", _str)
    missed = f.optional("missed_bytes", _count)

    if conn_state == "S0":
        f.out.flags.append("no_reply")
    if conn_state == "OTH" or (history and "^" in history):
        f.out.flags.append("partial")
    if missed:
        f.out.flags.append("missed_bytes")
    return {
        **flow,
        "transport": proto,
        "icmp_type": f.required("id.orig_p", _int_range, 0, 255) if icmp else None,
        "icmp_code": f.required("id.resp_p", _int_range, 0, 255) if icmp else None,
        "service_hints": [s for s in service.split(",") if s] if service else [],
        "conn_state": conn_state,
        "history": history,
        "duration_seconds": f.optional("duration", _seconds),
        "rtt_seconds": f.optional("rtt", _seconds),
        "orig_syn": f.optional("orig_syn", _str),   # p0f-style SYN fingerprints (lab.zeek)
        "resp_syn": f.optional("resp_syn", _str),
        **{key: f.optional(key, _count) for key in (
            "orig_bytes", "resp_bytes", "orig_ip_bytes", "resp_ip_bytes", "orig_pkts", "resp_pkts")},
        "missed_bytes": missed,
        "local_orig": f.optional("local_orig", _bool),
        "local_resp": f.optional("local_resp", _bool),
    }


def _dhcp(f: _Fields) -> dict:
    uids = f.required("uids", _str_list)
    assigned = f.strict_optional("assigned_addr", _ip)  # never copied from requested_addr
    if assigned is None:
        f.out.flags.append("no_assigned_ip")
    return {
        "source_uids": sorted(set(uids)) if uids else None,  # Zeek sets have no order
        "client_ip": _ipstr(f.strict_optional("client_addr", _ip)),
        "server_ip": _ipstr(f.strict_optional("server_addr", _ip)),
        "client_mac": f.strict_optional("mac", _mac),
        "hostname": f.optional("host_name", _str),
        "client_fqdn": f.optional("client_fqdn", _str),
        "domain": f.optional("domain", _str),
        "requested_ip": _ipstr(f.strict_optional("requested_addr", _ip)),
        "assigned_ip": _ipstr(assigned),
        "lease_seconds": f.optional("lease_time", _seconds),
        "message_types": f.required("msg_types", _str_list),  # arrival order kept
        "duration_seconds": f.optional("duration", _seconds),
    }


def _software(f: _Fields) -> dict:
    """Zeek Software::Info, without inventing missing evidence."""
    # Zeek writes the version either nested or flattened (version.major, ...).
    flat = {key: f.rec[f"version.{key}"] for key in SOFTWARE_VERSION_KEYS if f"version.{key}" in f.rec}
    if "version" not in f.rec and flat:
        f.rec = {**f.rec, "version": flat}
    return {
        "host_ip": f.ip("host", "host"),
        "host_port": f.strict_optional("host_p", _port),
        "software_type": f.strict_optional("software_type", _str),
        "software_name": f.strict_optional("name", _str),
        "version": f.strict_optional("version", _software_version),
        "unparsed_version": f.strict_optional("unparsed_version", _str),
    }


def _arp(f: _Fields) -> dict:
    """An ARP sender stating its own MAC and IPv4 address (arp.log, written by lab.zeek)."""
    return {
        "src_mac": f.required("mac", _mac),
        "src_ip": f.ip("ip", "src"),            # 0.0.0.0 in an address probe: flagged, not dropped
        "operation": f.optional("operation", _str),
    }


def _known_service(f: _Fields) -> dict:
    """A service Zeek confirmed by protocol analysis (known_services.log)."""
    names = f.rec.get("service") or []
    return {
        "host_ip": f.ip("host", "host"),
        "port": f.required("port_num", _port),
        "transport": f.required("port_proto", _str),
        "services": sorted({s for s in names if isinstance(s, str) and s}) if isinstance(names, list) else [],
    }


def _protocol(protocol: str, f: _Fields) -> dict:
    """Any connection-based protocol log: the flow, plus Zeek's own fields unchanged."""
    return {**f.flow(), "protocol": protocol,
            "fields": {k: _plain(v) for k, v in sorted(f.rec.items()) if k not in FLOW_KEYS}}


# ---------- the supported logs ----------

@dataclass(frozen=True)
class LogType:
    event_type: str
    read: Callable[[_Fields], dict]
    required: tuple[str, ...]                     # data fields Observation v1 guarantees
    columns: tuple[str | None, str | None] = ("src_ip", "dst_ip")   # data fields -> indexed src_ip/dst_ip


PROTOCOL_LOGS = ("dns", "http", "ssh", "ssl", "smb_files", "smb_mapping", "ntlm", "postgresql",
                 "mdns", "ssdp")   # mdns, ssdp: written by lab.zeek
FLOW = ("zeek_uid", "src_ip", "dst_ip")

LOGS: dict[str, LogType] = {
    "conn": LogType("network_connection", _conn, (*FLOW, "transport")),
    "dhcp": LogType("dhcp_observation", _dhcp, ("source_uids", "message_types"), ("client_ip", "server_ip")),
    "software": LogType("software_observation", _software, ("host_ip",), (None, "host_ip")),
    "arp": LogType("arp_observation", _arp, ("src_mac", "src_ip"), ("src_ip", None)),
    "known_services": LogType("service_observation", _known_service, ("host_ip", "port", "transport"),
                              (None, "host_ip")),
    **{name: LogType("protocol_observation", partial(_protocol, name), (*FLOW, "src_port", "dst_port"))
       for name in PROTOCOL_LOGS},
}


def normalize(log_type: str, rec: dict) -> Normalized:
    spec = LOGS.get(log_type)
    if spec is None:
        out = Normalized(None)
        out.problems["log_type"] = f"unknown log type {log_type!r}"
        return out
    out = Normalized(spec.event_type)
    f = _Fields(rec, out)
    out.observed_at_us = f.required("ts", _ts_us)
    out.data = spec.read(f)
    out.flags = sorted(set(out.flags))
    return out
