#!/usr/bin/env python3
"""Ground-truth software inventory of the running lab, for Module 7's --inventory.

Reads the installed versions straight from the containers (docker exec), so it reports what is really
running, never what a Dockerfile hoped for. Output: a JSON list of {ip, port, product, version, ecosystem?,
evidence_id}. evidence_id keeps the raw package version (with Alpine's -rN revision, which can carry
backported CVE fixes).

    python3 inventory.py > inventory.json
"""

import json
import re
import subprocess
import sys

# node, service ip, port (None: no fixed port), product, how the version is read (apk package name or a command)
SERVICES = [
    ("srv1", "10.10.35.10", 22, "openssh", "apk:openssh-server"),
    ("files1", "10.10.35.40", 445, "samba", "apk:samba-server"),
    ("dhcp1", "10.10.10.2", 53, "dnsmasq", "apk:dnsmasq"),
    ("web1", "10.10.20.20", 80, "nginx", "nginx -v"),
    ("db1", "10.10.30.10", 5432, "postgresql", "postgres --version"),
    ("app1", "10.10.25.30", None, "node.js", "node -v"),
    ("iot1", None, None, "miniupnpd", "apk:miniupnpd"),   # None ip: DHCP-assigned, read live from eth1
    ("iot2", None, None, "miniupnpd", "apk:miniupnpd"),
    ("iot1", None, None, "avahi", "apk:avahi"),
    ("iot2", None, None, "avahi", "apk:avahi"),
]
APP = ("app1", "10.10.25.30", 3000)       # Express listens here; every npm package lives on app1


def sh(node: str, command: str) -> str:
    done = subprocess.run(["docker", "exec", node, "sh", "-c", command], capture_output=True, text=True, check=True)
    return done.stdout + done.stderr


def apk(node: str, package: str) -> tuple[str, str]:
    """(upstream version, raw apk version): 9.0_p1-r6 -> 9.0p1."""
    raw = re.search(rf"^{re.escape(package)}-(\d\S*)$", sh(node, "apk info -v 2>/dev/null"), re.M).group(1)
    return re.sub(r"-r\d+$", "", raw).replace("_p", "p"), raw


def main() -> int:
    out = []
    for node, ip, port, product, how in SERVICES:
        ip = ip or re.search(r"inet (\S+)/", sh(node, "ip -4 addr show dev eth1")).group(1)
        if how.startswith("apk:"):
            version, raw = apk(node, how[4:])
            evidence = f"{node}:apk:{how[4:]}-{raw}"
        else:
            version = re.search(r"\d+(\.\d+)+", sh(node, how)).group()
            evidence = f"{node}:{how.split()[0]}:{version}"
        out.append({"ip": ip, "port": port, "product": product, "version": version, "evidence_id": evidence})

    node, ip, port = APP
    lock = json.loads(sh(node, "cat /app/package-lock.json"))
    for path, package in sorted(lock["packages"].items()):
        if path and not package.get("dev"):
            name = path.split("node_modules/")[-1]
            out.append({"ip": ip, "port": port if name == "express" else None, "product": name,
                        "version": package["version"], "ecosystem": "npm",
                        "evidence_id": f"{node}:package-lock:{name}@{package['version']}"})
    json.dump(out, sys.stdout, indent=2)
    print()
    return 0


if __name__ == "__main__":
    sys.exit(main())
