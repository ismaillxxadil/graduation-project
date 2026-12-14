"""Passive OS fingerprinting (NotLine 4.2): pure functions, no state.

Two kinds of evidence, each giving {cls, name, flavor, match} or None when nothing fits:

- tcp: a SYN or SYN-ACK in p0f v3's signature layout (lab.zeek writes it), matched against
  p0f's own database, `p0f.fp`, shipped unchanged (C) 2012 Michal Zalewski, GNU LGPL.
  Like p0f: an exact specific label first, then a generic one, then a fuzzy match.
- text: an OS a host names in its own software text (HTTP User-Agent or Server header,
  SSH banner, DHCP vendor class).

Nothing here guesses: no match is None, and the caller keeps the fingerprint as unknown.
"""

from __future__ import annotations

import re
from functools import cache
from pathlib import Path

DB_PATH = Path(__file__).with_name("p0f.fp")
SEEN_QUIRKS = {"df", "ts1-"}   # the only p0f quirks lab.zeek can observe (no IP ID, no ECN bits)
FUZZY_QUIRKS = {"df"}          # p0f tolerates a lost DF bit (middleboxes clear it)
MAX_DIST = 35                  # p0f's limit on hops between the initial and the observed TTL

# Release names for the version numbers hosts send. Public vendor facts, like p0f.fp, not lab data.
# shortcut: NT 10.0 is Windows 10 and Server 2016+ alike, so servers read as "10"; tell them apart
# with the NTLM build (lab.zeek) when it matters.
WINDOWS_NT = {"5.0": "2000", "5.1": "XP", "5.2": "XP", "6.0": "Vista", "6.1": "7", "6.2": "8", "6.3": "8.1",
              "10.0": "10"}
# APT's own version (in its User-Agent) -> the release that shipped it. shortcut: only LTS releases and
# Debian stable are listed; add a row when a new release ships.
APT_RELEASES = (("0.8.16", "Ubuntu 12.04"), ("1.0.1", "Ubuntu 14.04"), ("1.2.", "Ubuntu 16.04"),
                ("1.6.", "Ubuntu 18.04"), ("2.0.", "Ubuntu 20.04"), ("2.4.", "Ubuntu 22.04"), ("2.7.", "Ubuntu 24.04"),
                ("0.9.7", "Debian 7"), ("1.0.9", "Debian 8"), ("1.4.", "Debian 9"), ("1.8.", "Debian 10"),
                ("2.2.", "Debian 11"), ("2.6.", "Debian 12"))


def _apt(version: str) -> str | None:
    return next((release for prefix, release in APT_RELEASES if version.startswith(prefix)), None)


# First match wins, so the more specific names come first (an iPhone User-Agent also says
# "Mac OS X", an Android one also says "Linux"). Group 1, when present, is the flavor; the
# optional third item turns it into a release name (None keeps the rule from matching).
TEXT_RULES = [(re.compile(pattern, re.I), name, *convert) for pattern, name, *convert in (
    (r"\bandroid(?:[ /-](\d+))?", "Android"),
    (r"\b(?:iphone|ipad|cpu) os (\d+)", "iOS"),
    (r"\bmac os x (\d+[._]\d+)", "macOS"),
    (r"\b(?:windows nt |microsoft-cryptoapi/)(\d+\.\d+)", "Windows", lambda v: WINDOWS_NT.get(v, v)),
    (r"\bmsft 5\.0\b|\bmicrosoft-iis\b|\bwin(?:32|64)\b|\bwindows\b", "Windows"),
    (r"\bapt-http/[\d.]+ \(([^)\s]+)\)", "Linux", _apt),
    (r"\b(ubuntu|debian|alpine|fedora|centos|red ?hat|rhel|rocky|almalinux|suse|raspbian|gentoo)\b", "Linux"),
    (r"\bfreebsd\b", "FreeBSD"),
    (r"\bopenbsd\b", "OpenBSD"),
    (r"\bnetbsd\b", "NetBSD"),
    (r"\budhcp\b|\blinux\b(?:/(\d+\.\d+))?", "Linux"),   # udhcp: BusyBox's DHCP client; Linux/6.1: UPnP SERVER
)]
TEXT_CLASS = {"Windows": "win"}
NAMES = {"Mac OS X": "macOS", "MacOS X": "macOS"}   # one name per OS across p0f labels and text


def _int(value: str) -> int | None:
    return int(value) if value.isdigit() else None


def _fields(text: str) -> dict | None:
    """ver:ttl:olen:mss:wsize,scale:olayout:quirks:pclass -> dict, None when malformed."""
    parts = text.split(":")
    if len(parts) != 8 or parts[4].count(",") != 1:
        return None
    ver, ttl, _olen, mss, window, layout, quirks, _pclass = parts
    wsize, scale = window.split(",")
    return {"ver": ver, "ttl": ttl, "mss": mss, "wsize": wsize, "scale": scale, "layout": layout,
            "quirks": {q for q in quirks.split(",") if q}}


@cache
def load(path: Path = DB_PATH) -> dict[str, list[dict]]:
    """The tcp:request and tcp:response signatures of a p0f.fp file, in file order."""
    sections: dict[str, list[dict]] = {"tcp:request": [], "tcp:response": []}
    section = label = None
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line.startswith("["):
            section = line.strip("[]")
            continue
        key, _, value = (part.strip() for part in line.partition("="))
        if section not in sections or line.startswith(";"):
            continue
        if key == "label":
            label = value.split(":", 3)    # s|g : class : name : flavor
        elif key == "sig" and label and (sig := _fields(value)):
            sections[section].append({**sig, "generic": label[0] == "g", "cls": label[1],
                                      "name": label[2], "flavor": label[3]})
    return sections


def _window_ok(sig: dict, obs: dict) -> bool:
    wsize, win, mss = sig["wsize"], obs["win"], obs["mss"]
    if wsize == "*":
        return True
    if wsize.startswith(("mss*", "mtu*")):
        if mss is None:
            return False
        unit = mss if wsize.startswith("mss") else mss + (40 if obs["ver"] == "4" else 60)
        return win == unit * int(wsize[4:])
    return win == _int(wsize)


def _ttl_ok(sig: dict, ttl: int) -> bool:
    bad_ttl = sig["ttl"].endswith("-")    # p0f: the OS starts from an unusual TTL, any distance
    ittl = int(sig["ttl"].rstrip("-"))
    return ttl <= ittl and (bad_ttl or ittl - ttl <= MAX_DIST)


def from_syn(text: str | None, response: bool = False, path: Path = DB_PATH) -> dict | None:
    """Classify one p0f-style SYN (or SYN-ACK when `response`) signature from lab.zeek."""
    obs = _fields(text or "")
    if obs is None or None in (_int(obs["ttl"]), _int(obs["wsize"]), _int(obs["scale"])):
        return None
    obs.update(ttl=int(obs["ttl"]), win=int(obs["wsize"]), mss=_int(obs["mss"]))
    best = None
    for sig in load(path)["tcp:response" if response else "tcp:request"]:
        if (sig["layout"] != obs["layout"] or sig["ver"] not in ("*", obs["ver"])
                or sig["mss"] not in ("*", str(obs["mss"]))
                or sig["scale"] not in ("*", obs["scale"]) or not _window_ok(sig, obs)):
            continue
        differ = (sig["quirks"] & SEEN_QUIRKS) ^ obs["quirks"]
        if differ - FUZZY_QUIRKS:
            continue
        exact = not differ and _ttl_ok(sig, obs["ttl"])
        rank = (2 if exact and not sig["generic"] else 1 if exact else 0)
        if best is None or rank > best[0]:
            best = (rank, sig)
        if rank == 2:
            break
    if best is None:
        return None
    rank, sig = best
    return {"cls": sig["cls"], "name": NAMES.get(sig["name"], sig["name"]), "flavor": sig["flavor"] or None,
            "match": ("fuzzy", "generic", "specific")[rank]}


def from_text(text: str | None) -> dict | None:
    """The OS a host names in its own software text, e.g. 'OpenSSH_8.9p1 Ubuntu-3'."""
    for pattern, name, *convert in TEXT_RULES:
        found = pattern.search(text or "")
        flavor = found and (found.group(1) if found.groups() else None)
        flavor = flavor and flavor.replace("_", ".")
        if found and convert:
            flavor = convert[0](flavor)
            if flavor is None:
                continue      # an APT version no row knows: let the plain distro rule speak
        if found:
            return {"cls": TEXT_CLASS.get(name, "unix"), "name": name, "flavor": flavor or None, "match": "stated"}
    return None
