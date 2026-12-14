"""Applicability of one NVD CVE to one observed product version.

Three-valued logic everywhere: True (proven), False (ruled out), None (cannot tell from the evidence).
A banner version may hide an update suffix (sshd says "OpenSSH_9.9" while 9.9p2 is installed), so a banner
version stands for itself or any update of it; a package-inventory version is exact.
"""

from __future__ import annotations

import re

RANGES = {"versionStartIncluding": {0, 1}, "versionStartExcluding": {1},
          "versionEndIncluding": {-1, 0}, "versionEndExcluding": {-1}}


def tokens(version: str) -> list:
    """'1.8.0:update_121' and '1.8.0.121' give the same tokens; so do '11.0' and '11'."""
    found = [int(t) if t.isdigit() else t for t in re.findall(r"\d+|[a-z]+", version.lower()) if t != "update"]
    while len(found) > 1 and found[-1] == 0:
        found.pop()
    return found


def release(version: str) -> str:
    """9.9p2 -> 9.9: the version without its update suffix (CPE's separate 'update' field)."""
    found = re.match(r"\d+(\.\d+)*", version)
    return found.group() if found else version


def compare(observed: str, bound: str, exact: bool = True) -> set:
    """Orderings of observed vs bound that the evidence allows: {-1}, {0}, {1} or several if it is imprecise."""
    a, b = tokens(observed), tokens(bound)
    for x, y in zip(a, b):
        if x != y:
            if type(x) is not type(y):
                x, y = isinstance(x, int), isinstance(y, int)  # 1.0rc1 < 1.0.1
            return {-1} if x < y else {1}
    if len(a) > len(b):
        return {1}
    if exact or release(observed) != observed:   # an update suffix that is shown hides nothing more
        return {0} if len(a) == len(b) else {-1}
    return {0, 1} if len(a) == len(b) else {-1, 0, 1}  # banner 9.9 may be 9.9p2


def all3(values) -> bool | None:
    values = list(values)
    return False if False in values else None if None in values else True


def any3(values) -> bool | None:
    values = list(values)
    return True if True in values else None if None in values else False


def _within(possible: set, allowed: set) -> bool | None:
    return True if possible <= allowed else False if not possible & allowed else None


def version_matches(version: str, criteria: dict, exact: bool) -> bool | None:
    cpe = criteria["criteria"].split(":")
    if cpe[5] == "-":
        return None
    if cpe[5] != "*":
        if cpe[6] == "*":                         # the release with any update
            return _within(compare(release(version), cpe[5]), {0})
        bound = cpe[5] + ("" if cpe[6] == "-" else cpe[6])   # "-" = the release with no update
        return _within(compare(version, bound, exact), {0})
    checks = [_within(compare(version, criteria[k], exact), ok) for k, ok in RANGES.items() if k in criteria]
    return all3(checks) if checks else None   # "every version" wildcard: NVD has not analysed the range


def name(text: str | None) -> str:
    return re.sub(r"[^a-z0-9]+", "_", (text or "").lower()).strip("_")


def _in_cna_range(version: str, v: dict, exact: bool) -> bool | None:
    high = v.get("lessThan") or v.get("lessThanOrEqual")
    if not high:
        return _within(compare(version, v["version"], exact), {0})
    low = True if v["version"] in ("0", "*") else _within(compare(version, v["version"], exact), {0, 1})
    top = True if high == "*" else _within(compare(version, high, exact), {-1, 0} if "lessThanOrEqual" in v else {-1})
    return all3([low, top])


def _cna_block(data: dict, version: str, exact: bool) -> tuple[bool | None, list]:
    """One affectedData block: explicit ranges first, then the CNA's defaultStatus for unlisted versions."""
    rows = [(v, _in_cna_range(version, v, exact)) for v in data.get("versions", [])
            if v.get("versionType") not in ("rpm", "deb", "git") and re.search(r"\d", v.get("version", ""))]
    if not rows:
        return None, []
    hits = [f"cna:{v['version']}..{v.get('lessThan') or v.get('lessThanOrEqual') or v['version']}"
            for v, inside in rows if inside and v["status"] == "affected"]
    if hits:
        return True, hits
    if any(inside and v["status"] == "unaffected" for v, inside in rows):
        return False, []
    if any(inside is None for _, inside in rows):
        return None, []
    return {"affected": True, "unknown": None}.get(data.get("defaultStatus"), False), []


def cna_status(cve: dict, products: set, version: str, exact: bool) -> tuple[bool | None, list]:
    """Upstream verdict from the CNA's CVE 5 'affected' data, for CVEs whose NVD CPE ranges cannot decide."""
    blocks = [_cna_block(data, version, exact) for entry in cve.get("affected", [])
              for data in entry.get("affectedData", [])
              if not data.get("cpes")              # cpes = a distro's package, not the upstream product
              and {name(data.get("product")), name(data.get("packageName"))} & products]
    verdict = any3(v for v, _ in blocks) if blocks else None
    return verdict, [h for v, hits in blocks if v for h in hits]


def applicability(cve: dict, prefixes: set, version: str, exact: bool = False) -> tuple[bool | None, list]:
    """Evaluate the CVE's AND/OR/negate configurations; return (result, criteria that matched our product)."""
    result, evidence = False, []
    for config in cve.get("configurations", []):
        hits = []

        def leaf(m):
            ours = ":".join(m["criteria"].split(":")[3:5]) in prefixes
            if not m["vulnerable"]:
                return False if ours else None   # a platform condition we cannot observe
            if not ours:
                return False                     # another product's flaw
            found = version_matches(version, m, exact)
            if found is not False:
                hits.append(m["criteria"])
            return found

        def node(n):
            value = (all3 if n.get("operator") == "AND" else any3)(map(leaf, n["cpeMatch"]))
            return (None if value is None else not value) if n.get("negate") else value

        value = (all3 if config.get("operator") == "AND" else any3)(map(node, config["nodes"]))
        if value is not False:
            evidence += hits
        result = any3([result, value])
    if result is None:                            # NVD cannot decide: ask the CNA's own version data
        verdict, cna_hits = cna_status(cve, {p.split(":")[1] for p in prefixes}, version, exact)
        if verdict is not None:
            return verdict, sorted(set(evidence)) + cna_hits
    return result, sorted(set(evidence))


def affected_criteria(cve: dict, prefixes: set) -> list:
    """Criteria that name our product as the vulnerable one: the CVE holds for some version of it.
    Used when the version is unknown; a platform-only mention (vulnerable: false) does not count."""
    # shortcut: negated nodes are not evaluated; NVD uses negate on our own product almost never.
    return sorted({m["criteria"] for config in cve.get("configurations", []) for n in config["nodes"]
                   for m in n["cpeMatch"] if m["vulnerable"] and ":".join(m["criteria"].split(":")[3:5]) in prefixes})
