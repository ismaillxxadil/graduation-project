"""KB_CVE: NVD (CPE configurations) and OSV (package versions), cached on disk so runs repeat offline."""

from __future__ import annotations

import json
import os
import re
import time
import urllib.parse
import urllib.request
from pathlib import Path

NVD = "https://services.nvd.nist.gov/rest/json/cves/2.0"
CPE = "https://services.nvd.nist.gov/rest/json/cpes/2.0"
OSV = "https://api.osv.dev/v1/query"
KEV = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
KEV_MAX_AGE_S = 86400                        # CISA adds entries most weekdays; one small file, so refresh daily
SCHEMA = 2                                   # bump when cached item fields change
CVSS_KEYS = ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2")
LEVEL = {"N": "none", "L": "low", "H": "high", "S": "low", "M": "high"}   # PR (v3/v4), Au (v2)
ACCESS = {"N": "network", "A": "adjacent", "L": "local", "P": "physical"}


def http_json(url: str, body: dict | None = None, headers: dict | None = None) -> dict:
    data = None if body is None else json.dumps(body).encode()
    request = urllib.request.Request(url, data=data, headers={
        "User-Agent": "security-twin-enrichment/1.0", "Content-Type": "application/json", **(headers or {})})
    with urllib.request.urlopen(request, timeout=60) as response:
        return json.load(response)


def cvss(metrics: dict) -> dict | None:
    """Newest CVSS version, NVD's own (Primary) score first. Severity only, never a probability."""
    for key in CVSS_KEYS:
        rows = sorted(metrics.get(key, []), key=lambda m: m.get("type") != "Primary")
        if rows:
            data = rows[0]["cvssData"]
            return {"version": data["version"], "base_score": data["baseScore"],
                    "severity": data.get("baseSeverity") or rows[0].get("baseSeverity"),
                    "vector": data["vectorString"], **exploitability(data["vectorString"])}
    return None


def exploitability(vector: str) -> dict:
    """How the flaw is reached (MulVAL's remote vs local exploit): attack vector, privileges, user interaction."""
    m = dict(part.split(":", 1) for part in vector.split("/") if ":" in part)
    return {"attack_vector": ACCESS.get(m.get("AV")), "privileges_required": LEVEL.get(m.get("PR") or m.get("Au")),
            "user_interaction": m["UI"] != "N" if "UI" in m else None}


class KnowledgeBase:
    def __init__(self, root: Path, max_age_s: float = 86400, offline: bool = False,
                 api_key: str | None = None, fetch=http_json, interval: float | None = None):
        self.root, self.max_age_s, self.offline, self.fetch = Path(root), max_age_s, offline, fetch
        self.headers = {"apiKey": api_key} if api_key else {}
        self.interval = interval if interval is not None else (0.6 if api_key else 6.0)  # NVD rate limit
        self.used: dict[str, dict] = {}
        self._last_call = 0.0

    def nvd(self, prefix: str, part: str = "a") -> dict:
        """Every non-rejected CVE whose NVD configurations mention cpe:2.3:<part>:<vendor:product>."""
        return self._cached(f"nvd_{prefix}" if part == "a" else f"nvd_{part}_{prefix}", lambda: [
            {"id": c["id"], "published": c.get("published"), "last_modified": c.get("lastModified"),
             "cvss": cvss(c.get("metrics", {})), "configurations": c.get("configurations", []),
             "affected": c.get("affected", []), "kev": c.get("cisaExploitAdd")}
            for c in (v["cve"] for v in self._pages(f"{NVD}?virtualMatchString=cpe:2.3:{part}:{prefix}", "vulnerabilities"))
            if c.get("vulnStatus") != "Rejected"])

    def cpe_products(self, product: str) -> dict:
        """Application CPEs named exactly `product` (any vendor), folded to vendor:product with size and renames.

        cpeMatchString, not keywordSearch: a keyword also hits every CPE that merely mentions the name
        (e.g. the thousands of npm packages with target_sw=node.js)."""
        def load():
            found = {}
            for row in self._pages(f"{CPE}?cpeMatchString={urllib.parse.quote(f'cpe:2.3:a:*:{product}', safe=':*')}&resultsPerPage=1000", "products"):
                cpe = row["cpe"]
                vendor, name = cpe["cpeName"].split(":")[3:5]
                item = found.setdefault(f"{vendor}:{name}", {"part": "a", "count": 0, "deprecated": True,
                                                                 "renamed_to": set()})
                item["count"] += 1
                item["deprecated"] &= cpe.get("deprecated", False)
                item["renamed_to"] |= {":".join(d["cpeName"].split(":")[3:5]) for d in cpe.get("deprecatedBy", [])}
            return [{"vendor_product": k, **v, "renamed_to": sorted(v["renamed_to"] - {k})} for k, v in sorted(found.items())]
        return self._cached(f"cpe_a_{product}", load)

    def osv(self, ecosystem: str, name: str, version: str) -> dict:
        """OSV advisories for one exact package version (OSV does the version matching)."""
        body = {"version": version, "package": {"name": name, "ecosystem": ecosystem}}
        return self._cached(f"osv_{ecosystem}_{name}_{version}", lambda: [
            {"id": v["id"], "aliases": v.get("aliases", []), "severity": v.get("severity", [])}
            for v in self.fetch(OSV, body).get("vulns", [])])

    def kev(self) -> dict:
        """CISA's Known Exploited Vulnerabilities catalog: one ~2 MB file, so KEV status never needs an NVD refetch."""
        return self._cached("cisa_kev", lambda: [{"id": v["cveID"], "added": v.get("dateAdded")}
                                                 for v in self.fetch(KEV)["vulnerabilities"]],
                            min(self.max_age_s, KEV_MAX_AGE_S))

    def _pages(self, url: str, key: str) -> list:
        """All pages of an NVD 2.0 endpoint, within the public rate limit."""
        items, start = [], 0
        while True:
            time.sleep(max(0.0, self._last_call + self.interval - time.time()))
            for attempt in (1, 2, 3):                # NVD times out now and then: retry a page twice
                try:
                    page = self.fetch(f"{url}&startIndex={start}", headers=self.headers)
                    break
                except OSError:
                    if attempt == 3:
                        raise
                    time.sleep(self.interval * attempt)
            self._last_call = time.time()
            items += page[key]
            start += page["resultsPerPage"]
            if not page["resultsPerPage"] or start >= page["totalResults"]:
                return items

    def _cached(self, key: str, load, max_age_s: float | None = None) -> dict:
        path = self.root / (re.sub(r"[^\w.-]+", "_", key) + ".json")
        cached = json.loads(path.read_text(encoding="utf-8")) if path.exists() else None
        cached = cached if cached and cached.get("schema") == SCHEMA else None
        if cached and (self.offline or time.time() - cached["fetched_at"] < (self.max_age_s if max_age_s is None else max_age_s)):
            return self._use(key, cached)
        if self.offline:
            raise LookupError(f"{key}: not in the offline cache")
        try:
            doc = {"schema": SCHEMA, "key": key, "fetched_at": time.time(), "items": load()}
        except (OSError, ValueError, KeyError) as error:   # network, HTTP and bad-JSON errors
            if cached:
                return self._use(key, {**cached, "stale_error": str(error)})
            raise LookupError(f"{key}: {error}") from error
        path.parent.mkdir(parents=True, exist_ok=True)
        path.with_suffix(".tmp").write_text(json.dumps(doc), encoding="utf-8")
        os.replace(path.with_suffix(".tmp"), path)
        return self._use(key, doc)

    def _use(self, key: str, doc: dict) -> dict:
        self.used[key] = {"fetched_at": doc["fetched_at"], "items": len(doc["items"]),
                          **({"stale_error": doc["stale_error"]} if "stale_error" in doc else {})}
        return doc
