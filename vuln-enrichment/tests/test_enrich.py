import tempfile
import unittest
import urllib.error
from pathlib import Path

from enrich.kb import KnowledgeBase, exploitability
from enrich.main import prioritize, resolve, run
from enrich.match import applicability, compare

PRODUCTS = {"nginx": {"add": ["f5:nginx_open_source"]}, "apache": {"use": ["apache:http_server"]},
            "express": {"runs_on": ["node.js"]}, "java": {"use": ["oracle:jre"]},
            "windows_7": {"use": ["microsoft:windows_7"], "part": "o"},
            "ubuntu": {"use": ["canonical:ubuntu_linux"], "part": "o"}}


def dictionary(*rows):
    """NVD CPE API rows: (vendor:product, how many CPE names, renamed-to vendor:product or None)."""
    return [{"cpe": {"cpeName": f"cpe:2.3:a:{vp}:{i}:*:*:*:*:*:*:*", "deprecated": bool(new),
                     **({"deprecatedBy": [{"cpeName": f"cpe:2.3:a:{new}:{i}:*:*:*:*:*:*:*"}]} if new else {})}}
            for vp, count, new in rows for i in range(count)]


CPES = {"nginx": dictionary(("igor_sysoev:nginx", 2, "nginx:nginx"), ("nginx:nginx", 3, "f5:nginx"),
                            ("f5:nginx", 5, None), ("nginxui:nginx_ui", 9, None), ("f5:nginx_plus", 4, None)),
        "openssh": dictionary(("openbsd:openssh", 6, None), ("openssh_key_parser_project:openssh_key_parser", 2, None)),
        "express": dictionary(("expressjs:express", 2, "openjsf:express"), ("openjsf:express", 8, None),
                              ("roku:express", 1, None)),
        "node.js": dictionary(("nodejs:node.js", 7, None), ("nodejs:node.js_ssl", 1, None))}


def m(criteria, vulnerable=True, **ranges):
    return {"criteria": f"cpe:2.3:{criteria}:*:*:*:*:*:*:*", "vulnerable": vulnerable, **ranges}


def cve(cve_id, *nodes, operator=None, score=7.5):
    config = {"nodes": [{"operator": "OR", "negate": False, "cpeMatch": list(n)} for n in nodes]}
    if operator:
        config["operator"] = operator
    return {"cve": {"id": cve_id, "vulnStatus": "Analyzed", "configurations": [config],
                    "metrics": {"cvssMetricV31": [{"type": "Primary", "cvssData": {
                        "version": "3.1", "baseScore": score, "baseSeverity": "HIGH", "vectorString": "CVSS:3.1/x"}}]}}}


NVD = {
    "f5:nginx": [cve("CVE-NGINX-RANGE", [m("a:f5:nginx:*", versionStartIncluding="1.25.0", versionEndExcluding="1.30.8")]),
                 cve("CVE-NGINX-OLD", [m("a:f5:nginx:*", versionEndExcluding="1.20.0")])],
    "nginx:nginx": [cve("CVE-NGINX-RANGE", [m("a:nginx:nginx:*", versionEndExcluding="1.30.8")])],
    "openbsd:openssh": [
        cve("CVE-SSH-FIXED-P2", [m("a:openbsd:openssh:*", versionEndExcluding="9.9p2")], score=9.8),
        cve("CVE-SSH-ON-DEBIAN", [m("a:openbsd:openssh:*", versionEndIncluding="10.0")],
            [m("o:debian:debian_linux:12", vulnerable=False)], operator="AND"),
        cve("CVE-OTHER-PRODUCT", [m("o:siemens:firmware:*", versionEndExcluding="3.0")],
            [m("a:openbsd:openssh:*", vulnerable=False)], operator="AND"),
        cve("CVE-SSH-EXACT-P2", [m("a:openbsd:openssh:9.9:p2")]),
    ],
    "microsoft:windows_7": [cve("CVE-WIN7", [m("o:microsoft:windows_7:-")])],
    "canonical:ubuntu_linux": [cve("CVE-U1404", [m("o:canonical:ubuntu_linux:14.04")]),
                               cve("CVE-U1604", [m("o:canonical:ubuntu_linux:16.04")])],
    "oracle:jre": [cve("CVE-JRE-121", [m("a:oracle:jre:1.8.0:update_121")]),
                   cve("CVE-JRE-131", [m("a:oracle:jre:1.8.0:update_131")])],
    "openjsf:express": [cve("CVE-EXPRESS-OLD", [m("a:openjsf:express:*", versionEndExcluding="4.20.0")], score=6.1)],
    "nodejs:node.js": [
        cve("CVE-NODE-RCE", [m("a:nodejs:node.js:*", versionEndExcluding="20.0.0")], score=9.8),
        cve("CVE-LIB-ON-NODE", [m("a:somelib:somelib:*")], [m("a:nodejs:node.js:*", vulnerable=False)], operator="AND"),
    ],
}


def graph(*services):
    rows = [{"service_id": f"svc-{ip}-{port}", "asset_id": f"asset-{ip}", "ip": ip, "port": port, "product": product,
             "version": version, "evidence_ids": [f"ev-{ip}-{port}"]} for ip, port, product, version in services]
    return {"snapshot_id": "snap-1", "services": rows,
            "assets": [{"asset_id": r["asset_id"], "ips": [r["ip"]]} for r in rows]}


class FakeApi:
    def __init__(self, fail=()):
        self.calls, self.fail = [], fail

    def __call__(self, url, body=None, headers=None):
        self.calls.append(url)
        if "known_exploited" in url:
            return {"vulnerabilities": [{"cveID": "CVE-NGINX-RANGE", "dateAdded": "2024-01-02"}]}
        if body is not None:
            return {"vulns": [{"id": "GHSA-x", "aliases": ["CVE-EXPRESS"], "severity": []}]}
        if "cpeMatchString=" in url:
            items = CPES.get(url.split("cpe:2.3:a:*:")[1].split("&")[0], [])
            return {"resultsPerPage": len(items), "totalResults": len(items), "products": items}
        prefix = url.split("virtualMatchString=cpe:2.3:")[1][2:].split("&")[0]
        if prefix in self.fail:
            raise urllib.error.URLError("nvd down")
        items = NVD.get(prefix, [])
        return {"resultsPerPage": len(items), "totalResults": len(items), "vulnerabilities": items}


class EnrichTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.api = FakeApi()

    def tearDown(self):
        self.tmp.cleanup()

    def kb(self, api=None, offline=False):
        return KnowledgeBase(Path(self.tmp.name), offline=offline, fetch=api or self.api, interval=0)

    def enrich(self, doc, inventory=(), api=None, offline=False):
        result = run(doc, PRODUCTS, self.kb(api, offline), inventory)
        return {t["target_id"]: t for t in result["targets"]}, result["vulnerabilities"]

    def cves(self, records, target_id):
        return {r["cve"]: r["applicable"] for r in records if r["target_id"] == target_id}

    def test_known_product_version_is_matched_once_across_cpe_vendors(self):
        targets, records = self.enrich(graph(("10.0.0.1", 80, "nginx", "1.30.7")))
        self.assertEqual(self.cves(records, "svc-10.0.0.1-80"), {"CVE-NGINX-RANGE": "verified"})
        self.assertEqual(targets["svc-10.0.0.1-80"]["cpe"], "cpe:2.3:a:f5:nginx:1.30.7:*:*:*:*:*:*:*")

    def test_kev_date_comes_from_the_cisa_catalog_and_its_absence_degrades(self):
        _, records = self.enrich(graph(("10.0.0.1", 80, "nginx", "1.30.7")))
        self.assertEqual({r["cve"]: r["kev"] for r in records}, {"CVE-NGINX-RANGE": "2024-01-02"})
        (Path(self.tmp.name) / "cisa_kev.json").unlink()
        _, records = self.enrich(graph(("10.0.0.1", 80, "nginx", "1.30.7")), offline=True)
        self.assertEqual({r["cve"]: r["kev"] for r in records}, {"CVE-NGINX-RANGE": None})

    def test_fixed_version_has_no_match(self):
        _, records = self.enrich(graph(("10.0.0.1", 80, "nginx", "1.30.8")))
        self.assertEqual(records, [])

    def test_banner_without_version_stays_unresolved_with_only_possible_labelled_cves(self):
        targets, records = self.enrich(graph(("10.0.0.2", 3000, "Express", None), ("10.0.0.3", 53, None, None)))
        self.assertEqual(targets["svc-10.0.0.2-3000"]["product"], "Express")
        self.assertEqual(targets["svc-10.0.0.2-3000"]["reason"], "unknown_version")
        self.assertEqual(targets["svc-10.0.0.3-53"]["reason"], "unknown_product")
        rows = {r["cve"]: (r["applicable"], r["assumption"], r["product"], r["cpe"]) for r in records}
        self.assertEqual(rows, {
            "CVE-EXPRESS-OLD": ("possible", "unknown_version", "Express", "cpe:2.3:a:openjsf:express:*:*:*:*:*:*:*:*"),
            "CVE-NODE-RCE": ("possible", "inferred_platform:Express", "node.js", "cpe:2.3:a:nodejs:node.js:*:*:*:*:*:*:*:*")})
        self.assertTrue(all(r["target_id"] == "svc-10.0.0.2-3000" for r in records))   # stays on the service

    def test_platform_only_mention_is_not_a_flaw_of_the_runtime(self):
        from enrich.match import affected_criteria
        on_node, node_rce = NVD["nodejs:node.js"][1]["cve"], NVD["nodejs:node.js"][0]["cve"]
        self.assertEqual(affected_criteria(on_node, {"nodejs:node.js"}), [])
        self.assertEqual(affected_criteria(node_rce, {"nodejs:node.js"}), ["cpe:2.3:a:nodejs:node.js:*:*:*:*:*:*:*:*"])

    def test_known_framework_version_is_verified_and_its_runtime_stays_possible(self):
        _, records = self.enrich(graph(("10.0.0.2", 3000, "Express", "4.19.0")))
        self.assertEqual({r["cve"]: (r["applicable"], r["assumption"]) for r in records},
                         {"CVE-EXPRESS-OLD": ("verified", None), "CVE-NODE-RCE": ("possible", "inferred_platform:Express")})

    def test_banner_patch_level_unknown_is_possible_not_verified(self):
        _, records = self.enrich(graph(("10.0.0.4", 22, "OpenSSH", "9.9")))
        self.assertEqual(self.cves(records, "svc-10.0.0.4-22"), {
            "CVE-SSH-FIXED-P2": "possible", "CVE-SSH-ON-DEBIAN": "possible", "CVE-SSH-EXACT-P2": "possible"})

    def test_package_inventory_exact_version_resolves_patch_status(self):
        inventory = [{"ip": "10.0.0.4", "port": 22, "product": "openssh", "version": "9.9p2", "evidence_id": "apk-1"}]
        targets, records = self.enrich(graph(("10.0.0.4", 22, "OpenSSH", "9.9")), inventory)
        self.assertEqual(self.cves(records, "svc-10.0.0.4-22"),
                         {"CVE-SSH-EXACT-P2": "verified", "CVE-SSH-ON-DEBIAN": "possible"})
        self.assertEqual(targets["svc-10.0.0.4-22"]["source"], "package_inventory")
        self.assertEqual(records[0]["evidence_ids"], ["ev-10.0.0.4-22", "apk-1"])

    def test_portless_inventory_entries_stay_separate_asset_software(self):
        inventory = [{"ip": "10.0.0.2", "port": None, "product": p, "version": "1.0"} for p in ("node.js", "pg")]
        targets, _ = self.enrich(graph(("10.0.0.2", 3000, "Express", None)), inventory)
        self.assertEqual(sorted(targets), ["asset-10.0.0.2:node.js@1.0", "asset-10.0.0.2:pg@1.0", "svc-10.0.0.2-3000"])

    def test_inventory_package_with_ecosystem_uses_osv(self):
        inventory = [{"ip": "10.0.0.2", "port": 3000, "product": "express", "version": "4.17.1", "ecosystem": "npm"}]
        _, records = self.enrich(graph(("10.0.0.2", 3000, "Express", None)), inventory)
        self.assertEqual([(r["cve"], r["advisory"], r["kb"]["source"]) for r in records if r["kb"]["source"] == "osv"],
                         [("CVE-EXPRESS", "GHSA-x", "osv")])
        self.assertEqual({r["assumption"] for r in records if r["kb"]["source"] == "nvd"}, {"inferred_platform:express"})

    def test_self_named_os_and_client_software_become_targets(self):
        doc = graph(("10.0.0.1", 80, "nginx", "1.30.7"))
        doc["assets"] = [{"asset_id": "win", "ips": ["10.0.0.5"], "os": "Windows", "os_flavor": "7",
                          "os_basis": "software:stated", "os_evidence_ids": [f"ev-ua{i}" for i in range(8)]},
                         {"asset_id": "ubu", "ips": ["10.0.0.6"], "os": "Linux", "os_flavor": "Ubuntu 14.04",
                          "os_basis": "software:stated"},
                         {"asset_id": "syn", "ips": ["10.0.0.7"], "os": "Windows", "os_flavor": "7 or 8",
                          "os_basis": "tcp_syn:specific"}]                    # a TCP guess: no OS target
        doc["software"] = [{"asset_id": "win", "ip": "10.0.0.5", "role": "client", "software_type": "HTTP::BROWSER",
                            "name": "Java", "version": "1.8.0.121", "current": True, "evidence_ids": ["ev-java"]}]
        targets, records = self.enrich(doc)
        self.assertEqual(targets["win:os"]["cpe"], "cpe:2.3:o:microsoft:windows_7:*:*:*:*:*:*:*:*")
        self.assertNotIn("syn:os", targets)
        self.assertEqual({r["cve"]: (r["applicable"], r["assumption"]) for r in records if r["asset_id"] != "asset-10.0.0.1"},
                         {"CVE-WIN7": ("possible", "os_patch_level_unknown"),
                          "CVE-U1404": ("possible", "os_patch_level_unknown"),     # 16.04's CVE is not here
                          "CVE-JRE-121": ("possible", None)})   # update_121 is 1.8.0.121 (banner: may hide a suffix); 131 is not
        win7 = next(r for r in records if r["cve"] == "CVE-WIN7")
        self.assertEqual((len(win7["evidence_ids"]), len(targets["win:os"]["evidence_ids"])), (5, 8))  # full list once
        java = next(r for r in records if r["cve"] == "CVE-JRE-121")
        self.assertEqual((java["target_id"], java["protocol"], java["port"]), ("win:client:Java@1.8.0.121", "http", None))

    def test_version_ranges_and_precision(self):
        self.assertEqual(compare("1.30.7", "1.30.8"), {-1})
        self.assertEqual(compare("1.30.10", "1.30.8"), {1})
        self.assertEqual(compare("9.9p1", "9.9p2"), {-1})
        self.assertEqual(compare("9.9-p2", "9.9p2"), {0})
        self.assertEqual(compare("1.0rc1", "1.0.1"), {-1})
        self.assertEqual(compare("9.9", "9.9p2", exact=False), {-1, 0, 1})   # banner may hide the suffix
        self.assertEqual(compare("9.9", "9.9", exact=False), {0, 1})
        self.assertEqual(compare("9.9p1", "9.9p1", exact=False), {0})       # a shown suffix hides nothing
        self.assertEqual(compare("9.9", "9.9p2"), {-1})                      # inventory: 9.9 is exactly 9.9
        self.assertEqual(compare("11.0", "11"), {0})
        self.assertEqual(compare("1.8.0.121", "1.8.0update_121"), {0})
        edge = {"configurations": NVD["f5:nginx"][0]["cve"]["configurations"]}
        self.assertTrue(applicability(edge, {"f5:nginx"}, "1.25.0")[0])      # start including
        self.assertFalse(applicability(edge, {"f5:nginx"}, "1.30.8")[0])     # end excluding
        exact = lambda criteria, version, inventory: applicability(
            {"configurations": [{"nodes": [{"cpeMatch": [m(criteria)]}]}]}, {"openbsd:openssh"}, version, inventory)[0]
        self.assertIsNone(exact("a:openbsd:openssh:9.9:-", "9.9", False))   # banner 9.9 may be 9.9p2
        self.assertTrue(exact("a:openbsd:openssh:9.9:-", "9.9", True))
        self.assertFalse(exact("a:openbsd:openssh:9.9:-", "9.9p2", True))
        self.assertTrue(exact("a:openbsd:openssh:9.9:*", "9.9p2", True))     # any update of 9.9

    def test_boolean_criteria_and_negation(self):
        on_platform, other = (NVD["openbsd:openssh"][i]["cve"] for i in (1, 2))
        self.assertIsNone(applicability(on_platform, {"openbsd:openssh"}, "9.9p2")[0])   # AND unobservable OS
        self.assertFalse(applicability(other, {"openbsd:openssh"}, "9.9p2")[0])         # other product's flaw
        negated = {"configurations": [{"nodes": [{"operator": "OR", "negate": True,
                                                  "cpeMatch": [m("a:f5:nginx:*", versionEndExcluding="2.0")]}]}]}
        self.assertFalse(applicability(negated, {"f5:nginx"}, "1.0")[0])

    def test_api_failure_is_reported_and_other_targets_continue(self):
        doc = graph(("10.0.0.1", 80, "nginx", "1.30.7"), ("10.0.0.4", 22, "OpenSSH", "9.9p1"))
        targets, records = self.enrich(doc, api=FakeApi(fail={"openbsd:openssh"}))
        self.assertEqual(targets["svc-10.0.0.4-22"]["status"], "lookup_failed")
        self.assertIn("nvd down", targets["svc-10.0.0.4-22"]["reason"])
        self.assertEqual(targets["svc-10.0.0.1-80"]["status"], "enriched")
        self.assertTrue(records)

    def test_cache_makes_runs_repeatable_offline(self):
        doc = graph(("10.0.0.1", 80, "nginx", "1.30.7"))
        _, online = self.enrich(doc)
        _, offline = self.enrich(doc, api=FakeApi(fail=set(NVD)), offline=True)
        self.assertEqual(online, offline)

    def test_every_cve_links_to_evidence_and_source(self):
        _, records = self.enrich(graph(("10.0.0.1", 80, "nginx", "1.30.7"), ("10.0.0.4", 22, "OpenSSH", "9.9")))
        for r in records:
            self.assertTrue(r["evidence_ids"] and r["matched"] and r["kb"]["url"].endswith(r["cve"]))
            self.assertIn(r["applicable"], ("verified", "possible"))

    def test_cpe_names_come_from_the_dictionary_with_renames_and_overrides(self):
        kb = self.kb()
        self.assertEqual(resolve("nginx", kb, PRODUCTS),        # current name first, look-alikes left out
                         ["f5:nginx", "nginx:nginx", "igor_sysoev:nginx", "f5:nginx_open_source"])
        self.assertEqual(resolve("Express", kb, PRODUCTS), ["openjsf:express", "expressjs:express"])  # not roku
        self.assertEqual(resolve("OpenSSH", kb, PRODUCTS), ["openbsd:openssh"])
        self.assertEqual(resolve("node.js", kb, PRODUCTS), ["nodejs:node.js"])  # "." in the CPE name
        self.assertEqual(resolve("Apache", kb, PRODUCTS), ["apache:http_server"])
        self.assertEqual(resolve("unknownd", kb, PRODUCTS), [])
        self.assertEqual(resolve("Software Update (unknown version) CFNetwork", kb, PRODUCTS), [])  # never asked: NVD 404s

    def test_unbounded_wildcard_is_possible_until_the_cna_ranges_decide(self):
        wildcard = {"configurations": [{"nodes": [{"operator": "OR", "cpeMatch": [m("a:openbsd:openssh:*")]}]}]}
        self.assertIsNone(applicability(wildcard, {"openbsd:openssh"}, "9.9p2")[0])
        upstream = {"packageName": "OpenSSH", "defaultStatus": "unaffected",
                    "versions": [{"version": "9.5p1", "lessThanOrEqual": "9.9p1", "status": "affected"}]}
        distro = {"product": "openssh", "cpes": ["cpe:/o:redhat:enterprise_linux:9"], "defaultStatus": "affected",
                  "versions": [{"version": "0:8.7p1-45.el9", "lessThan": "*", "versionType": "rpm",
                                "status": "unaffected"}]}
        cve_doc = {**wildcard, "affected": [{"source": "cna", "affectedData": [upstream, distro]}]}
        self.assertEqual(applicability(cve_doc, {"openbsd:openssh"}, "9.9p1"),
                         (True, ["cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*", "cna:9.5p1..9.9p1"]))
        self.assertFalse(applicability(cve_doc, {"openbsd:openssh"}, "9.9p2")[0])   # fixed upstream
        self.assertIsNone(applicability(cve_doc, {"openbsd:openssh"}, "9.9")[0])    # banner hides patch level
        fixed_only = {"product": "OpenSSH", "defaultStatus": "affected",
                      "versions": [{"version": "10.0p1", "lessThan": "*", "status": "unaffected"}]}
        listed = {**wildcard, "affected": [{"affectedData": [fixed_only]}]}
        self.assertTrue(applicability(listed, {"openbsd:openssh"}, "9.9p2")[0])
        self.assertFalse(applicability(listed, {"openbsd:openssh"}, "10.1p1")[0])

    def test_cvss_vector_tells_module_8_how_the_flaw_is_reached(self):
        self.assertEqual(exploitability("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
                         {"attack_vector": "network", "privileges_required": "none", "user_interaction": False})
        self.assertEqual(exploitability("CVSS:4.0/AV:L/AC:L/AT:N/PR:L/UI:A/VC:H"),
                         {"attack_vector": "local", "privileges_required": "low", "user_interaction": True})
        self.assertEqual(exploitability("AV:N/AC:M/Au:S/C:P/I:P/A:P"),
                         {"attack_vector": "network", "privileges_required": "low", "user_interaction": None})

    def test_each_host_ranks_proven_exploited_remote_flaws_first_and_keeps_every_record(self):
        def rec(cve, score, vector="AV:N/PR:N/UI:N", kev=None, applicable="verified", host="a"):
            return {"asset_id": host, "ip": None, "cve": cve, "applicable": applicable, "kev": kev,
                    "cvss": {"base_score": score, **exploitability("CVSS:3.1/" + vector)}}
        records = [rec("C-click", 9.8, "AV:N/PR:N/UI:R"), rec("C-local", 9.9, "AV:L/PR:N/UI:N"),
                   rec("C-remote", 7.5), rec("C-kev", 5.0, kev="2022-01-10"), rec("C-possible", 10.0, applicable="possible"),
                   rec("C-remote", 7.5), rec("C-other-host", 1.0, host="b")]
        prioritize(records)
        order = sorted({(r["priority"], r["cve"]) for r in records if r["asset_id"] == "a"})
        self.assertEqual([c for _, c in order], ["C-kev", "C-remote", "C-click", "C-local", "C-possible"])
        self.assertEqual(len(records), 7)                  # the duplicate shares its rank, nothing is dropped
        self.assertEqual(records[-1]["priority"], 1)       # ranks are per host


if __name__ == "__main__":
    unittest.main()
