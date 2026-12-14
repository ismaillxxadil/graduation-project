import tempfile
import unittest
from pathlib import Path

from discovery.engine import run
from discovery.export import snapshot
from discovery.osfp import from_syn, from_text
from test_fixes import T0, FakeModule4

# SYNs as lab.zeek writes them (observed TTL, so one hop below p0f's initial TTL).
LINUX_311 = "4:63:*:1460:29200,7:mss,sok,ts,nop,ws:df:*"     # p0f: mss*20,7 -> Linux 3.11 and newer
LINUX_NEW = "4:63:*:1460:64240,7:mss,sok,ts,nop,ws:df:*"     # kernels after p0f.fp (2016): generic only
WIN_7 = "4:127:*:1460:8192,8:mss,nop,ws,nop,nop,sok:df:*"
WIN_10 = "4:127:*:1460:64240,8:mss,nop,ws,nop,nop,sok:df:*"
MAC_109 = "4:63:*:1460:65535,4:mss,nop,ws,nop,nop,ts,sok,eol+1:df:*"


class SynTests(unittest.TestCase):
    def check(self, sig, name, flavor, match, response=False):
        found = from_syn(sig, response)
        self.assertEqual((found["name"], found["flavor"], found["match"]), (name, flavor, match))

    def test_specific_labels(self):
        self.check(LINUX_311, "Linux", "3.11 and newer", "specific")
        self.check(WIN_7, "Windows", "7 or 8", "specific")
        self.check(MAC_109, "macOS", "10.9 or newer (sometimes iPhone or iPad)", "specific")
        self.check("4:63:*:1460:14600,7:mss,sok,ts,nop,ws:df:*", "Linux", "3.x", "specific", response=True)

    def test_generic_labels_when_no_specific_one_fits(self):
        self.check(LINUX_NEW, "Linux", "2.2.x-3.x", "generic")
        self.check(WIN_10, "Windows", "NT kernel", "generic")

    def test_lost_df_or_odd_ttl_is_fuzzy_and_other_differences_do_not_match(self):
        self.check(LINUX_311.replace(":df:", "::"), "Linux", "3.11 and newer", "fuzzy")
        self.check(LINUX_311.replace(":63:", ":20:"), "Linux", "3.11 and newer", "fuzzy")   # 44 hops: too far
        self.assertIsNone(from_syn(LINUX_311.replace("mss,sok,ts", "mss,ts,sok")))   # option order
        self.check(LINUX_311.replace(":29200,", ":29201,"), "Linux", "2.2.x-3.x", "generic")   # odd window

    def test_unknown_and_malformed_give_none(self):
        self.assertIsNone(from_syn("4:254:*:*:8192,0:::*"))
        self.assertIsNone(from_syn("4:63:*:1460:65160,7:mss,sok,ts,nop,ws:df:*", response=True))
        for bad in (None, "", "garbage", "4:x:*:1460:64240,7:mss:df:*"):
            self.assertIsNone(from_syn(bad))


class TextTests(unittest.TestCase):
    def test_os_named_in_software_text(self):
        cases = {
            "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X)": ("iOS", "17"),
            "Mozilla/5.0 (Linux; Android 14; Pixel 8)": ("Android", "14"),
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64)": ("Windows", "10"),
            "Mozilla/5.0 (Windows NT 6.0; WOW64; rv:52.0)": ("Windows", "Vista"),
            "Microsoft-CryptoAPI/6.1": ("Windows", "7"),
            "Debian APT-HTTP/1.3 (1.0.1ubuntu2)": ("Linux", "Ubuntu 14.04"),
            "Debian APT-HTTP/1.3 (1.2.19)": ("Linux", "Ubuntu 16.04"),
            "Debian APT-HTTP/1.3 (0.8.16~exp12ubuntu10.17)": ("Linux", "Ubuntu 12.04"),
            "Debian APT-HTTP/1.3 (9.9.9)": ("Linux", "Debian"),
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)": ("macOS", "10.15"),
            "OpenSSH_8.9p1 Ubuntu-3ubuntu0.1": ("Linux", "Ubuntu"),
            "MSFT 5.0": ("Windows", None),
            "udhcp 1.36.1": ("Linux", None),
        }
        for text, expected in cases.items():
            found = from_text(text)
            self.assertEqual((found["name"], found["flavor"], found["match"]), (*expected, "stated"), text)

    def test_no_os_named(self):
        for text in ("OpenSSH_9.0", "Wget", "nginx/1.30.0", None):
            self.assertIsNone(from_text(text))


class EngineTests(unittest.TestCase):
    def test_fingerprints_become_os_claims_on_the_sending_asset(self):
        with tempfile.TemporaryDirectory() as tmp:
            m4 = FakeModule4(Path(tmp) / "notline.db")
            m4.flow(T0, src="10.10.40.50", orig_syn=LINUX_NEW, resp_syn="4:63:*:1460:65160,7:mss:df:*")
            m4.add("software_observation", T0 + 1, {
                "host_ip": "10.10.20.20", "host_port": 22, "software_type": "SSH::SERVER",
                "software_name": "OpenSSH", "unparsed_version": "OpenSSH_8.9p1 Ubuntu-3ubuntu0.1"})
            state = str(Path(tmp) / "module5.db")
            self.assertEqual(run(str(m4.path), state)["failed"], 0)
            snap = snapshot(state)
            ips = {a["asset_id"]: a["ip"] for a in snap["addresses"]}
            claims = {(ips[c["asset_id"]], c["method"]): c for c in snap["os"]}
            self.assertEqual(set(claims), {("10.10.40.50", "tcp_syn"), ("10.10.20.20", "tcp_synack"),
                                           ("10.10.20.20", "software")})
            self.assertEqual(claims[("10.10.40.50", "tcp_syn")]["os_name"], "Linux")
            self.assertEqual(claims[("10.10.20.20", "tcp_synack")]["match"], "none")   # kept, not guessed
            software = claims[("10.10.20.20", "software")]
            self.assertEqual((software["os_name"], software["os_flavor"]), ("Linux", "Ubuntu"))
            self.assertEqual(software["source_claim_id"], snap["software"][0]["claim_id"])


if __name__ == "__main__":
    unittest.main()
