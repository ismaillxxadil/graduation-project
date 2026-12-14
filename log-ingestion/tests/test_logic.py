"""Pure-function tests: parse, normalize, validate, identity, pipeline. No files, no database.
Run: python3 -m unittest discover -s tests   (from the log-ingestion folder)
"""

import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from logingest.identity import event_id  # noqa: E402
from logingest.normalize import normalize, us_to_iso  # noqa: E402
from logingest.parse import ParseError, parse_line, raw_sha256  # noqa: E402
from logingest.pipeline import process_line  # noqa: E402
from logingest.reader import Line  # noqa: E402
from logingest.validate import validate  # noqa: E402

FIX = Path(__file__).resolve().parent / "fixtures"

HTTP = (b'{"ts":1795115970.014435,"uid":"CoY6kG2XgAjIVXJa39","id.orig_h":"10.10.10.127","id.orig_p":38180,'
        b'"id.resp_h":"10.10.20.20","id.resp_p":80,"proto":"tcp","service":"http","duration":0.0038788318634033203,'
        b'"orig_bytes":93,"resp_bytes":431,"conn_state":"SF","local_orig":true,"local_resp":true,"missed_bytes":0,'
        b'"history":"ShADadFf","orig_pkts":7,"orig_ip_bytes":465,"resp_pkts":5,"resp_ip_bytes":699}')

SOFTWARE = (b'{"ts":1795115970.014435,"host":"10.10.35.10","host_p":22,'
            b'"software_type":"SERVER","name":"OpenSSH",'
            b'"version":{"major":9,"minor":9,"addl":"p1"},'
            b'"unparsed_version":"OpenSSH_9.9p1 Alpine"}')
NGINX_FLATTENED_SOFTWARE = (b'{"ts":1795282795.723652,"host":"10.10.20.20",'
                             b'"host_p":80,"software_type":"HTTP::SERVER",'
                             b'"name":"nginx","version.major":1,"version.minor":30,'
                             b'"version.minor2":7,"unparsed_version":"nginx/1.30.7"}')
OPENSSH_FLATTENED_SOFTWARE = (b'{"ts":1795282796.37302,"host":"10.10.35.10",'
                               b'"host_p":22,"software_type":"SSH::SERVER",'
                               b'"name":"OpenSSH","version.major":9,"version.minor":9,'
                               b'"unparsed_version":"OpenSSH_9.9"}')

# Recorded from enterprise-iot:1.0 with lab.zeek (names and kernel shortened).
ARP = b'{"ts":1797110803.982697,"mac":"aa:f1:85:f1:bc:70","ip":"172.22.0.2","operation":"request"}'
MDNS = (b'{"ts":1797110877.247171,"uid":"CefE6v2FuqIYTBUKV1","id.orig_h":"172.22.0.2","id.orig_p":5353,'
        b'"id.resp_h":"224.0.0.251","id.resp_p":5353,"name":"iot1.local","address":"172.22.0.2"}')
SSDP = (b'{"ts":1797110838.589534,"uid":"CjRBAu31FEEsw7VnE6","id.orig_h":"172.22.0.2","id.orig_p":46162,'
        b'"id.resp_h":"239.255.255.250","id.resp_p":1900,"nts":"ssdp:alive","nt":"upnp:rootdevice",'
        b'"usn":"uuid:ce842ea1-e494-4245-bf42-761938c94423::upnp:rootdevice",'
        b'"server":"Linux/6.18 UPnP/1.1 MiniUPnPd/2.3.7","location":"http://172.22.0.2:37317/rootDesc.xml"}')


def conn(**over):
    rec = json.loads(HTTP)
    for k, v in over.items():
        k = k.replace("__", ".")
        if v is ...:
            rec.pop(k, None)
        else:
            rec[k] = v
    return json.dumps(rec).encode()


def run(raw, log_type="conn", probe="probe1"):
    return process_line(probe, log_type, f"{probe}:{log_type}", "/x.log", Line(raw, 0, len(raw)), "T")


class Parse(unittest.TestCase):
    def test_codes(self):
        cases = {
            b'{"a":1,"a":2}': "duplicate_key",
            b'{"a":NaN}': "non_finite_number",
            b'{"a":Infinity}': "non_finite_number",
            b'[1,2]': "not_object",
            b'{"a":': "invalid_json",
            b'\xff\xfe{}': "invalid_utf8",
        }
        for raw, code in cases.items():
            with self.assertRaises(ParseError, msg=raw) as cm:
                parse_line(raw)
            self.assertEqual(cm.exception.code, code)

    def test_timestamp_keeps_all_digits(self):
        n = normalize("conn", parse_line(HTTP))
        self.assertEqual(n.observed_at_us, 1795115970014435)
        self.assertEqual(us_to_iso(n.observed_at_us), "2026-11-19T19:19:30.014435Z")


class NormalizeConn(unittest.TestCase):
    def test_http_flow(self):
        n = normalize("conn", parse_line(HTTP))
        self.assertIsNone(validate("conn", n))
        d = n.data
        self.assertEqual((d["src_ip"], d["src_port"], d["dst_ip"], d["dst_port"], d["transport"]),
                         ("10.10.10.127", 38180, "10.10.20.20", 80, "tcp"))
        self.assertEqual(d["service_hints"], ["http"])
        self.assertEqual(n.flags, [])

    def test_icmp_ports_become_type_code(self):
        n = normalize("conn", parse_line(conn(proto="icmp", id__orig_p=133, id__resp_p=134,
                                               id__orig_h="fe80::A8C1:abff:fe9f:dc7e", id__resp_h="ff02::2")))
        self.assertIsNone(validate("conn", n))
        self.assertEqual((n.data["icmp_type"], n.data["icmp_code"]), (133, 134))
        self.assertIsNone(n.data["src_port"])
        self.assertEqual(n.data["src_ip"], "fe80::a8c1:abff:fe9f:dc7e")  # canonical lower-case
        self.assertIn("icmp_pseudo_ports", n.flags)
        self.assertIn("src_link_local", n.flags)
        self.assertIn("dst_multicast", n.flags)

    def test_noise_is_flagged_not_dropped(self):
        n = normalize("conn", parse_line(conn(id__orig_h="0.0.0.0", id__resp_h="255.255.255.255",
                                               conn_state="S0")))
        self.assertIsNone(validate("conn", n))
        self.assertEqual(n.flags, ["dst_limited_broadcast", "no_reply", "src_unspecified"])
        n = normalize("conn", parse_line(conn(id__resp_h="224.0.0.251")))
        self.assertIn("mdns", n.flags)
        self.assertIn("dst_multicast", n.flags)

    def test_partial_and_missed(self):
        n = normalize("conn", parse_line(conn(conn_state="OTH", missed_bytes=10)))
        self.assertIn("partial", n.flags)
        self.assertIn("missed_bytes", n.flags)
        n = normalize("conn", parse_line(conn(history="^dA")))
        self.assertIn("partial", n.flags)

    def test_optional_fields_may_be_missing(self):
        n = normalize("conn", parse_line(conn(service=..., duration=..., orig_bytes=..., resp_bytes=...)))
        self.assertIsNone(validate("conn", n))
        self.assertEqual(n.data["service_hints"], [])
        self.assertIsNone(n.data["duration_seconds"])
        self.assertIsNone(n.data["rtt_seconds"])

    def test_handshake_rtt_is_kept(self):
        n = normalize("conn", parse_line(conn(rtt=0.000616)))
        self.assertEqual(n.data["rtt_seconds"], 0.000616)
        n = normalize("conn", parse_line(conn(rtt=-1)))
        self.assertIsNone(n.data["rtt_seconds"])
        self.assertIn("invalid_optional:rtt", n.flags)

    def test_syn_fingerprints_are_kept_as_text(self):
        sig = "4:63:*:1460:64240,7:mss,sok,ts,nop,ws:df:*"
        n = normalize("conn", parse_line(conn(orig_syn=sig)))
        self.assertEqual((n.data["orig_syn"], n.data["resp_syn"]), (sig, None))

    def test_bad_optional_counter_is_nulled_and_flagged(self):
        n = normalize("conn", parse_line(conn(orig_bytes=True, resp_pkts=-1)))
        self.assertIsNone(validate("conn", n))
        self.assertIsNone(n.data["orig_bytes"])
        self.assertIn("invalid_optional:orig_bytes", n.flags)
        self.assertIn("invalid_optional:resp_pkts", n.flags)

    def test_required_problems_reject(self):
        cases = [
            (conn(uid=...), "missing_field", "uid"),
            (conn(id__orig_h="10.0.0.999"), "invalid_field", "id.orig_h"),
            (conn(id__resp_p=70000), "invalid_field", "id.resp_p"),
            (conn(id__resp_p=True), "invalid_field", "id.resp_p"),
            (conn(proto="sctp"), "invalid_field", "proto"),
            (conn(ts="yesterday"), "invalid_field", "ts"),
            (conn(proto="icmp", id__orig_p=300), "invalid_field", "id.orig_p"),
        ]
        for raw, code, fld in cases:
            kind, row = run(raw)
            self.assertEqual(kind, "rejection", raw)
            self.assertEqual(row["error_code"], code, raw)
            self.assertIn(fld, json.loads(row["error_details_json"]))

    def test_port_zero_is_valid(self):
        self.assertEqual(run(conn(id__orig_p=0))[0], "observation")


class NormalizeDhcp(unittest.TestCase):
    def test_full_exchange(self):
        raw = (FIX / "probe1" / "dhcp.log").read_bytes().splitlines()[2]
        n = normalize("dhcp", parse_line(raw))
        self.assertIsNone(validate("dhcp", n))
        d = n.data
        self.assertEqual(d["assigned_ip"], "10.10.40.136")
        self.assertEqual(d["client_mac"], "aa:c1:ab:ed:2b:10")
        self.assertEqual(d["source_uids"], sorted(d["source_uids"]))
        self.assertEqual(d["message_types"], ["DISCOVER", "OFFER", "REQUEST", "ACK"])
        self.assertIsNone(d["hostname"])

    def test_no_ack_keeps_assigned_null(self):
        raw = (FIX / "probe1" / "dhcp.log").read_bytes().splitlines()[0]
        n = normalize("dhcp", parse_line(raw))
        self.assertIsNone(validate("dhcp", n))
        self.assertIsNone(n.data["assigned_ip"])  # never copied from requested_ip
        self.assertEqual(n.data["requested_ip"], "10.10.20.136")
        self.assertIn("no_assigned_ip", n.flags)

    def test_rejects(self):
        base = json.loads((FIX / "probe1" / "dhcp.log").read_bytes().splitlines()[2])
        for key, val, code in (("mac", "zz:11", "invalid_field"), ("uids", [], "invalid_field"),
                               ("msg_types", None, "missing_field"), ("assigned_addr", "nope", "invalid_field")):
            rec = dict(base, **{key: val})
            kind, row = run(json.dumps(rec).encode(), "dhcp")
            self.assertEqual((kind, row.get("error_code")), ("rejection", code), key)


class NormalizeSoftware(unittest.TestCase):
    def test_server_with_structured_version(self):
        n = normalize("software", parse_line(SOFTWARE))
        self.assertIsNone(validate("software", n))
        self.assertEqual(n.event_type, "software_observation")
        self.assertEqual(n.data["host_ip"], "10.10.35.10")
        self.assertEqual(n.data["host_port"], 22)
        self.assertEqual(n.data["software_name"], "OpenSSH")
        self.assertEqual(n.data["version"], {"major": 9, "minor": 9, "addl": "p1"})
        self.assertEqual(n.data["unparsed_version"], "OpenSSH_9.9p1 Alpine")

    def test_actual_nginx_record_preserves_flattened_version(self):
        n = normalize("software", parse_line(NGINX_FLATTENED_SOFTWARE))
        self.assertIsNone(validate("software", n))
        self.assertEqual(n.data["version"], {"major": 1, "minor": 30, "minor2": 7})
        self.assertEqual(n.data["unparsed_version"], "nginx/1.30.7")

    def test_actual_openssh_record_preserves_flattened_version(self):
        n = normalize("software", parse_line(OPENSSH_FLATTENED_SOFTWARE))
        self.assertIsNone(validate("software", n))
        self.assertEqual(n.data["version"], {"major": 9, "minor": 9})
        self.assertEqual(n.data["unparsed_version"], "OpenSSH_9.9")

    def test_missing_version_and_host_port_are_allowed(self):
        rec = json.loads(SOFTWARE)
        rec.pop("host_p")
        rec.pop("version")
        n = normalize("software", parse_line(json.dumps(rec).encode()))
        self.assertIsNone(validate("software", n))
        self.assertIsNone(n.data["host_port"])
        self.assertIsNone(n.data["version"])

    def test_missing_host_is_rejected(self):
        rec = json.loads(SOFTWARE)
        rec.pop("host")
        kind, row = run(json.dumps(rec).encode(), "software")
        self.assertEqual((kind, row["error_code"]), ("rejection", "missing_field"))
        self.assertIn("host", json.loads(row["error_details_json"]))

    def test_invalid_version_is_rejected(self):
        rec = json.loads(SOFTWARE)
        rec["version"] = {"major": "nine"}
        kind, row = run(json.dumps(rec).encode(), "software")
        self.assertEqual((kind, row["error_code"]), ("rejection", "invalid_field"))
        self.assertIn("version", json.loads(row["error_details_json"]))


KNOWN_SERVICE = (b'{"ts":1796442063.670374,"host":"10.10.35.10","port_num":22,"port_proto":"tcp",'
                 b'"service":["SSH",""]}')
POSTGRES = (b'{"ts":1796442058.586009,"uid":"C99XOG3YYmbyvxInMb","id.orig_h":"10.10.25.30","id.orig_p":55278,'
            b'"id.resp_h":"10.10.30.10","id.resp_p":5432,"user":"appuser","database":"enterprise_db",'
            b'"frontend":"startup","backend":"auth_ok","success":true,"duration":0.25}')


class NormalizeOtherLogs(unittest.TestCase):
    def test_known_service_drops_empty_names(self):
        kind, row = run(KNOWN_SERVICE, "known_services")
        self.assertEqual((kind, row["event_type"], row["dst_ip"]), ("observation", "service_observation", "10.10.35.10"))
        self.assertEqual(json.loads(row["data_json"]),
                         {"host_ip": "10.10.35.10", "port": 22, "transport": "tcp", "services": ["SSH"]})

    def test_protocol_log_keeps_the_flow_and_zeek_fields(self):
        kind, row = run(POSTGRES, "postgresql")
        data = json.loads(row["data_json"])
        self.assertEqual((kind, row["event_type"], row["zeek_uid"]),
                         ("observation", "protocol_observation", "C99XOG3YYmbyvxInMb"))
        self.assertEqual((data["protocol"], data["src_ip"], data["dst_port"]), ("postgresql", "10.10.25.30", 5432))
        self.assertEqual(data["fields"]["database"], "enterprise_db")
        self.assertEqual(data["fields"]["duration"], 0.25)
        self.assertNotIn("id.orig_h", data["fields"])

    def test_protocol_log_without_uid_is_rejected(self):
        rec = json.loads(POSTGRES)
        rec.pop("uid")
        kind, row = run(json.dumps(rec).encode(), "postgresql")
        self.assertEqual((kind, row["error_code"]), ("rejection", "missing_field"))

    def test_arp_keeps_the_sender_binding_and_flags_an_address_probe(self):
        kind, row = run(ARP, "arp")
        self.assertEqual((kind, row["event_type"], row["src_ip"]), ("observation", "arp_observation", "172.22.0.2"))
        self.assertEqual(json.loads(row["data_json"]),
                         {"src_mac": "aa:f1:85:f1:bc:70", "src_ip": "172.22.0.2", "operation": "request"})
        kind, row = run(ARP.replace(b"172.22.0.2", b"0.0.0.0"), "arp")
        self.assertIn("src_unspecified", json.loads(row["quality_flags"]))
        kind, row = run(ARP.replace(b"aa:f1", b"zz:f1"), "arp")
        self.assertEqual(kind, "rejection")

    def test_mdns_and_ssdp_are_protocol_logs(self):
        for raw, log, field, value in ((MDNS, "mdns", "name", "iot1.local"),
                                       (SSDP, "ssdp", "server", "Linux/6.18 UPnP/1.1 MiniUPnPd/2.3.7")):
            kind, row = run(raw, log)
            data = json.loads(row["data_json"])
            self.assertEqual((kind, row["event_type"], data["protocol"]), ("observation", "protocol_observation", log))
            self.assertEqual(data["fields"][field], value)


class Identity(unittest.TestCase):
    def test_stable_and_probe_specific(self):
        sha = raw_sha256(HTTP)
        self.assertEqual(event_id("probe1", "conn", sha), event_id("probe1", "conn", sha))
        self.assertNotEqual(event_id("probe1", "conn", sha), event_id("probe2", "conn", sha))
        self.assertNotEqual(event_id("probe1", "conn", sha), event_id("probe1", "dhcp", sha))
        _, a = run(HTTP)
        _, b = run(HTTP)
        self.assertEqual(a["event_id"], b["event_id"])

    def test_unknown_log_type_rejected(self):
        kind, row = run(HTTP, log_type="weird")
        self.assertEqual((kind, row["error_code"]), ("rejection", "unknown_log_type"))


class GoldenFixtures(unittest.TestCase):
    def test_every_real_line_is_accepted(self):
        for f in sorted(FIX.glob("*/*.log")):
            for raw in f.read_bytes().splitlines():
                kind, row = run(raw, f.stem, f.parent.name)
                self.assertEqual(kind, "observation", f"{f}: {row.get('error_details_json')}")


if __name__ == "__main__":
    unittest.main()
