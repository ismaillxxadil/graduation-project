"""Regression tests for audit problems 1-4 (Module_5_Guide.pdf, section 8)."""

import io
import json
import sqlite3
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from discovery.db import SCHEMA_VERSION, connect_state
from discovery.engine import maintain, run
from discovery.export import snapshot
from discovery.main import main

HOUR = 3_600 * 1_000_000
T0 = 1_763_600_000 * 1_000_000
MAC = "aa:bb:cc:00:00:01"
IP = "10.10.40.50"


class FakeModule4:
    """A minimal Observation v1 database that Module 5 can read."""

    def __init__(self, path: Path):
        self.path = path
        self.sequence = 0
        con = sqlite3.connect(path)
        con.execute(
            "CREATE TABLE observations (sequence INTEGER PRIMARY KEY, event_id TEXT, event_type TEXT, "
            "probe_id TEXT, schema_version INTEGER, observed_at_us INTEGER, observed_at TEXT, ingested_at TEXT, "
            "data_json TEXT, quality_flags TEXT, source_id TEXT, log_type TEXT, path TEXT, byte_start INTEGER, "
            "byte_end INTEGER, raw_sha256 TEXT)"
        )
        con.commit()
        con.close()

    def add(self, event_type: str, seen: int, data: dict, probe: str = "probe1") -> None:
        self.sequence += 1
        con = sqlite3.connect(self.path)
        con.execute(
            "INSERT INTO observations VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (self.sequence, f"event-{self.sequence}", event_type, probe, 1, seen, str(seen), str(seen),
             json.dumps(data), "[]", probe, event_type, "test.log", 0, 1, "0" * 64),
        )
        con.commit()
        con.close()

    def flow(self, seen: int, src: str = IP, dst: str = "10.10.20.20", **extra) -> None:
        data = {"src_ip": src, "src_port": 40000, "dst_ip": dst, "dst_port": 80, "transport": "tcp",
                "service_hints": ["http"], "conn_state": "SF", "orig_bytes": 93, "resp_bytes": 431,
                "orig_pkts": 5, "resp_pkts": 4, "duration_seconds": 0.25, "rtt_seconds": 0.000616}
        data.update(extra)
        self.add("network_connection", seen, data)

    def ack(self, seen: int, mac: str = MAC, ip: str = IP, lease_seconds=None) -> None:
        self.add("dhcp_observation", seen, {
            "client_mac": mac, "message_types": ["REQUEST", "ACK"], "assigned_ip": ip,
            "lease_seconds": lease_seconds,
        })


class FixTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        root = Path(self.tmp.name)
        self.m4 = FakeModule4(root / "notline.db")
        self.state = str(root / "module5.db")

    def tearDown(self):
        self.tmp.cleanup()

    def assets(self):
        return {row["identity_key"]: row for row in snapshot(self.state)["assets"]}

    # Problem 1: DHCP renewals keep a quiet device visible.
    def test_dhcp_renewals_keep_device_dormant_not_expired(self):
        for hour in range(0, 49, 12):  # renews every 12 h for two days
            self.m4.ack(T0 + hour * HOUR)
        run(str(self.m4.path), self.state)
        maintain(self.state, now_us=T0 + 48 * HOUR + 60_000_000)
        self.assertEqual(self.assets()[f"mac:{MAC}"]["lifecycle_state"], "dormant")
        # Once the renewals stop for longer than the expiry limit, it expires.
        maintain(self.state, now_us=T0 + 73 * HOUR)
        self.assertEqual(self.assets()[f"mac:{MAC}"]["lifecycle_state"], "expired")

    def test_unexpired_lease_keeps_device_from_expiring(self):
        self.m4.ack(T0, lease_seconds=3 * 24 * 3600)
        run(str(self.m4.path), self.state)
        maintain(self.state, now_us=T0 + 48 * HOUR)
        self.assertEqual(self.assets()[f"mac:{MAC}"]["lifecycle_state"], "dormant")
        maintain(self.state, now_us=T0 + 73 * HOUR)
        self.assertEqual(self.assets()[f"mac:{MAC}"]["lifecycle_state"], "expired")

    def test_dhcp_alone_never_makes_a_device_active(self):
        self.m4.ack(T0)
        run(str(self.m4.path), self.state)
        maintain(self.state, now_us=T0 + 1)
        self.assertEqual(self.assets()[f"mac:{MAC}"]["lifecycle_state"], "dormant")

    # Problem 2: traffic before the first ACK no longer splits a device forever.
    def test_traffic_then_ack_then_traffic_is_one_device(self):
        self.m4.flow(T0)
        self.m4.flow(T0 + 30 * 60 * 1_000_000)   # still talking 30 min later
        self.m4.ack(T0 + 31 * 60 * 1_000_000)    # Module 5 sees its first ACK
        self.m4.flow(T0 + 32 * 60 * 1_000_000)
        run(str(self.m4.path), self.state)
        data = snapshot(self.state)
        keys = {row["identity_key"] for row in data["assets"]}
        self.assertIn(f"mac:{MAC}", keys)
        self.assertNotIn(f"ip:{IP}", keys)
        actions = [row["action"] for row in data["changes"]]
        self.assertIn("identity_merged", actions)
        self.assertNotIn("identity_conflict", actions)
        mac_id = self.assets()[f"mac:{MAC}"]["asset_id"]
        self.assertTrue(all(row["source_asset_id"] == mac_id for row in data["interactions"]))

    def test_reused_ip_stays_separate_but_new_traffic_goes_to_new_owner(self):
        self.m4.flow(T0)                         # old device, then two hours of silence
        self.m4.ack(T0 + 2 * HOUR)               # a different MAC gets the IP
        self.m4.flow(T0 + 2 * HOUR + 1_000_000)
        run(str(self.m4.path), self.state)
        data = snapshot(self.state)
        assets = self.assets()
        self.assertIn(f"ip:{IP}", assets)        # old history is not inherited
        self.assertIn("identity_conflict", [row["action"] for row in data["changes"]])
        by_time = {row["observed_at_us"]: row["source_asset_id"] for row in data["interactions"]}
        self.assertEqual(by_time[T0], assets[f"ip:{IP}"]["asset_id"])
        self.assertEqual(by_time[T0 + 2 * HOUR + 1_000_000], assets[f"mac:{MAC}"]["asset_id"])

    def test_ip_already_linked_to_another_mac_is_not_merged(self):
        minute = 60 * 1_000_000
        self.m4.flow(T0)                                     # IP device, then silence
        self.m4.ack(T0 + 120 * minute, mac="aa:bb:cc:00:00:99")  # MAC A: reuse, conflict
        self.m4.flow(T0 + 119 * minute)                      # late, older traffic: IP device
        self.m4.ack(T0 + 160 * minute, mac=MAC)              # MAC B: IP device fits in time,
        run(str(self.m4.path), self.state)                   # but MAC A already held the IP
        data = snapshot(self.state)
        self.assertIn(f"ip:{IP}", self.assets())             # unclear owner: kept separate
        self.assertNotIn("identity_merged", [row["action"] for row in data["changes"]])
        conflicts = [row for row in data["changes"] if row["action"] == "identity_conflict"]
        self.assertEqual(len(conflicts), 2)

    # Problem 3: status follows every processing run.
    def test_cli_run_updates_lifecycle_without_separate_maintain(self):
        self.m4.flow(T0)
        args = ["--module4", str(self.m4.path), "--state", self.state]
        with redirect_stdout(io.StringIO()):
            main(args + ["--now-us", str(T0 + 2 * HOUR)])
        self.assertEqual(self.assets()[f"ip:{IP}"]["lifecycle_state"], "dormant")
        self.m4.flow(T0 + 2 * HOUR)               # the device talks again
        with redirect_stdout(io.StringIO()) as out:
            main(args + ["--now-us", str(T0 + 2 * HOUR + 1)])
        self.assertEqual(self.assets()[f"ip:{IP}"]["lifecycle_state"], "active")
        self.assertIn("lifecycle", json.loads(out.getvalue()))

    def test_old_traffic_read_now_still_does_not_look_alive(self):
        self.m4.flow(T0)
        with redirect_stdout(io.StringIO()):
            main(["--module4", str(self.m4.path), "--state", self.state, "--now-us", str(T0 + 30 * HOUR)])
        self.assertEqual(self.assets()[f"ip:{IP}"]["lifecycle_state"], "expired")

    # Problem 4: edges carry volume and duration.
    def test_interactions_carry_bytes_packets_and_duration(self):
        self.m4.flow(T0)
        self.m4.add("network_connection", T0 + 1, {
            "src_ip": IP, "src_port": 2, "dst_ip": "10.10.30.10", "dst_port": 5432, "transport": "tcp",
            "conn_state": "S0"})
        run(str(self.m4.path), self.state)
        rows = sorted(snapshot(self.state)["interactions"], key=lambda row: row["observed_at_us"])
        self.assertEqual((rows[0]["orig_bytes"], rows[0]["resp_bytes"], rows[0]["orig_pkts"],
                          rows[0]["resp_pkts"], rows[0]["duration_us"], rows[0]["rtt_us"]), (93, 431, 5, 4, 250_000, 616))
        self.assertEqual((rows[1]["orig_bytes"], rows[1]["duration_us"], rows[1]["rtt_us"]), (None, None, None))

    def test_older_schema_is_refused_not_mixed(self):
        raw = sqlite3.connect(self.state)
        raw.execute(f"PRAGMA user_version={SCHEMA_VERSION - 1}")
        raw.commit()
        raw.close()
        with self.assertRaisesRegex(ValueError, "move the file aside"):
            connect_state(self.state)
    # Gap 4 (NotLine 4.1): ARP, mDNS and SSDP link a silent device's identifiers to one asset.
    def test_arp_binds_a_static_host_to_its_mac_and_later_traffic_follows(self):
        self.m4.flow(T0)
        self.m4.add("arp_observation", T0 + 1, {"src_mac": MAC, "src_ip": IP, "operation": "reply"})
        self.m4.add("arp_observation", T0 + 2, {"src_mac": MAC, "src_ip": "0.0.0.0", "operation": "request"})
        self.m4.flow(T0 + HOUR)
        run(str(self.m4.path), self.state)
        assets = self.assets()
        self.assertNotIn(f"ip:{IP}", assets)   # the IP asset merged into the MAC asset
        (address,) = [row for row in snapshot(self.state)["addresses"] if row["ip"] == IP]
        self.assertEqual((address["ip"], address["mac"], address["association_state"]), (IP, MAC, "link_bound"))
        self.assertEqual(assets[f"mac:{MAC}"]["last_seen_us"], T0 + HOUR)

    def test_mdns_announcement_is_the_host_naming_itself(self):
        flow = {"zeek_uid": "C1", "src_ip": IP, "src_port": 5353, "dst_ip": "224.0.0.251", "dst_port": 5353}
        self.m4.ack(T0)
        self.m4.add("protocol_observation", T0 + 1, {**flow, "protocol": "mdns",
                                                     "fields": {"name": "iot1.local", "address": IP}})
        self.m4.add("protocol_observation", T0 + 2, {**flow, "protocol": "mdns",   # a proxy speaking for another host
                                                     "fields": {"name": "tv.local", "address": "10.10.40.51"}})
        self.m4.add("protocol_observation", T0 + 3, {**flow, "protocol": "dns", "fields": {
            "rcode_name": "NOERROR", "query": "50.40.10.10.in-addr.arpa", "answers": ["iot1.local", IP]}})
        run(str(self.m4.path), self.state)
        con = sqlite3.connect(self.state)
        names = set(con.execute("SELECT ip, hostname, self_declared FROM names"))
        con.close()
        self.assertEqual(names, {(IP, "iot1.local", 1), ("10.10.40.51", "tv.local", 0)})

    def test_ssdp_notify_gives_software_os_and_announced_service(self):
        self.m4.add("protocol_observation", T0, {
            "zeek_uid": "C2", "src_ip": IP, "src_port": 46162, "dst_ip": "239.255.255.250", "dst_port": 1900,
            "protocol": "ssdp", "fields": {
                "nts": "ssdp:alive", "usn": "uuid:ce842ea1::upnp:rootdevice",
                "server": "Linux/6.18.58.1-microsoft-standard-WSL2 UPnP/1.1 MiniUPnPd/2.3.7",
                "location": f"http://{IP}:37317/rootDesc.xml"}})
        run(str(self.m4.path), self.state)
        data = snapshot(self.state)
        (service,) = data["services"]
        self.assertEqual((service["port"], service["protocol"], service["state"]), (37317, "upnp", "announced"))
        (software,) = data["software"]
        self.assertEqual((software["name"], software["port"], software["role"], software["version"]),
                         ("MiniUPnPd", 37317, "server", {"major": 2, "minor": 3, "minor2": 7}))
        (os_claim,) = data["os"]
        self.assertEqual((os_claim["method"], os_claim["os_name"], os_claim["os_flavor"]), ("ssdp", "Linux", "6.18"))


if __name__ == "__main__":
    unittest.main()
