"""tests/test_usage.py - per-device internet usage accounting."""
import os
import sys
import tempfile
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from netmon import usage
from netmon import capture


class UsageTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self._old_db = usage.USAGE_DB
        usage.USAGE_DB = os.path.join(self.tmp.name, "usage.json")
        usage.reset_usage()

    def tearDown(self):
        usage.reset_usage()
        usage.USAGE_DB = self._old_db
        self.tmp.cleanup()

    def rec(self, src, dst, n, eth_src="", eth_dst=""):
        return {"src": src, "dst": dst, "length": n,
                "eth_src": eth_src, "eth_dst": eth_dst}

    def rows(self):
        return {u["ip"]: u for u in usage.snapshot({})}

    def test_upload_download_attribution(self):
        gw = "192.168.1.1"
        usage.ingest_record(self.rec("192.168.1.50", "8.8.8.8", 100, "aa:bb:cc:dd:ee:01"),
                            gateway_ip=gw)
        usage.ingest_record(self.rec("8.8.8.8", "192.168.1.50", 400),
                            gateway_ip=gw)
        u = self.rows()["192.168.1.50"]
        self.assertEqual(u["tx_total"], 100)
        self.assertEqual(u["rx_total"], 400)
        # rate is over a 5s window -> positive immediately
        self.assertGreater(u["tx_rate"], 0)
        self.assertGreater(u["rx_rate"], 0)

    def test_forwarded_bridge_copy_not_double_counted(self):
        gw = "192.168.1.1"
        my_ip = "192.168.1.23"
        usage._LOCAL_MAC_CACHE[my_ip] = "F8-3D-C6-47-55-24"
        try:
            # original client upload, real Ethernet source
            usage.ingest_record(
                self.rec("192.168.1.50", "8.8.8.8", 100, "aa:bb:cc:dd:ee:01"),
                my_ip=my_ip, gateway_ip=gw)
            # the ARP-spoof bridge re-sent it with OUR MAC as Ethernet source
            usage.ingest_record(
                self.rec("192.168.1.50", "8.8.8.8", 100, "f8:3d:c6:47:55:24"),
                my_ip=my_ip, gateway_ip=gw)
            # our own traffic shares the same MAC and must still be counted
            usage.ingest_record(
                self.rec(my_ip, "8.8.8.8", 700, "f8:3d:c6:47:55:24"),
                my_ip=my_ip, gateway_ip=gw)
        finally:
            usage._LOCAL_MAC_CACHE.pop(my_ip, None)
        rows = self.rows()
        self.assertEqual(rows["192.168.1.50"]["tx_total"], 100)
        self.assertEqual(rows[my_ip]["tx_total"], 700)

    def test_link_local_does_not_overwrite_lan_ip(self):
        gw = "192.168.1.1"
        mac = "aa:bb:cc:dd:ee:01"
        usage.ingest_record(
            self.rec("192.168.1.50", "8.8.8.8", 100, mac), gateway_ip=gw)
        usage.ingest_record(
            self.rec("169.254.10.20", "8.8.8.8", 50, mac), gateway_ip=gw)
        u = self.rows()["192.168.1.50"]
        self.assertEqual(u["ip"], "192.168.1.50")

    def test_gateway_traffic_counts_as_internet(self):
        gw = "192.168.1.1"
        usage.ingest_record(self.rec("192.168.1.50", gw, 1200), gateway_ip=gw)
        usage.ingest_record(self.rec(gw, "192.168.1.50", 3400), gateway_ip=gw)
        u = self.rows()["192.168.1.50"]
        self.assertEqual(u["tx_total"], 1200)
        self.assertEqual(u["rx_total"], 3400)

    def test_lan_to_lan_ignored(self):
        gw = "192.168.1.1"
        usage.ingest_record(self.rec("192.168.1.50", "192.168.1.60", 900),
                            gateway_ip=gw)
        self.assertEqual(self.rows(), {})

    def test_broadcast_ignored(self):
        usage.ingest_record(self.rec("192.168.1.50", "255.255.255.255", 900),
                            gateway_ip="192.168.1.1")
        usage.ingest_record(self.rec("192.168.1.50", "224.0.0.251", 900),
                            gateway_ip="192.168.1.1")
        self.assertEqual(self.rows(), {})

    def test_zero_length_ignored(self):
        usage.ingest_record(self.rec("192.168.1.50", "8.8.8.8", 0),
                            gateway_ip="192.168.1.1")
        self.assertEqual(self.rows(), {})

    def test_persist_and_reload(self):
        usage.ingest_record(self.rec("192.168.1.50", "8.8.8.8", 700),
                            gateway_ip="192.168.1.1")
        usage.save_usage()
        usage._STATE = None          # simulate a fresh process
        usage._LOADED_PATH = None
        u = self.rows()["192.168.1.50"]
        self.assertEqual(u["tx_total"], 700)

    def test_transient_ip_does_not_move_totals(self):
        """A second address seen with the same MAC must not re-home the row."""
        gw = "192.168.1.1"
        mac = "aa:bb:cc:dd:ee:01"
        usage.ingest_record(
            self.rec("192.168.1.50", "8.8.8.8", 100, mac), gateway_ip=gw)
        # e.g. a forwarded frame or a router interface shows another source IP
        usage.ingest_record(
            self.rec("192.168.1.99", "8.8.8.8", 50, mac), gateway_ip=gw)
        rows = [u for u in usage.snapshot({}) if u["ip"] == "192.168.1.50"]
        self.assertEqual(len(rows), 1, "row must keep its original address")
        self.assertEqual(rows[0]["tx_total"], 150, "bytes stay on the same device")

    def test_same_ip_mac_rotation_collapses_to_one_row(self):
        """A phone rotating its private MAC keeps one IP; it must stay ONE row.

        Two state keys for the same address used to show the device twice and
        split its totals. The counters belong to the same live client, so the
        snapshot must merge them.
        """
        gw = "192.168.1.1"
        usage.ingest_record(
            self.rec("192.168.1.50", "8.8.8.8", 100, "aa:bb:cc:dd:ee:01"),
            gateway_ip=gw)
        # MAC rotation: drop the cached ip->key binding so the new MAC would
        # normally create a second row for the same address.
        usage._IP_KEY.pop("192.168.1.50", None)
        usage.ingest_record(
            self.rec("192.168.1.50", "8.8.8.8", 250, "aa:bb:cc:dd:ee:02"),
            gateway_ip=gw)
        rows = [u for u in usage.snapshot({}) if u["ip"] == "192.168.1.50"]
        self.assertEqual(len(rows), 1, "one IP must render as one device")
        self.assertEqual(rows[0]["tx_total"], 350, "totals must be merged")

    def test_packet_timestamp_used_for_rate_window(self):
        """A packet delivered late must still be billed to its capture time."""
        gw = "192.168.1.1"
        old_ts = time.time() - 100
        usage.ingest_record(self.rec("192.168.1.50", "8.8.8.8", 1000,
                                    "aa:bb:cc:dd:ee:01"),
                            gateway_ip=gw, ts=old_ts)
        u = self.rows()["192.168.1.50"]
        self.assertEqual(u["tx_total"], 1000)
        self.assertEqual(u["tx_rate"], 0.0,
                         "a 100s-old packet must not count in the current 5s rate")

    def test_snapshot_does_not_call_arp_table_under_lock(self):
        """/api/usage must not block on `arp -a` while holding the usage lock."""
        gw = "192.168.1.1"
        devices = {
            "aa:bb:cc:dd:ee:01": {
                "ip": "192.168.1.50", "mac": "aa:bb:cc:dd:ee:01",
                "name": "laptop", "vendor": "", "role": "",
            },
            "1c:2b:3a:4d:5e:6f": {
                "ip": gw, "mac": "1c:2b:3a:4d:5e:6f",
                "name": "Router", "vendor": "", "role": "gateway",
            },
        }
        usage.ingest_record(self.rec("192.168.1.50", "8.8.8.8", 100,
                                    "aa:bb:cc:dd:ee:01"), gateway_ip=gw)
        with mock.patch.object(usage, "_read_devices_db", return_value=devices), \
             mock.patch.object(usage, "_gateway", return_value=gw), \
             mock.patch("netmon.discover.arp_table",
                        side_effect=AssertionError("arp_table under lock")):
            rows = self.rows()
        self.assertIn("192.168.1.50", rows)
        self.assertGreater(rows["192.168.1.50"]["tx_total"], 0)


class CaptureLengthTest(unittest.TestCase):
    def test_usage_length_is_ip_len_not_frame_len(self):
        self.assertEqual(capture.TSHARK_FIELDS[20], "ip.len")
        # index 20 is ip.len; the old frame.len column was 1514 here.
        cols = [
            "1", "aa:bb:cc:dd:ee:01", "ff:ff:ff:ff:ff:ff", "0.001",
            "192.168.1.50", "8.8.8.8", "64", "TCP", "6",
            "1234", "80", "0", "0",
            "", "", "", "", "", "", "",
            "1000",
            "", "", "", "", "", "", "", "1514",
        ]
        rec = capture._parse_tshark_row("\t".join(cols), "192.168.1.23")
        self.assertEqual(rec["length"], 1000)


    def test_format_bytes(self):
        self.assertEqual(usage.format_bytes(0), "0 B")
        self.assertEqual(usage.format_bytes(1024), "1.0 KB")
        self.assertEqual(usage.format_bytes(1536), "1.5 KB")


if __name__ == "__main__":
    unittest.main()
