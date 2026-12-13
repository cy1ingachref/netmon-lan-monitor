"""Whole-LAN regressions: one router, clean device rows, hostname sources.

These cover the bugs that made the whole-LAN view show a second ROUTER badge
(the router MAC paired with a client IP by ARP-spoof) and stale duplicate MACs
per IP, and they lock in the hostname source priority (DHCP/NBNS/LLMNR beat
passive mDNS/reverse DNS, while a random mDNS UUID must not replace a real
friendlier name).
"""
import json
import os
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from netmon import discover, names, usage


def _entry(ip, mac, name="?", vendor="?", role="", last="2026-12-13 18:00:00"):
    return {"key": discover.device_key(mac, ip), "ip": ip, "mac": mac,
            "name": name, "vendor": vendor, "os": "?",
            "first_seen": last, "last_seen": last, "role": role}


class PruneSingleRouterTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmp.name, "devices.json")
        self._old = discover.DEVICES_DB
        discover.DEVICES_DB = self.db_path

    def tearDown(self):
        discover.DEVICES_DB = self._old
        self.tmp.cleanup()

    def _db(self):
        # Live-shaped mess: stale gateway MAC on .1, router MAC leaked onto
        # .15, old MACs on .11/.13, and a historical router on another subnet.
        return {
            "6C-5A-B0-C4-65-40": _entry("192.168.1.1", "6C:5A:B0:C4:65:40",
                                        "Router", "TP-Link Systems Inc", "gateway",
                                        "2026-12-11 11:39:53"),
            "1C-61-B4-3F-CF-E8": _entry("192.168.1.15", "1C-61-B4-3F-CF-E8",
                                        "Router", "TP-Link Systems Inc", "gateway",
                                        "2026-12-13 18:51:48"),
            "9C-95-61-DD-A4-EE": _entry("192.168.1.15", "9C-95-61-DD-A4-EE",
                                        "Android-2", "Hui Zhou", "", "2026-12-13 18:51:48"),
            "8C-DE-F9-78-56-7E": _entry("192.168.1.11", "8C-DE-F9-78-56-7E",
                                        "", "Xiaomi", "", "2026-12-11 11:44:30"),
            "34-79-16-66-96-52": _entry("192.168.1.11", "34-79-16-66-96-52",
                                        "?", "HUAWEI", "", "2026-12-13 18:45:17"),
            "AC-2D-A9-3F-D9-C3": _entry("192.168.1.13", "AC-2D-A9-3F-D9-C3",
                                        "Samir_bdan", "TECNO", "", "2026-12-10 17:04:56"),
            "F8-3D-C6-47-55-24": _entry("192.168.1.13", "F8-3D-C6-47-55-24",
                                        "Samir_bdan", "AzureWave", "", "2026-12-13 18:57:28"),
            "E0-73-E7-10-CF-C6": _entry("172.16.1.32", "E0-73-E7-10-CF-C6",
                                        "Router", "Router", "gateway",
                                        "2026-12-10 17:03:26"),
        }

    def test_one_router_and_stale_duplicates_removed(self):
        db = self._db()
        found = {
            "192.168.1.1": "1C-61-B4-3F-CF-E8",
            "192.168.1.11": "34-79-16-66-96-52",
            "192.168.1.12": "1E-CA-60-A4-06-40",
            "192.168.1.13": "F8-3D-C6-47-55-24",
            "192.168.1.14": "AE-07-00-8A-58-13",
            "192.168.1.15": "9C-95-61-DD-A4-EE",
        }
        stats = discover.prune_devices(db, found=found, gw="192.168.1.1",
                                      cidr="192.168.1.0/24")
        self.assertGreater(stats["duplicates_removed"], 0)

        gates = [e for e in db.values()
                 if e.get("ip") == "192.168.1.1" and e.get("role") == "gateway"]
        self.assertEqual(len(gates), 1, "exactly one gateway on the live LAN")
        self.assertEqual(gates[0]["mac"], "1C-61-B4-3F-CF-E8")
        self.assertEqual(gates[0]["name"], "Router")

        # No other row on the live LAN may claim the router role.
        self.assertFalse([e for e in db.values()
                          if e.get("ip", "").startswith("192.168.1.")
                          and e.get("role") == "gateway" and e is not gates[0]])

        # .15 keeps the Android client, not the router MAC.
        ip15 = [e for e in db.values() if e.get("ip") == "192.168.1.15"]
        self.assertEqual([e["mac"] for e in ip15], ["9C-95-61-DD-A4-EE"])

        # Old MACs on .11/.13 are gone; the live ones remain.
        self.assertFalse([e for e in db.values()
                          if e.get("ip") == "192.168.1.11"
                          and e["mac"] == "8C-DE-F9-78-56-7E"])
        self.assertFalse([e for e in db.values()
                          if e.get("ip") == "192.168.1.13"
                          and e["mac"] == "AC-2D-A9-3F-D9-C3"])

        # A router on another subnet is historical context, not a second
        # gateway for the live LAN.
        self.assertIn("E0-73-E7-10-CF-C6", db)
        self.assertEqual(db["E0-73-E7-10-CF-C6"]["role"], "gateway")

    def test_gateway_mac_from_found_when_arp_unavailable(self):
        # CI/offline has no ARP table; the live discovery map must still
        # supply the gateway MAC so the stale router MAC cannot survive.
        db = self._db()
        found = {
            "192.168.1.1": "1C-61-B4-3F-CF-E8",
            "192.168.1.11": "34-79-16-66-96-52",
            "192.168.1.13": "F8-3D-C6-47-55-24",
            "192.168.1.15": "9C-95-61-DD-A4-EE",
        }
        with mock.patch.object(discover, "arp_table", return_value={}), \
             mock.patch.object(discover, "get_ipv4_gateway",
                               return_value="192.168.1.1"):
            discover.prune_devices(db, found=found, gw="192.168.1.1",
                                   cidr="192.168.1.0/24")
        gates = [e for e in db.values()
                 if e.get("ip") == "192.168.1.1" and e.get("role") == "gateway"]
        self.assertEqual(len(gates), 1)
        self.assertEqual(gates[0]["mac"], "1C-61-B4-3F-CF-E8")


class LogNewDevicesCompactsTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmp.name, "devices.json")
        self._old = discover.DEVICES_DB
        discover.DEVICES_DB = self.db_path
        with open(self.db_path, "w", encoding="utf-8") as f:
            json.dump({
                "6C-5A-B0-C4-65-40": _entry("192.168.1.1", "6C:5A:B0:C4:65:40",
                                            "Router", "TP-Link", "gateway",
                                            "2026-12-11 11:39:53"),
                "1C-61-B4-3F-CF-E8": _entry("192.168.1.15", "1C-61-B4-3F-CF-E8",
                                            "Router", "TP-Link", "gateway",
                                            "2026-12-13 18:51:48"),
                "9C-95-61-DD-A4-EE": _entry("192.168.1.15", "9C-95-61-DD-A4-EE",
                                            "Android-2", "Hui Zhou", "",
                                            "2026-12-13 18:51:48"),
            }, f)

    def tearDown(self):
        discover.DEVICES_DB = self._old
        self.tmp.cleanup()

    def test_log_new_devices_persists_one_router(self):
        found = {
            "192.168.1.1": "1C-61-B4-3F-CF-E8",
            "192.168.1.15": "9C-95-61-DD-A4-EE",
        }
        with mock.patch.object(discover, "get_ipv4_gateway",
                              return_value="192.168.1.1"), \
             mock.patch.object(discover, "arp_table", return_value=found):
            discover.log_new_devices(found, "192.168.1.0/24")

        with open(self.db_path, encoding="utf-8") as f:
            db = json.load(f)
        gates = [e for e in db.values()
                 if e.get("ip") == "192.168.1.1" and e.get("role") == "gateway"]
        self.assertEqual(len(gates), 1)
        self.assertEqual(gates[0]["mac"], "1C-61-B4-3F-CF-E8")
        self.assertFalse([e for e in db.values()
                          if e.get("ip") == "192.168.1.15"
                          and e["mac"] == "1C-61-B4-3F-CF-E8"])


class NamesSourcePriorityTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self._old = names.HOSTNAMES_DB
        names.HOSTNAMES_DB = os.path.join(self.tmp.name, "hostnames.json")
        with names._LOCK:
            names._PENDING["ip"].clear()
            names._PENDING["mac"].clear()
            names._PENDING_META["ip"].clear()
            names._PENDING_META["mac"].clear()
        names._LAST_FLUSH = 0.0

    def tearDown(self):
        names.HOSTNAMES_DB = self._old
        with names._LOCK:
            names._PENDING["ip"].clear()
            names._PENDING["mac"].clear()
            names._PENDING_META["ip"].clear()
            names._PENDING_META["mac"].clear()
        self.tmp.cleanup()

    def test_llmnr_answer_names_ip_and_mac(self):
        names.observe(src="192.168.1.50", eth_src="AA-BB-CC-DD-EE-50",
                      llmnr_q="printer", llmnr_a="printer",
                      llmnr_resp="True")
        names._flush(force=True)
        db = names._load()
        self.assertEqual(db["ip"]["192.168.1.50"], "printer")
        self.assertEqual(db["mac"]["AA-BB-CC-DD-EE-50"], "printer")

    def test_llmnr_query_does_not_name_querier(self):
        names.observe(src="192.168.1.51", eth_src="AA-BB-CC-DD-EE-51",
                      llmnr_q="printer", llmnr_resp="False")
        names._flush(force=True)
        db = names._load()
        self.assertNotIn("192.168.1.51", db["ip"])
        self.assertNotIn("AA-BB-CC-DD-EE-51", db["mac"])

    def test_dhcp_name_beats_mdns_generic(self):
        names.observe(src="192.168.1.52", dns_a="192.168.1.52",
                      dns_resp_name="Android-2.local")
        names._flush(force=True)
        names.observe(src="192.168.1.52", hostname="Galaxy-S23",
                      mac="AA-BB-CC-DD-EE-52")
        names._flush(force=True)
        self.assertEqual(names._load()["ip"]["192.168.1.52"], "Galaxy-S23")

    def test_mdns_uuid_does_not_replace_specific_name(self):
        names.observe(src="192.168.1.53", hostname="Galaxy-S23",
                      mac="AA-BB-CC-DD-EE-53")
        names._flush(force=True)
        names.observe(src="192.168.1.53", dns_a="192.168.1.53",
                      dns_resp_name="7cff9cbd-f0dc-d923-bb1e-1f6130500a57.local")
        names._flush(force=True)
        self.assertEqual(names._load()["ip"]["192.168.1.53"], "Galaxy-S23")

    def test_dhcp_ack_uses_client_mac_and_offered_ip(self):
        names.observe(src="192.168.1.1", hostname="proprio",
                      mac="AA-BB-CC-DD-EE-01",
                      your_ip="192.168.1.54")
        names._flush(force=True)
        db = names._load()
        self.assertEqual(db["ip"]["192.168.1.54"], "proprio")
        self.assertEqual(db["mac"]["AA-BB-CC-DD-EE-01"], "proprio")
        self.assertNotIn("192.168.1.1", db["ip"])


class UsageStaleRouterTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.usage_db = os.path.join(self.tmp.name, "usage.json")
        self.devices_db = os.path.join(self.tmp.name, "devices.json")
        self._old_usage = usage.USAGE_DB
        self._old_dev = discover.DEVICES_DB
        usage.USAGE_DB = self.usage_db
        discover.DEVICES_DB = self.devices_db
        with open(self.devices_db, "w", encoding="utf-8") as f:
            json.dump({
                "1C-61-B4-3F-CF-E8": _entry("192.168.1.1", "1C-61-B4-3F-CF-E8",
                                            "Router", "TP-Link", "gateway",
                                            "2026-12-13 18:00:00"),
                # The .15 devices entry is the real Android client; a separate stale
                # row carries the router MAC that ARP-spoof leaked onto .15.
                "9C-95-61-DD-A4-EE": _entry("192.168.1.15", "9C-95-61-DD-A4-EE",
                                            "Android-2", "Hui Zhou", "",
                                            "2026-12-13 18:00:00"),
                "192.168.1.15": _entry("192.168.1.15", "1C-61-B4-3F-CF-E8",
                                            "Router", "TP-Link", "gateway",
                                            "2026-12-13 18:00:00"),
            }, f)
        usage.reset_usage()
        # Simulate an earlier sync that had mislabelled this client as Router.
        usage._STATE["9C-95-61-DD-A4-EE"] = {
            "key": "9C-95-61-DD-A4-EE", "ip": "192.168.1.15",
            "mac": "9C-95-61-DD-A4-EE", "name": "Router", "vendor": "?",
            "role": "gateway", "rx_bytes": 0, "tx_bytes": 0,
            "first_seen": "2026-12-13 18:00:00", "last_seen": "2026-12-13 18:00:00",
        }

    def tearDown(self):
        usage.USAGE_DB = self._old_usage
        discover.DEVICES_DB = self._old_dev
        self.tmp.cleanup()

    def test_stale_router_name_and_role_cleared(self):
        found = {"192.168.1.1": "1C-61-B4-3F-CF-E8",
                 "192.168.1.15": "9C-95-61-DD-A4-EE"}
        with mock.patch.object(discover, "get_ipv4_gateway",
                              return_value="192.168.1.1"), \
             mock.patch.object(discover, "arp_table", return_value=found):
            usage.ingest_record({"src": "192.168.1.15", "dst": "8.8.8.8",
                                 "length": 1000, "eth_src": "9C-95-61-DD-A4-EE",
                                 "eth_dst": "1C-61-B4-3F-CF-E8"},
                                gateway_ip="192.168.1.1")
            rows = {u["ip"]: u for u in usage.snapshot({})}
        android = rows["192.168.1.15"]
        self.assertEqual(android["name"], "Android-2")
        self.assertNotEqual(android["role"], "gateway")
        self.assertGreater(android["tx_total"], 0)


if __name__ == "__main__":
    unittest.main()