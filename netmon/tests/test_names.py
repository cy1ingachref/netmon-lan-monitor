"""tests/test_names.py - host-name learning from DHCP / mDNS / NBNS."""
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from netmon import names


class NamesTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self._old = names.HOSTNAMES_DB
        self._old_overrides = names.NAME_OVERRIDES
        names.HOSTNAMES_DB = os.path.join(self.tmp.name, "hostnames.json")
        names.NAME_OVERRIDES = os.path.join(self.tmp.name, "overrides.json")
        with names._LOCK:
            names._PENDING["ip"].clear()
            names._PENDING["mac"].clear()
        names._LAST_FLUSH = 0.0

    def tearDown(self):
        names.HOSTNAMES_DB = self._old
        names.NAME_OVERRIDES = self._old_overrides
        with names._LOCK:
            names._PENDING["ip"].clear()
            names._PENDING["mac"].clear()
        self.tmp.cleanup()

    def test_clean(self):
        self.assertEqual(names._clean("proprio"), "proprio")
        self.assertEqual(names._clean("Samirs-iPhone.local"), "Samirs-iPhone")
        self.assertEqual(names._clean("WPAD<00>"), "")
        self.assertEqual(names._clean("_googlecast._tcp.local"), "")
        self.assertEqual(names._clean("ECF4._remotepairing._tcp.local"), "")
        self.assertEqual(names._clean("pfSense.home.arpa"), "pfSense")
        self.assertEqual(names._clean("?"), "")

    def test_dhcp_hostname_with_mac(self):
        # A DHCP request comes from 0.0.0.0; the MAC is the only identity.
        names.observe(src="0.0.0.0", hostname="Galaxy-S23",
                      mac="aa:bb:cc:dd:ee:01")
        names._flush(force=True)
        db = names._load()
        self.assertEqual(db["mac"]["AA-BB-CC-DD-EE-01"], "Galaxy-S23")

    def test_dhcp_hostname_maps_ip(self):
        names.observe(src="172.16.39.50", hostname="laptop-01",
                      mac="aa:bb:cc:dd:ee:02")
        names._flush(force=True)
        self.assertEqual(names._load()["ip"]["172.16.39.50"], "laptop-01")

    def test_dhcp_server_reply_does_not_name_the_server(self):
        # ACK from the router: option 12 is the CLIENT's name, so the server
        # must not be labelled with it (dhcp.ip.your is the client address).
        names.observe(src="172.16.0.1", dst="255.255.255.255",
                      hostname="proprio", mac="c8:cb:9e:ea:a5:9c",
                      your_ip="172.16.38.36")
        names._flush(force=True)
        db = names._load()
        self.assertEqual(db["ip"]["172.16.38.36"], "proprio")
        self.assertNotIn("172.16.0.1", db["ip"])

    def test_mdns_answer_maps_name_to_address(self):
        names.observe(src="172.16.39.84", dns_a="172.16.39.84",
                      dns_resp_name="Samirs-iPhone.local")
        names._flush(force=True)
        self.assertEqual(names._load()["ip"]["172.16.39.84"],
                         "Samirs-iPhone")

    def test_mdns_prefers_friendly_instance_over_uuid(self):
        # A real Android/TV reply carries the service type, a friendly
        # instance and a UUID/model host label. Only the instance is useful.
        names.observe(
            src="172.16.39.84", dns_a="172.16.39.84",
            dns_resp_name=("_googlecast._tcp.local,"
                           "Living Room TV._androidtvremote2._tcp.local,"
                           "7cff9cbd-1111-2222-3333-444455556666.local"))
        names._flush(force=True)
        self.assertEqual(names._load()["ip"]["172.16.39.84"], "Living Room TV")

    def test_mdns_prefers_actual_host_over_service_instance(self):
        # The device's A/PTR hostname is the real name; a service instance
        # such as "Living Room TV._androidtvremote2..." is a separate label.
        names.observe(
            src="172.16.39.84", dns_a="172.16.39.84",
            dns_resp_name=("Living Room TV._androidtvremote2._tcp.local,"
                           "Android-2.local"))
        names._flush(force=True)
        self.assertEqual(names._load()["ip"]["172.16.39.84"], "Android-2")

    def test_mdns_service_type_does_not_name_device(self):
        names.observe(src="172.16.39.84", dns_a="172.16.39.84",
                      dns_resp_name="_googlecast._tcp.local")
        names._flush(force=True)
        self.assertNotIn("172.16.39.84", names._load()["ip"])

    def test_manual_override_wins(self):
        self.assertTrue(names.set_name_override(
            ip="172.16.39.84", name="Living Room TV"))
        names.observe(src="172.16.39.84", dns_a="172.16.39.84",
                      dns_resp_name="Android-2.local")
        names._flush(force=True)
        self.assertEqual(names.name_for("172.16.39.84"), "Living Room TV")

    def test_discover_cached_hostname_uses_override(self):
        from netmon import discover
        names.set_name_override(ip="192.168.1.15", name="Living Room TV")
        self.assertEqual(
            discover.cached_hostname("192.168.1.15", "9c:95:61:dd:a4:ee"),
            "Living Room TV")

    def test_nbns_query_is_not_a_hostname(self):
        names.observe(src="172.16.39.156", nbns="WPAD<00>", nbns_resp="False")
        names._flush(force=True)
        self.assertNotIn("172.16.39.156", names._load()["ip"])

    def test_reverse_nibble_name_rejected(self):
        # Some responders answer a PTR with an address-shaped label.
        self.assertEqual(
            names._clean("D.0.2.6.E.D.E.F.F.F.6.0.7.6.0.C.0.0"), "")
        self.assertEqual(names._clean("136.39.16.172.in-addr.arpa"), "")

    def test_fqdn_shows_host_label(self):
        self.assertEqual(names._clean("pc-12.corp.example.com"), "pc-12")

    def test_mdns_name_roundtrip(self):
        raw = names._enc_name("136.39.16.172.in-addr.arpa")
        self.assertEqual(names._dec_name(raw, 0)[0],
                         "136.39.16.172.in-addr.arpa")
        self.assertEqual(names._clean("Amines-iPhone.local"), "Amines-iPhone")


if __name__ == "__main__":
    unittest.main()