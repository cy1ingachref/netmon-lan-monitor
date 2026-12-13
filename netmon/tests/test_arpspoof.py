"""tests/test_arpspoof.py - safe packet construction (no injection).

build_spoof() returns raw bytes; it is unit-testable WITHOUT performing any
ARP spoofing on the network.
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from netmon import arpspoof
from scapy.all import Ether, IP


class ARPTest(unittest.TestCase):
    def test_build_spoof_length(self):
        pkt = arpspoof.build_spoof("192.168.1.5", "aa:bb:cc:dd:ee:ff",
                                    "192.168.1.1", "11:22:33:44:55:66")
        # 14-byte Ethernet header + 28-byte ARP payload = 42 bytes
        self.assertEqual(len(pkt), 42)
        self.assertEqual(pkt[12:14], b"\x08\x06")   # EtherType = ARP
        self.assertEqual(pkt[20:22], b"\x00\x02")   # ARP operation = reply

    def test_build_spoof_sender_is_gateway(self):
        # The spoofed sender IP must be the gateway (so victim thinks WE are it)
        pkt = arpspoof.build_spoof("192.168.1.5", "aa:bb:cc:dd:ee:ff",
                                    "192.168.1.1", "11:22:33:44:55:66")
        # sender IP = gateway, encoded in ARP payload after the sender MAC
        self.assertEqual(pkt[28:32], bytes([192, 168, 1, 1]))

    def test_dashed_macs_encode_real_bytes(self):
        # netmon's canonical MACs are dashed. Regression: scapy-style parsing
        # of "aa-bb-..." produced ASCII bytes, so spoof frames went nowhere.
        pkt = arpspoof.build_spoof("192.168.1.5", "06-0D-1C-C1-C3-58",
                                    "192.168.1.1", "F8-3D-C6-47-55-24")
        self.assertEqual(pkt[0:6], bytes.fromhex("060d1cc1c358"))   # victim dst
        self.assertEqual(pkt[6:12], bytes.fromhex("f83dc6475524"))  # attacker src
        self.assertEqual(pkt[22:28], bytes.fromhex("f83dc6475524"))  # ARP sender MAC

    def test_scapy_mac_normalizes_dashed(self):
        self.assertEqual(arpspoof._scapy_mac("F8-3D-C6-47-55-24"),
                         "f8:3d:c6:47:55:24")

class ForwardActionTest(unittest.TestCase):
    def setUp(self):
        self.atk = "f8:3d:c6:47:55:24"
        self.gw = "1c:2b:3a:4d:5e:6f"
        self.client = "aa:bb:cc:dd:ee:01"
        self.client_ip = "192.168.1.50"
        self.attacker_ip = "192.168.1.23"
        self.clients = {self.client_ip: self.client}

    def test_upload_forwarded_to_gateway(self):
        pkt = Ether(src=self.client, dst=self.atk) / IP(
            src=self.client_ip, dst="8.8.8.8")
        self.assertEqual(
            arpspoof._forward_action(pkt, self.atk, self.gw, self.clients,
                                     self.attacker_ip),
            (self.atk.upper(), self.gw.upper()))

    def test_download_forwarded_to_client(self):
        pkt = Ether(src=self.gw, dst=self.atk) / IP(
            src="8.8.8.8", dst=self.client_ip)
        self.assertEqual(
            arpspoof._forward_action(pkt, self.atk, self.gw, self.clients,
                                     self.attacker_ip),
            (self.atk.upper(), self.client.upper()))

    def test_attacker_own_upload_not_forwarded(self):
        pkt = Ether(src=self.atk, dst=self.gw) / IP(
            src=self.attacker_ip, dst="8.8.8.8")
        self.assertIsNone(
            arpspoof._forward_action(pkt, self.atk, self.gw, self.clients,
                                     self.attacker_ip))

    def test_attacker_own_download_not_forwarded(self):
        pkt = Ether(src=self.gw, dst=self.atk) / IP(
            src="8.8.8.8", dst=self.attacker_ip)
        self.assertIsNone(
            arpspoof._forward_action(pkt, self.atk, self.gw, self.clients,
                                     self.attacker_ip))

    def test_non_client_frame_ignored(self):
        pkt = Ether(src="02:00:00:00:00:01", dst=self.atk) / IP(
            src="192.168.1.60", dst="8.8.8.8")
        self.assertIsNone(
            arpspoof._forward_action(pkt, self.atk, self.gw, self.clients,
                                     self.attacker_ip))



if __name__ == "__main__":
    unittest.main()
