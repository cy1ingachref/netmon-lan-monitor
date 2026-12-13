"""tests/test_arpspoof.py - safe packet construction (no injection).

build_spoof() returns raw bytes; it is unit-testable WITHOUT performing any
ARP spoofing on the network.
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from netmon import arpspoof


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


if __name__ == "__main__":
    unittest.main()
