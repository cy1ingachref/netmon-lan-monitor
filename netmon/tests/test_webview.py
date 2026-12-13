"""tests/test_webview.py - poll-path latency guards."""
import time
import unittest
from unittest import mock

import netmon.webview as w


class TestOnlineUsagePoll(unittest.TestCase):
    def test_online_filter_does_not_call_detect_self(self):
        calls = []
        real = w._cached_self

        def slow_self():
            calls.append(True)
            time.sleep(0.5)
            return real()

        w._cached_self = slow_self
        try:
            row = {
                "ip": "192.168.1.250",
                "rx_rate": 0.0,
                "tx_rate": 0.0,
                "last_seen": time.strftime("%Y-%m-%d %H:%M:%S"),
            }
            with mock.patch.object(w.discover, "arp_table_cached",
                                   return_value={}):
                t0 = time.time()
                out = w._online_usage_rows([row])
                elapsed = time.time() - t0
        finally:
            w._cached_self = real

        self.assertEqual(calls, [], "poll path must not run detect_self()")
        self.assertEqual(len(out), 1, "idle-but-recent device should be kept")
        self.assertLess(elapsed, 0.5, "poll must not wait on detect_self()")

    def test_lan_usage_rows_does_not_call_detect_self(self):
        calls = []
        real = w._cached_self

        def slow_self():
            calls.append(True)
            time.sleep(0.5)
            return real()

        old_cidr = w._LAN_CIDR_CACHE["cidr"]
        w._LAN_CIDR_CACHE["cidr"] = "192.168.1.0/24"
        w._cached_self = slow_self
        try:
            row = {
                "ip": "192.168.1.250",
                "rx_rate": 0.0,
                "tx_rate": 0.0,
                "last_seen": time.strftime("%Y-%m-%d %H:%M:%S"),
            }
            t0 = time.time()
            out = w._lan_usage_rows([row])
            elapsed = time.time() - t0
        finally:
            w._cached_self = real
            w._LAN_CIDR_CACHE["cidr"] = old_cidr

        self.assertEqual(calls, [], "LAN filter path must not run detect_self()")
        self.assertEqual(len(out), 1)
        self.assertLess(elapsed, 0.5,
                        "LAN filter must not wait on detect_self()")