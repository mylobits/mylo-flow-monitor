import unittest

from mylo_app.services.analytics_core import build_analytics_payload


class _StorageStub:
    def __init__(self):
        self.calls = []

    def get_top_sources(self, window_sec, limit):
        self.calls.append(("get_top_sources", window_sec, limit))
        return [{"src_ip": "10.0.0.1", "hits": 3}]

    def get_top_destinations(self, window_sec, limit):
        self.calls.append(("get_top_destinations", window_sec, limit))
        return [{"dst_ip": "8.8.8.8", "hits": 2}]

    def get_top_ports(self, window_sec, limit):
        self.calls.append(("get_top_ports", window_sec, limit))
        return [{"dst_port": 443, "hits": 5}]

    def get_top_countries(self, window_sec, limit):
        self.calls.append(("get_top_countries", window_sec, limit))
        return [{"country": "US", "hits": 4}]

    def get_top_conversations(self, window_sec, limit, protocol=None):
        self.calls.append(("get_top_conversations", window_sec, limit, protocol))
        return [{"src_ip": "10.0.0.1", "dst_ip": "8.8.8.8", "hits": 2}]

    def get_tcp_flags_breakdown(self, window_sec):
        self.calls.append(("get_tcp_flags_breakdown", window_sec))
        return [{"flag": "SYN", "hits": 10}]

    def get_scan_candidates(self, **kwargs):
        self.calls.append(("get_scan_candidates", kwargs))
        return [{"src_ip": "10.0.0.1", "unique_ports": 25}]

    def get_host_anomalies(self, **kwargs):
        self.calls.append(("get_host_anomalies", kwargs))
        return [{"ip": "10.0.0.1", "anomaly_score": 7.5}]


class _AlertStub:
    min_unique_ports = 20
    min_unique_dsts = 15


class AnalyticsCoreTests(unittest.TestCase):
    def test_build_analytics_payload_contract_and_delegation(self):
        storage = _StorageStub()
        alert = _AlertStub()

        out = build_analytics_payload(storage, alert, window_sec=300, limit=10, protocol="TCP")

        self.assertEqual(out["window_sec"], 300)
        self.assertEqual(out["protocol"], "TCP")
        self.assertIn("top_sources", out)
        self.assertIn("top_destinations", out)
        self.assertIn("top_ports", out)
        self.assertIn("top_countries", out)
        self.assertIn("top_conversations", out)
        self.assertIn("tcp_flags", out)
        self.assertIn("scan_candidates", out)
        self.assertIn("host_anomalies", out)

        scan_call = next(c for c in storage.calls if c[0] == "get_scan_candidates")
        self.assertEqual(scan_call[1]["min_unique_ports"], 20)
        self.assertEqual(scan_call[1]["min_unique_dsts"], 15)
        conv_call = next(c for c in storage.calls if c[0] == "get_top_conversations")
        self.assertEqual(conv_call[3], "TCP")


if __name__ == "__main__":
    unittest.main()
