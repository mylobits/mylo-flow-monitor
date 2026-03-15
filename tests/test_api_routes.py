import unittest

try:
    from app import app
except Exception:  # pragma: no cover - environment-dependent import
    app = None


@unittest.skipIf(app is None, "Flask app dependencies are not available in this test environment")
class ApiRoutesTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        app.config["TESTING"] = True
        cls.client = app.test_client()

    def test_timeline_endpoint(self):
        resp = self.client.get("/api/timeline")
        self.assertEqual(resp.status_code, 200)
        payload = resp.get_json()
        self.assertIsInstance(payload, dict)
        self.assertIn("min", payload)
        self.assertIn("max", payload)

    def test_flows_endpoint(self):
        resp = self.client.get("/api/flows?after_id=0&limit=10")
        self.assertEqual(resp.status_code, 200)
        payload = resp.get_json()
        self.assertIsInstance(payload, list)

    def test_analytics_summary_endpoint(self):
        resp = self.client.get("/api/analytics/summary?window_sec=300&limit=10")
        self.assertEqual(resp.status_code, 200)
        payload = resp.get_json()
        self.assertIsInstance(payload, dict)
        self.assertIn("top_sources", payload)
        self.assertIn("top_destinations", payload)
        self.assertIn("scan_candidates", payload)

    def test_app_settings_endpoint(self):
        resp = self.client.get("/api/app-settings")
        self.assertEqual(resp.status_code, 200)
        payload = resp.get_json()
        self.assertIsInstance(payload, dict)
        self.assertIn("ok", payload)
        self.assertIn("result", payload)


if __name__ == "__main__":
    unittest.main()
