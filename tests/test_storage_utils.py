import os
import tempfile
import unittest

import storage


class StorageClampLimitTests(unittest.TestCase):
    def test_clamp_limit_within_bounds(self):
        self.assertEqual(storage._clamp_limit(50, max_limit=200), 50)

    def test_clamp_limit_upper_bound(self):
        self.assertEqual(storage._clamp_limit(999, max_limit=200), 200)

    def test_clamp_limit_invalid_value(self):
        self.assertEqual(storage._clamp_limit("abc", max_limit=200), 10)


class StorageNodeOverridesTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.NamedTemporaryFile(delete=False, suffix=".db")
        self.tmp.close()
        self.prev_db = storage.DB_NAME
        storage.DB_NAME = self.tmp.name
        storage.init_db()

    def tearDown(self):
        storage.DB_NAME = self.prev_db
        try:
            os.remove(self.tmp.name)
        except OSError:
            pass

    def test_node_overrides_crud(self):
        up = storage.upsert_node_override(
            {
                "key": "ip:198.51.100.22",
                "entity_type": "ip",
                "custom_label": "DB Server",
                "custom_role": "source",
                "custom_zone": "LAN",
                "notes": "critical host",
                "hidden": False,
            }
        )
        self.assertTrue(up.get("ok"))

        rows = storage.list_node_overrides(limit=20)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["key"], "ip:198.51.100.22")
        self.assertEqual(rows[0]["custom_label"], "DB Server")
        self.assertEqual(int(rows[0]["hidden"] or 0), 0)

        deleted = storage.delete_node_override("ip:198.51.100.22")
        self.assertTrue(deleted)
        rows2 = storage.list_node_overrides(limit=20)
        self.assertEqual(rows2, [])


if __name__ == "__main__":
    unittest.main()
