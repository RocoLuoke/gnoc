import os, sys, tempfile, time, unittest
os.environ["GCP_PROJECT"] = "test-project"
os.environ["GNOC_DB"] = tempfile.mktemp(suffix=".db")
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import collector as col

ENTRY = {"insertId": "abc1", "timestamp": "2026-12-29T03:00:00Z",
         "jsonPayload": {"disposition": "DENIED",
           "connection": {"src_ip": "203.0.113.10", "src_port": 57178,
                          "dest_port": 22, "protocol": 6},
           "instance": {"vm_name": "example-vm-b", "zone": "example-zone-a"},
           "remote_location": {"country": "xxx", "city": "Example City"}}}

class T(unittest.TestCase):
    def setUp(self):
        self.c = col.db()
        self.c.execute("DELETE FROM events"); self.c.execute("DELETE FROM state")
        self.c.execute("DELETE FROM sessions"); self.c.commit()

    def tearDown(self):
        self.c.commit(); self.c.close()

    def test_dedupe_overlap(self):
        n1, b1, _ = col.store_entries(self.c, [ENTRY])
        n2, b2, _ = col.store_entries(self.c, [ENTRY])  # overlap re-read
        self.assertEqual((n1, n2, b2), (1, 0, 0))
        self.assertGreater(b1, 0)

    def test_filter_targets_deny_rule_only(self):
        f = col.build_filter(col.now_utc())
        self.assertIn("deny-ssh-public", f)
        self.assertIn('disposition="DENIED"', f)

    def test_breaker_only_logging_off(self):
        calls = []
        orig = col.api
        col.api = lambda m, u, body=None: (
            calls.append((m, body)) or
            ({"disabled": False, "denied": [{"IPProtocol": "tcp"}],
              "logConfig": {"enable": False}} if m == "GET" else {}))
        try:
            r = col.check_cost_guard(self.c, col.BREAK_BYTES)
        finally:
            col.api = orig
        self.assertEqual(r, "breaker_tripped_logging_off_deny_preserved")
        patch = [b for m, b in calls if m == "PATCH"][0]
        self.assertEqual(patch, {"logConfig": {"enable": False}})

    def test_warn_threshold(self):
        self.assertEqual(col.check_cost_guard(self.c, col.WARN_BYTES), "warn_1gib")
        self.assertEqual(col.check_cost_guard(self.c, 1), "ok")

    def test_idle_lock_kills_old_session(self):
        sid = col.create_session(self.c)
        self.assertTrue(col.touch_session(self.c, sid))
        self.c.execute("UPDATE sessions SET last_seen=?",
                       (time.time() - col.IDLE_LOCK_SECONDS - 1,))
        self.c.commit()
        self.assertFalse(col.touch_session(self.c, sid))
        self.assertFalse(col.touch_session(self.c, sid))  # stays dead

    def test_passphrase(self):
        stored = col.hash_passphrase("correct horse")
        self.assertTrue(col.verify_passphrase("correct horse", stored))
        self.assertFalse(col.verify_passphrase("wrong", stored))

if __name__ == "__main__":
    unittest.main(verbosity=2)
