import os, sys, tempfile, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
os.environ["GNOC_DB"] = os.path.join(tempfile.mkdtemp(), "t.db")
os.environ["GEO_MIN_INTERVAL"] = "0"
import collector as C
import api

def seed(c, ip, country=None):
    c.execute("INSERT INTO events(insert_id,ts,src_ip,country) VALUES(?,?,?,?)",
              (ip + str(country), C.iso(C.now_utc()), ip, country))
    c.commit()

class GeoTest(unittest.TestCase):
    def setUp(self):
        self.c = C.db()
        self.c.execute("DELETE FROM events"); self.c.execute("DELETE FROM geo_cache")
        self.c.commit()

    def test_unknown_filled_and_summary(self):
        seed(self.c, "8.8.8.8")
        calls = []
        n = C.enrich_unknown_countries(
            self.c, fetcher=lambda ip: calls.append(ip) or ("usa", "Mountain View"))
        self.assertEqual(n, 1)
        s = api.summary(self.c)
        self.assertEqual(s["by_country_1h"][0]["country"], "usa")
        self.assertEqual(s["recent"][0]["country"], "usa")

    def test_cache_hit_no_refetch(self):
        seed(self.c, "1.1.1.1")
        calls = []
        f = lambda ip: calls.append(ip) or ("aus", "Sydney")
        C.enrich_unknown_countries(self.c, fetcher=f)
        seed(self.c, "1.1.1.1", "unknown")
        self.c.execute("UPDATE events SET insert_id='x2' WHERE country='unknown'")
        C.enrich_unknown_countries(self.c, fetcher=f)
        self.assertEqual(len(calls), 1)  # second time served from geo_cache

    def test_failure_stays_unknown_negative_cached(self):
        seed(self.c, "9.9.9.9")
        calls = []
        def boom(ip):
            calls.append(ip); raise OSError("down")
        self.assertEqual(C.enrich_unknown_countries(self.c, fetcher=boom), 0)
        self.assertEqual(C.enrich_unknown_countries(self.c, fetcher=boom), 0)
        self.assertEqual(len(calls), 1)  # negative cache, no hammering
        s = api.summary(self.c)
        self.assertEqual(s["by_country_1h"][0]["country"], "unknown")
        self.assertEqual(s["recent"][0]["country"], "unknown")

    def test_private_ip_not_looked_up(self):
        seed(self.c, "192.168.1.5")
        self.assertEqual(C.enrich_unknown_countries(
            self.c, fetcher=lambda ip: ("chn", None)), 0)

if __name__ == "__main__":
    unittest.main()
