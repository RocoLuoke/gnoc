#!/usr/bin/env python3
"""GNOC v4 Osaka collector: GCP firewall deny logs -> local SQLite.

Server-side credentials only: attached service account via GCE metadata
server (short-lived token, never logged, never sent to frontend).
No long-lived key file. Stdlib only, no pip installs on the VM.

Polling: 30s interval (CoS: polling interval != log visibility delay;
actual event delay is recorded per event). Cursor + overlap window +
insertId dedupe + exponential backoff.

Cost guard: local byte counting of ingested entries (official billing
metrics lag; cross-check only). >=1GiB/month warn, >=3GiB/month breaker:
PATCH firewall logConfig.enable=false ONLY. The deny rule itself is
never deleted, disabled, or widened. Manual resume only.
"""
import argparse, hashlib, hmac, ipaddress, json, os, random, secrets, sqlite3
import sys, time, urllib.request, urllib.error
from datetime import datetime, timezone, timedelta

PROJECT = os.environ.get("GCP_PROJECT", "")
RULE = os.environ.get("FIREWALL_RULE", "deny-ssh-public")
NETWORK = os.environ.get("FIREWALL_NETWORK", "default")
DB_PATH = os.environ.get("GNOC_DB", "/var/lib/gnoc/gnoc.db")
POLL_SECONDS = int(os.environ.get("POLL_SECONDS", "30"))
OVERLAP_SECONDS = int(os.environ.get("OVERLAP_SECONDS", "300"))
WARN_BYTES = int(os.environ.get("WARN_BYTES", str(1 * 1024**3)))
BREAK_BYTES = int(os.environ.get("BREAK_BYTES", str(3 * 1024**3)))
IDLE_LOCK_SECONDS = int(os.environ.get("IDLE_LOCK_SECONDS", str(30 * 60)))
# Geo backfill for events whose GCP log has no remote_location country.
# Free ipapi.co (no key, ~1000/day); scanner IPs are public, no secrets sent.
GEO_ENABLED = os.environ.get("GEO_ENABLED", "1") != "0"
GEO_MAX_PER_POLL = int(os.environ.get("GEO_MAX_PER_POLL", "20"))
GEO_MIN_INTERVAL = float(os.environ.get("GEO_MIN_INTERVAL", "1.1"))
GEO_NEGATIVE_TTL = int(os.environ.get("GEO_NEGATIVE_TTL", str(24 * 3600)))

def now_utc():
    return datetime.now(timezone.utc)

def iso(dt):
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"

def parse_ts(s):
    return datetime.fromisoformat(s.replace("Z", "+00:00"))

# ---------- credentials (metadata server, short-lived) ----------
_token_cache = {"value": None, "exp": 0}

def access_token():
    env = os.environ.get("GOOGLE_ACCESS_TOKEN")  # local test only
    if env:
        return env
    if _token_cache["value"] and time.time() < _token_cache["exp"] - 60:
        return _token_cache["value"]
    req = urllib.request.Request(
        "http://metadata.google.internal/computeMetadata/v1/"
        "instance/service-accounts/default/token",
        headers={"Metadata-Flavor": "Google"})
    with urllib.request.urlopen(req, timeout=10) as r:
        data = json.load(r)
    _token_cache["value"] = data["access_token"]  # never logged
    _token_cache["exp"] = time.time() + int(data.get("expires_in", 3600))
    return _token_cache["value"]

def api(method, url, body=None):
    req = urllib.request.Request(
        url, method=method,
        data=json.dumps(body).encode() if body is not None else None,
        headers={"Authorization": "Bearer " + access_token(),
                 "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.load(r) if r.length != 0 else {}

# ---------- storage ----------
def db():
    os.makedirs(os.path.dirname(DB_PATH) or ".", exist_ok=True)
    c = sqlite3.connect(DB_PATH)
    c.executescript("""
    CREATE TABLE IF NOT EXISTS events(
      insert_id TEXT PRIMARY KEY, ts TEXT, received_at TEXT,
      delay_seconds REAL, src_ip TEXT, src_port INTEGER,
      dest_port INTEGER, protocol INTEGER, vm_name TEXT, zone TEXT,
      country TEXT, city TEXT, raw_bytes INTEGER);
    CREATE TABLE IF NOT EXISTS state(k TEXT PRIMARY KEY, v TEXT);
    CREATE TABLE IF NOT EXISTS sessions(
      sid_hash TEXT PRIMARY KEY, created_at REAL, last_seen REAL);
    CREATE TABLE IF NOT EXISTS geo_cache(
      ip TEXT PRIMARY KEY, country TEXT, city TEXT,
      ok INTEGER, checked_at REAL);
    """)
    return c

def state_get(c, k, default=None):
    row = c.execute("SELECT v FROM state WHERE k=?", (k,)).fetchone()
    return row[0] if row else default

def state_set(c, k, v):
    c.execute("INSERT INTO state(k,v) VALUES(?,?) "
              "ON CONFLICT(k) DO UPDATE SET v=excluded.v", (k, str(v)))

# ---------- log polling ----------
def build_filter(cursor):
    start = cursor - timedelta(seconds=OVERLAP_SECONDS)
    return (
        f'logName="projects/{PROJECT}/logs/compute.googleapis.com%2Ffirewall" '
        f'AND jsonPayload.rule_details.reference='
        f'"network:{NETWORK}/firewall:{RULE}" '
        f'AND jsonPayload.disposition="DENIED" '
        f'AND timestamp>="{iso(start)}"')

def fetch_entries(cursor):
    entries, page = [], None
    while True:
        body = {"resourceNames": [f"projects/{PROJECT}"],
                "filter": build_filter(cursor),
                "orderBy": "timestamp asc", "pageSize": 1000}
        if page:
            body["pageToken"] = page
        resp = api("POST", "https://logging.googleapis.com/v2/entries:list", body)
        entries.extend(resp.get("entries", []))
        page = resp.get("nextPageToken")
        if not page:
            return entries

def store_entries(c, entries):
    """Insert deduped by insertId; count bytes only for new entries.
    Returns (new_count, new_bytes, max_ts)."""
    new, nbytes, max_ts = 0, 0, None
    received = now_utc()
    for e in entries:
        payload = e.get("jsonPayload", {})
        conn = payload.get("connection", {})
        inst = payload.get("instance", {})
        loc = payload.get("remote_location", {}) or {}
        ts = e.get("timestamp", "")
        raw = len(json.dumps(e, separators=(",", ":")).encode())
        delay = (received - parse_ts(ts)).total_seconds() if ts else None
        cur = c.execute(
            "INSERT OR IGNORE INTO events VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (e.get("insertId", ""), ts, iso(received), delay,
             conn.get("src_ip"), conn.get("src_port"), conn.get("dest_port"),
             conn.get("protocol"), inst.get("vm_name"), inst.get("zone"),
             loc.get("country"), loc.get("city"), raw))
        if cur.rowcount:
            new += 1
            nbytes += raw
            if ts and (max_ts is None or ts > max_ts):
                max_ts = ts
    return new, nbytes, max_ts

# ---------- geo backfill: IP -> country when GCP log has none ----------
_geo_last_call = [0.0]

def _geo_fetch(ip):
    """ipapi.co lookup; returns (alpha3_lower, city) or (None, None)."""
    req = urllib.request.Request(
        f"https://ipapi.co/{ip}/json/",
        headers={"User-Agent": "gnoc-collector/1.0"})
    with urllib.request.urlopen(req, timeout=5) as r:
        data = json.load(r)
    code = str(data.get("country_code_iso3") or "").strip().lower()
    if len(code) != 3 or not code.isalpha() or data.get("error"):
        return None, None
    return code, (data.get("city") or None)

def lookup_country(c, ip, fetcher=None):
    """Cached IP->country. Failure/unknown returns (None, None), never
    fabricates; failures are negative-cached for GEO_NEGATIVE_TTL."""
    try:
        addr = ipaddress.ip_address(ip or "")
    except ValueError:
        return None, None
    if not addr.is_global:
        return None, None
    row = c.execute("SELECT country,city,ok,checked_at FROM geo_cache "
                    "WHERE ip=?", (ip,)).fetchone()
    if row and (row[2] or time.time() - row[3] < GEO_NEGATIVE_TTL):
        return (row[0], row[1]) if row[2] else (None, None)
    wait = GEO_MIN_INTERVAL - (time.time() - _geo_last_call[0])
    if wait > 0:
        time.sleep(wait)
    _geo_last_call[0] = time.time()
    try:
        country, city = (fetcher or _geo_fetch)(ip)
    except Exception:
        country, city = None, None
    c.execute("INSERT INTO geo_cache VALUES(?,?,?,?,?) "
              "ON CONFLICT(ip) DO UPDATE SET country=excluded.country,"
              "city=excluded.city,ok=excluded.ok,"
              "checked_at=excluded.checked_at",
              (ip, country, city, 1 if country else 0, time.time()))
    c.commit()
    return country, city

def enrich_unknown_countries(c, limit=None, fetcher=None):
    """Backfill events missing country (new + historical), rate-limited.
    Returns number of events updated."""
    if not GEO_ENABLED:
        return 0
    limit = GEO_MAX_PER_POLL if limit is None else limit
    ips = [r[0] for r in c.execute(
        "SELECT DISTINCT src_ip FROM events WHERE src_ip IS NOT NULL "
        "AND (country IS NULL OR country='' OR lower(country)='unknown') "
        "LIMIT ?", (limit,))]
    updated = 0
    for ip in ips:
        country, city = lookup_country(c, ip, fetcher=fetcher)
        if country:
            cur = c.execute(
                "UPDATE events SET country=?, "
                "city=COALESCE(NULLIF(city,''),?) WHERE src_ip=? AND "
                "(country IS NULL OR country='' OR lower(country)='unknown')",
                (country, city, ip))
            updated += cur.rowcount
    c.commit()
    return updated

def month_key():
    return now_utc().strftime("%Y-%m")

def add_month_bytes(c, n):
    k = "bytes_" + month_key()
    total = int(state_get(c, k, "0")) + n
    state_set(c, k, total)
    return total

# ---------- cost breaker: logging off only, deny rule preserved ----------
def set_rule_logging(enable):
    url = (f"https://compute.googleapis.com/compute/v1/projects/{PROJECT}"
           f"/global/firewalls/{RULE}")
    api("PATCH", url, {"logConfig": {"enable": enable}})
    rule = api("GET", url)
    assert rule.get("disabled") in (False, None), "deny rule must stay enabled"
    assert rule.get("denied"), "deny action must be preserved"
    assert rule.get("logConfig", {}).get("enable") is enable
    return rule

def check_cost_guard(c, total_bytes):
    if total_bytes >= BREAK_BYTES and state_get(c, "breaker") != "tripped":
        set_rule_logging(False)
        state_set(c, "breaker", "tripped")
        state_set(c, "breaker_at", iso(now_utc()))
        return "breaker_tripped_logging_off_deny_preserved"
    if total_bytes >= WARN_BYTES:
        return "warn_1gib"
    return "ok"

def poll_once(c):
    if state_get(c, "breaker") == "tripped":
        return {"status": "paused_cost_breaker_manual_resume_required"}
    cursor_s = state_get(c, "cursor")
    cursor = parse_ts(cursor_s) if cursor_s else now_utc() - timedelta(hours=1)
    entries = fetch_entries(cursor)
    new, nbytes, max_ts = store_entries(c, entries)
    geo_filled = enrich_unknown_countries(c)  # failure leaves unknown
    total = add_month_bytes(c, nbytes)
    if max_ts:
        state_set(c, "cursor", max_ts)
    state_set(c, "last_success", iso(now_utc()))
    state_set(c, "last_error", "")
    guard = check_cost_guard(c, total)
    c.commit()
    delays = [r[0] for r in c.execute(
        "SELECT delay_seconds FROM events ORDER BY ts DESC LIMIT 100")]
    return {"status": "ok", "fetched": len(entries), "new": new,
            "geo_filled": geo_filled,
            "month_bytes": total, "guard": guard,
            "median_delay_s": sorted(delays)[len(delays)//2] if delays else None}

def daemon(c):
    backoff = POLL_SECONDS
    while True:
        try:
            print(json.dumps(poll_once(c)), flush=True)
            backoff = POLL_SECONDS
            time.sleep(POLL_SECONDS)
        except Exception as e:  # error text only, never credentials
            state_set(c, "last_error", f"{type(e).__name__}: {e}"[:300])
            c.commit()
            print(json.dumps({"status": "error", "retry_in": backoff}),
                  file=sys.stderr, flush=True)
            time.sleep(backoff + random.uniform(0, 5))
            backoff = min(backoff * 2, 900)

# ---------- passphrase sessions: 30-min idle lock, server-side ----------
def hash_passphrase(pw, salt=None):
    salt = salt or secrets.token_hex(16)
    h = hashlib.pbkdf2_hmac("sha256", pw.encode(), bytes.fromhex(salt),
                            600_000).hex()
    return f"{salt}${h}"

def verify_passphrase(pw, stored):
    salt, h = stored.split("$", 1)
    return hmac.compare_digest(hash_passphrase(pw, salt).split("$")[1], h)

def create_session(c):
    sid = secrets.token_urlsafe(32)
    t = time.time()
    c.execute("INSERT INTO sessions VALUES(?,?,?)",
              (hashlib.sha256(sid.encode()).hexdigest(), t, t))
    c.commit()
    return sid

def touch_session(c, sid):
    """True if session valid; idle >30min deletes it (old session dead)."""
    h = hashlib.sha256(sid.encode()).hexdigest()
    row = c.execute("SELECT last_seen FROM sessions WHERE sid_hash=?",
                    (h,)).fetchone()
    if not row:
        return False
    if time.time() - row[0] > IDLE_LOCK_SECONDS:
        c.execute("DELETE FROM sessions WHERE sid_hash=?", (h,))
        c.commit()
        return False
    c.execute("UPDATE sessions SET last_seen=? WHERE sid_hash=?",
              (time.time(), h))
    c.commit()
    return True

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--once", action="store_true")
    ap.add_argument("--daemon", action="store_true")
    ap.add_argument("--status", action="store_true")
    ap.add_argument("--resume", action="store_true",
                    help="manual only: re-enable rule logging after breaker")
    a = ap.parse_args()
    if not PROJECT:
        sys.exit("GCP_PROJECT env required")
    c = db()
    if a.resume:
        set_rule_logging(True)
        state_set(c, "breaker", "resumed_manual")
        c.commit()
        print("logging re-enabled by manual resume; deny rule unchanged")
    elif a.status:
        print(json.dumps({
            "events": c.execute("SELECT COUNT(*) FROM events").fetchone()[0],
            "cursor": state_get(c, "cursor"),
            "last_success": state_get(c, "last_success"),
            "last_error": state_get(c, "last_error"),
            "month_bytes": int(state_get(c, "bytes_" + month_key(), "0")),
            "breaker": state_get(c, "breaker", "armed")}, indent=2))
    elif a.daemon:
        daemon(c)
    else:
        print(json.dumps(poll_once(c), indent=2))

if __name__ == "__main__":
    main()
