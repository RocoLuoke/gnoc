#!/usr/bin/env python3
"""GNOC v4 dashboard API: read-only aggregation over collector SQLite.

Binds 127.0.0.1:8787 by default (IAP tunnel / reverse proxy in front;
never bare public). Passphrase gate: GNOC_PASSPHRASE_HASH env holds
PBKDF2 hash from collector.hash_passphrase(); session cookie, server-side
30-min idle lock (collector.touch_session). No GCP credentials here:
this process only reads the local DB the collector writes.
Stdlib only.
"""
import json, os, sqlite3, threading, time, urllib.request
from urllib.parse import urlparse
from datetime import datetime, timezone, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from http.cookies import SimpleCookie
import collector as C

HOST = os.environ.get("GNOC_API_HOST", "127.0.0.1")
PORT = int(os.environ.get("GNOC_API_PORT", "8787"))
PW_HASH = os.environ.get("GNOC_PASSPHRASE_HASH", "")
NEZHA_URL = os.environ.get("NEZHA_URL", "http://127.0.0.1:8008/api/v1/server")
NEZHA_TOKEN = os.environ.get("NEZHA_TOKEN", "")  # server-side only, never to frontend
_NODE_KEYS = [("osaka", ("osaka", "大阪")), ("sydney", ("sydney", "悉尼")),
              ("las-vegas", ("vegas", "拉斯维加斯")), ("dallas", ("dallas", "达拉斯", "altare"))]
_nodes_cache = {"at": 0, "data": []}
_nodes_lock = threading.Lock()
_refresher_started = False

def _fetch_nodes():
    """Fetch+map Nezha metrics; return list (maybe empty) or None on error."""
    try:
        headers = {"Authorization": "Bearer " + NEZHA_TOKEN} if NEZHA_TOKEN else {}
        req = urllib.request.Request(NEZHA_URL, headers=headers)
        with urllib.request.urlopen(req, timeout=5) as r:
            payload = json.load(r)
        servers = payload.get("data") or []
        if isinstance(servers, dict):
            servers = servers.get("servers") or servers.get("list") or []
        out = []
        for s in servers:
            name = str(s.get("name", "")).lower()
            nid = next((i for i, ks in _NODE_KEYS if any(k in name for k in ks)), None)
            if not nid:
                continue
            st, host = s.get("state") or {}, s.get("host") or {}
            last = s.get("last_active") or ""
            online = False
            try:
                online = (datetime.now(timezone.utc)
                          - C.parse_ts(last)).total_seconds() < 90
            except Exception:
                pass
            pct = lambda used, total: round(used / total * 100, 2) if total else None
            out.append({
                "id": nid, "status": "online" if online else "offline",
                "cpuPct": st.get("cpu"),
                "memPct": pct(st.get("mem_used", 0), host.get("mem_total", 0)),
                "diskPct": pct(st.get("disk_used", 0), host.get("disk_total", 0)),
                "uptimeSeconds": st.get("uptime"),
                "trafficGb": round((st.get("net_in_transfer", 0)
                                    + st.get("net_out_transfer", 0)) / 1024**3, 3),
                "netInMbps": round(st.get("net_in_speed", 0) * 8 / 1e6, 3),
                "netOutMbps": round(st.get("net_out_speed", 0) * 8 / 1e6, 3),
                "sharedPool": nid == "dallas", "lastActive": last or None})
        return out
    except Exception:
        return None

def _refresh_nodes():
    """Refresh cache once; concurrent callers skip instead of queueing."""
    if not _nodes_lock.acquire(blocking=False):
        return
    try:
        out = _fetch_nodes()
        if out:  # keep last good data on failure/empty; never fabricate
            _nodes_cache.update(at=time.time(), data=out)
    finally:
        _nodes_lock.release()

def refresh_nodes_async():
    threading.Thread(target=_refresh_nodes, daemon=True).start()

def _nodes_loop():
    while True:
        _refresh_nodes()  # first pass prewarms cache at startup
        time.sleep(10)

def start_nodes_refresher():
    global _refresher_started
    if _refresher_started:
        return
    _refresher_started = True
    threading.Thread(target=_nodes_loop, daemon=True).start()

def nodes():
    """Cached Nezha metrics; never blocks summary on the Nezha fetch."""
    if not _nodes_cache["data"] or time.time() - _nodes_cache["at"] >= 10:
        refresh_nodes_async()
    return list(_nodes_cache["data"])

def summary(c):
    now = datetime.now(timezone.utc)
    hour_ago = C.iso(now - timedelta(hours=1))
    q = lambda sql, p=(): c.execute(sql, p).fetchall()
    recent = [dict(zip(
        ["ts", "src_ip", "country", "city", "vm_name", "dest_port"], r))
        for r in q("SELECT ts,src_ip,"
                   "COALESCE(NULLIF(lower(country),''),'unknown'),"
                   "city,vm_name,dest_port "
                   "FROM events ORDER BY ts DESC LIMIT 50")]
    delays = [r[0] for r in q(
        "SELECT delay_seconds FROM events ORDER BY ts DESC LIMIT 100")]
    return {
        "generated_at": C.iso(now),
        "events_total": q("SELECT COUNT(*) FROM events")[0][0],
        "events_last_hour": q(
            "SELECT COUNT(*) FROM events WHERE ts>=?", (hour_ago,))[0][0],
        "by_country_1h": [{"country": r[0], "count": r[1]}
            for r in q("SELECT COALESCE(NULLIF(lower(country),''),"
                       "'unknown'),COUNT(*) FROM events WHERE ts>=? "
                       "GROUP BY 1 ORDER BY 2 DESC", (hour_ago,))],
        "by_vm_1h": [{"vm": r[0], "count": r[1]}
            for r in q("SELECT vm_name,COUNT(*) FROM events WHERE ts>=? "
                       "GROUP BY vm_name ORDER BY 2 DESC", (hour_ago,))],
        "freq_5min_1h": [{"bucket": r[0], "count": r[1]}
            for r in q("SELECT substr(ts,1,15),COUNT(*) FROM events "
                       "WHERE ts>=? GROUP BY 1 ORDER BY 1", (hour_ago,))],
        "recent": recent,  # newest first; UI rolls old cards out
        "median_delay_s": sorted(delays)[len(delays)//2] if delays else None,
        "last_success": C.state_get(c, "last_success"),
        "last_error": C.state_get(c, "last_error", ""),
        "month_bytes": int(C.state_get(c, "bytes_" + C.month_key(), "0")),
        "warn_bytes": C.WARN_BYTES, "break_bytes": C.BREAK_BYTES,
        "breaker": C.state_get(c, "breaker", "armed"),
        "poll_seconds": C.POLL_SECONDS, "nodes": nodes(),
        "source": "real GCP firewall deny logs via Osaka collector",
    }

TRUSTED_HOSTS = ("muse.ai", "example.com")
def trusted_origin(origin):
    try:
        u = urlparse(origin or "")
    except Exception:
        return None
    host = (u.hostname or "").lower()
    if u.scheme != "https" or not host:
        return None
    if host in TRUSTED_HOSTS or host.endswith(".muse.ai"):
        return origin
    return None

class H(BaseHTTPRequestHandler):
    def _cors(self):
        origin = trusted_origin(self.headers.get("Origin", ""))
        if not origin:
            return {}
        return {"Access-Control-Allow-Origin": origin,
                "Access-Control-Allow-Credentials": "true",
                "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
                "Access-Control-Allow-Headers": "Content-Type",
                "Access-Control-Max-Age": "600",
                "Vary": "Origin"}
    def do_OPTIONS(self):
        headers = self._cors()
        if not headers:
            return self._json(403, {"error": "origin not trusted"})
        self.send_response(204)
        for k, v in headers.items():
            self.send_header(k, v)
        self.send_header("Content-Length", "0")
        self.end_headers()
    def _json(self, code, obj, headers=None):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        for k, v in {**self._cors(), **(headers or {})}.items():
            self.send_header(k, v)
        self.end_headers(); self.wfile.write(body)

    def _authed(self, c):
        if not PW_HASH:
            return False  # fail closed until passphrase hash configured
        cookie = SimpleCookie(self.headers.get("Cookie", ""))
        sid = cookie["gnoc_sid"].value if "gnoc_sid" in cookie else ""
        return bool(sid) and C.touch_session(c, sid)

    def do_POST(self):
        if self.path == "/api/logout":
            cookie = SimpleCookie(self.headers.get("Cookie", ""))
            if "gnoc_sid" in cookie:
                import hashlib
                c = C.db()
                c.execute("DELETE FROM sessions WHERE sid_hash=?",
                          (hashlib.sha256(cookie["gnoc_sid"].value.encode()).hexdigest(),))
                c.commit()
            return self._json(200, {"ok": True})
        if self.path != "/api/login":
            return self._json(404, {"error": "not found"})
        try:
            pw = json.loads(self.rfile.read(
                int(self.headers.get("Content-Length", 0)))).get("passphrase", "")
        except Exception:
            pw = ""
        if not PW_HASH or not C.verify_passphrase(pw, PW_HASH):
            return self._json(401, {"error": "unauthorized"})
        sid = C.create_session(C.db())
        refresh_nodes_async()  # warm cache while UI loads
        self._json(200, {"ok": True, "idle_lock_seconds": C.IDLE_LOCK_SECONDS},
                   {"Set-Cookie": f"gnoc_sid={sid}; HttpOnly; SameSite=None; Secure; Path=/"})

    def do_GET(self):
        if self.path == "/healthz":
            return self._json(200, {"ok": True})
        if self.path in ("/", "/index.html"):
            page = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                "dashboard.html")
            try:
                body = open(page, "rb").read()
            except OSError:
                return self._json(404, {"error": "dashboard not installed"})
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            for k, v in self._cors().items():
                self.send_header(k, v)
            self.end_headers(); self.wfile.write(body)
            return
        if self.path != "/api/summary":
            return self._json(404, {"error": "not found"})
        c = C.db()
        if not self._authed(c):
            return self._json(401, {"error": "unauthorized"})
        self._json(200, summary(c))

    def log_message(self, *a):  # no request logging (IPs/passphrase hygiene)
        pass

if __name__ == "__main__":
    start_nodes_refresher()  # prewarm + refresh every 10s in background
    ThreadingHTTPServer((HOST, PORT), H).serve_forever()
