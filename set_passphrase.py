#!/usr/bin/env python3
"""Set GNOC formal passphrase interactively on Osaka (run via IAP SSH).

Usage: sudo python3 /opt/gnoc/set_passphrase.py
Prompts twice with getpass (no echo, never in shell history/chat/logs).
Writes only the PBKDF2 hash into /etc/gnoc/gnoc.env as
GNOC_PASSPHRASE_HASH, clears all existing sessions, restarts gnoc-api
if present. The plaintext is never stored or printed.
"""
import getpass, os, sqlite3, subprocess, sys
sys.path.insert(0, "/opt/gnoc")
import collector as C

ENV = "/etc/gnoc/gnoc.env"
DB = os.environ.get("GNOC_DB", "/var/lib/gnoc/gnoc.db")

def main():
    pw1 = getpass.getpass("Set formal GNOC passphrase: ")
    pw2 = getpass.getpass("Repeat passphrase: ")
    if not pw1 or pw1 != pw2:
        sys.exit("passphrases empty or mismatch; nothing changed")
    hashed = C.hash_passphrase(pw1)
    lines = []
    if os.path.exists(ENV):
        with open(ENV) as f:
            lines = [l for l in f if not l.startswith("GNOC_PASSPHRASE_HASH=")]
    lines.append(f"GNOC_PASSPHRASE_HASH={hashed}\n")
    tmp = ENV + ".tmp"
    with open(tmp, "w") as f:
        f.writelines(lines)
    os.chmod(tmp, 0o640)
    os.replace(tmp, ENV)
    if os.path.exists(DB):
        c = sqlite3.connect(DB)
        c.execute("DELETE FROM sessions"); c.commit(); c.close()
        print("existing sessions cleared (old logins dead)")
    r = subprocess.run(["systemctl", "restart", "gnoc-api"],
                       capture_output=True, text=True)
    print("gnoc-api restart:", "ok" if r.returncode == 0 else
          "not running yet (start it after install)")
    print("formal passphrase hash saved; plaintext not stored")

if __name__ == "__main__":
    main()
