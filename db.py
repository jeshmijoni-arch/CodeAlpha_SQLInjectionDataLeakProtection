"""Layer 2: the ONLY gateway to the database. Clients never supply SQL.

Every call names a pre-approved statement and must present a capability code that
carries the scope for that statement. All values are bound as parameters (never
concatenated), and 'self' statements are locked to the user id inside the code.
"""
import sqlite3
from datetime import datetime, timezone

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username_idx TEXT NOT NULL UNIQUE,   -- HMAC blind index
    username_enc TEXT NOT NULL,          -- AES-256-GCM
    pw_enc TEXT NOT NULL,                -- scrypt hash, then AES-256-GCM
    email_enc TEXT NOT NULL,             -- AES-256-GCM
    phone_enc TEXT NOT NULL,             -- AES-256-GCM
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event TEXT NOT NULL, detail TEXT, ip TEXT, created_at TEXT NOT NULL
);
"""

# name: (sql, required scope, user-bound?)
STATEMENTS = {
    "create_user": ("INSERT INTO users(username_idx,username_enc,pw_enc,email_enc,phone_enc,created_at)"
                    " VALUES(?,?,?,?,?,?)", "users:write", False),
    "find_for_login": ("SELECT id,pw_enc FROM users WHERE username_idx=?", "users:auth", False),
    "read_self": ("SELECT username_enc,email_enc,phone_enc,created_at FROM users WHERE id=?",
                  "users:read", True),
    "log_event": ("INSERT INTO audit_log(event,detail,ip,created_at) VALUES(?,?,?,?)", "audit:write", False),
    "read_audit": ("SELECT event,detail,ip,created_at FROM audit_log ORDER BY id DESC LIMIT 50",
                   "audit:read", False),
}


class SecureDB:
    def __init__(self, path, vault):
        self.path, self.vault = path, vault
        with sqlite3.connect(path) as c:
            c.executescript(SCHEMA)

    def run(self, capability: str, name: str, params: tuple = ()):
        if name not in STATEMENTS:
            raise PermissionError("statement not allowed")
        sql, scope, user_bound = STATEMENTS[name]
        cap = self.vault.verify_capability(capability, scope)
        if sql.count("?") != len(params):
            raise ValueError("parameter count mismatch")
        if user_bound and params[0] != cap["sub"]:
            raise PermissionError("capability is bound to a different user")
        with sqlite3.connect(self.path) as c:
            cur = c.execute(sql, params)
            return cur.fetchall() if sql.lstrip().upper().startswith("SELECT") else cur.lastrowid

    def log(self, event, detail="", ip=""):
        cap = self.vault.issue_capability(["audit:write"], ttl=10)
        self.run(cap, "log_event", (event, detail[:200], ip, datetime.now(timezone.utc).isoformat()))
