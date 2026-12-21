"""Shows why SQL injection works on naive code, and that this project's design stops it."""
import sqlite3
import security as sec
from db import SecureDB

print("=== 1. VULNERABLE code (string concatenation) ===")
c = sqlite3.connect(":memory:")
c.execute("CREATE TABLE users(username TEXT, password TEXT)")
c.execute("INSERT INTO users VALUES('admin','topsecret')")
payload = "' OR '1'='1"
q = f"SELECT * FROM users WHERE username='{payload}' AND password='{payload}'"
print("Query :", q)
print("Result:", c.execute(q).fetchall(), " <-- attacker logged in / leaked data\n")

print("=== 2. SECURE design (this project) ===")
print("Layer 1 flags payload :", sec.looks_like_sqli(payload))
vault = sec.Vault(master=b"d" * 32)
db = SecureDB(":memory:" if False else "demo.db", vault)
cap = vault.issue_capability(["users:auth"], ttl=10)
print("Layer 2 (bypassing layer 1) :", db.run(cap, "find_for_login", (payload,)), " <-- treated as data, no rows")
try:
    db.run(cap, "create_user", ("x",) * 6)
except PermissionError as e:
    print("Wrong-scope capability      :", e)
