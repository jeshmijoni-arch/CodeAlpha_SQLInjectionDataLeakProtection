import os, sqlite3, tempfile, unittest
import security as sec
from app import create_app

KEY = sec.Vault(master=b"k" * 32)
ATTACKS = ["admin' OR '1'='1", "admin'--", "' UNION SELECT * FROM users--", "x'; DROP TABLE users;--",
           "admin' OR 1=1 /*", "1' AND SLEEP(5)#"]


class Tests(unittest.TestCase):
    def setUp(self):
        self.path = os.path.join(tempfile.mkdtemp(), "t.db")
        self.c = create_app(self.path, KEY).test_client()
        self.c.post("/register", json=dict(username="alice", password="S3cret!pass",
                                           email="alice@corp.in", phone="+919876543210"))

    def login(self, u="alice", p="S3cret!pass"):
        return self.c.post("/login", json=dict(username=u, password=p))

    def test_aes_roundtrip_and_randomness(self):
        a, b = KEY.encrypt("hello"), KEY.encrypt("hello")
        self.assertNotEqual(a, b)
        self.assertEqual(KEY.decrypt(a), "hello")

    def test_nothing_sensitive_in_plaintext_on_disk(self):
        raw = open(self.path, "rb").read()
        for s in (b"alice", b"S3cret", b"alice@corp.in", b"9876543210"):
            self.assertNotIn(s, raw)

    def test_login_and_profile(self):
        r = self.login()
        self.assertEqual(r.status_code, 200)
        p = self.c.get("/profile", headers={"Authorization": "Bearer " + r.get_json()["capability_code"]})
        self.assertEqual(p.get_json()["email"], "alice@corp.in")

    def test_sqli_payloads_blocked_in_login(self):
        for a in ATTACKS:
            self.assertEqual(self.login(a, "anything123").status_code, 400, a)
            fresh = create_app(self.path, KEY).test_client()  # fresh lockout counter
            r = fresh.post("/login", json=dict(username="alice", password=a + "xxxx"))
            self.assertEqual(r.status_code, 401, a)  # password is only ever a bound parameter
        n = sqlite3.connect(self.path).execute("SELECT COUNT(*) FROM users").fetchone()[0]
        self.assertEqual(n, 1)  # table intact

    def test_layer2_holds_even_if_layer1_bypassed(self):
        rows = sec.Vault  # noqa
        from db import SecureDB
        db = SecureDB(self.path, KEY)
        cap = KEY.issue_capability(["users:auth"], ttl=10)
        self.assertEqual(db.run(cap, "find_for_login", ("alice' OR '1'='1",)), [])  # treated as plain data

    def test_capability_scope_expiry_tamper_and_user_binding(self):
        from db import SecureDB
        db = SecureDB(self.path, KEY)
        with self.assertRaises(PermissionError):
            db.run(KEY.issue_capability(["users:read"]), "create_user", ("a",) * 6)
        with self.assertRaises(PermissionError):
            db.run(KEY.issue_capability(["users:read"], ttl=-1), "read_self", (1,))
        good = KEY.issue_capability(["users:read"], subject=1)
        with self.assertRaises(PermissionError):
            db.run(good[:-2] + "00", "read_self", (1,))
        with self.assertRaises(PermissionError):
            db.run(good, "read_self", (2,))  # other user's row
        with self.assertRaises(PermissionError):
            db.run(good, "DROP TABLE users", ())  # arbitrary SQL not accepted

    def test_profile_requires_capability(self):
        self.assertEqual(self.c.get("/profile").status_code, 403)

    def test_lockout(self):
        for _ in range(5):
            self.login(p="wrongpass1")
        self.assertEqual(self.login().status_code, 429)


if __name__ == "__main__":
    unittest.main()
