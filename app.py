"""Secure user-data service with a double-layer defence against SQL injection."""
import os
import time
from datetime import datetime, timezone
from functools import wraps

from flask import Flask, g, jsonify, request

import security as sec
from db import SecureDB

MAX_FAILS, LOCK_SECONDS = 5, 300


def create_app(db_path=None, vault=None):
    app = Flask(__name__)
    vault = vault or sec.Vault()
    db = SecureDB(db_path or os.environ.get("DB_PATH", "secure.db"), vault)
    fails = {}  # (ip, username_idx) -> (count, first_fail_time)

    def internal(scope, ttl=10):
        return vault.issue_capability([scope], ttl=ttl)

    def blocked(e):
        db.log("INPUT_BLOCKED", str(e), request.remote_addr or "")
        return jsonify(error="invalid input"), 400

    def require_capability(scope):
        def deco(fn):
            @wraps(fn)
            def wrapper(*a, **kw):
                token = request.headers.get("Authorization", "").removeprefix("Bearer ").strip()
                try:
                    g.cap = vault.verify_capability(token, scope)
                    g.token = token
                except PermissionError as e:
                    db.log("CAPABILITY_DENIED", str(e), request.remote_addr or "")
                    return jsonify(error="access denied"), 403
                return fn(*a, **kw)
            return wrapper
        return deco

    @app.post("/register")
    def register():
        d = request.get_json(silent=True) or {}
        try:
            u = sec.check_username(d.get("username"))
            e = sec.check_email(d.get("email"))
            p = sec.check_phone(d.get("phone"))
            pw = sec.check_password_policy(d.get("password"))
            if sec.looks_like_sqli(e):  # layer 1 pattern scan on remaining free-form fields
                raise sec.InputRejected("suspicious email")
        except sec.InputRejected as ex:
            return blocked(ex)
        try:
            db.run(internal("users:write"), "create_user", (
                vault.blind_index(u), vault.encrypt(u), vault.encrypt(sec.hash_password(pw)),
                vault.encrypt(e), vault.encrypt(p), datetime.now(timezone.utc).isoformat()))
        except Exception:
            return jsonify(error="could not register (username may be taken)"), 409
        db.log("REGISTER", "", request.remote_addr or "")
        return jsonify(message="registered"), 201

    @app.post("/login")
    def login():
        d = request.get_json(silent=True) or {}
        ip = request.remote_addr or ""
        try:
            u = d.get("username")
            if isinstance(u, str) and sec.looks_like_sqli(u):
                raise sec.InputRejected(f"SQLi pattern in username: {u[:40]!r}")
            u = sec.check_username(u)
            pw = sec.check_password_policy(d.get("password"))
        except sec.InputRejected as ex:
            return blocked(ex)

        idx = vault.blind_index(u)
        count, first = fails.get((ip, idx), (0, 0))
        if count >= MAX_FAILS and time.time() - first < LOCK_SECONDS:
            return jsonify(error="too many attempts, try later"), 429

        rows = db.run(internal("users:auth"), "find_for_login", (idx,))
        ok = bool(rows) and sec.check_password(pw, vault.decrypt(rows[0][1]))
        if not ok:
            fails[(ip, idx)] = (count + 1, first or time.time())
            db.log("LOGIN_FAILED", "", ip)
            return jsonify(error="invalid credentials"), 401
        fails.pop((ip, idx), None)
        token = vault.issue_capability(["users:read"], subject=rows[0][0], ttl=900)
        db.log("LOGIN_OK", "", ip)
        return jsonify(capability_code=token, expires_in=900)

    @app.get("/profile")
    @require_capability("users:read")
    def profile():
        rows = db.run(g.token, "read_self", (g.cap["sub"],))
        if not rows:
            return jsonify(error="not found"), 404
        u, e, p, created = rows[0]
        return jsonify(username=vault.decrypt(u), email=vault.decrypt(e),
                       phone=vault.decrypt(p), created_at=created)

    @app.get("/health")
    def health():
        return jsonify(status="ok")

    return app


if __name__ == "__main__":
    create_app().run(host="0.0.0.0", port=int(os.environ.get("PORT", 5000)))
