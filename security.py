"""Security primitives: AES-256-GCM encryption, capability codes, input firewall."""
import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import time

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


# ---------------------------------------------------------------- keys
def _load_master_key() -> bytes:
    raw = os.environ.get("APP_MASTER_KEY")
    if raw:
        key = base64.b64decode(raw)
    else:  # development only: persist a random key so data survives restarts
        path = ".dev_master_key"
        if os.path.exists(path):
            key = base64.b64decode(open(path).read())
        else:
            key = secrets.token_bytes(32)
            open(path, "w").write(base64.b64encode(key).decode())
    if len(key) != 32:
        raise ValueError("APP_MASTER_KEY must be 32 bytes (AES-256), base64 encoded")
    return key


def _subkey(master: bytes, label: bytes) -> bytes:
    return hmac.new(master, b"codealpha-" + label, hashlib.sha256).digest()


class Vault:
    """Holds derived keys: one for AES, one for blind indexes, one for capability codes."""

    def __init__(self, master: bytes = None):
        master = master or _load_master_key()
        self._aes = AESGCM(_subkey(master, b"aes256"))
        self._idx = _subkey(master, b"index")
        self._cap = _subkey(master, b"capability")

    # -- AES-256-GCM (authenticated encryption, random 96-bit nonce per value)
    def encrypt(self, text: str) -> str:
        nonce = secrets.token_bytes(12)
        return base64.b64encode(nonce + self._aes.encrypt(nonce, text.encode(), None)).decode()

    def decrypt(self, blob: str) -> str:
        raw = base64.b64decode(blob)
        return self._aes.decrypt(raw[:12], raw[12:], None).decode()

    # -- blind index: lets us look up a username without storing it in plaintext
    def blind_index(self, value: str) -> str:
        return hmac.new(self._idx, value.lower().encode(), hashlib.sha256).hexdigest()

    # -- capability codes: signed, scoped, expiring tokens
    def issue_capability(self, scopes, subject=0, ttl=900) -> str:
        body = {"scopes": list(scopes), "sub": subject, "exp": int(time.time()) + ttl,
                "jti": secrets.token_hex(8)}
        b = base64.urlsafe_b64encode(json.dumps(body).encode()).decode().rstrip("=")
        sig = hmac.new(self._cap, b.encode(), hashlib.sha256).hexdigest()
        return f"{b}.{sig}"

    def verify_capability(self, token: str, scope: str) -> dict:
        try:
            b, sig = token.split(".")
            good = hmac.new(self._cap, b.encode(), hashlib.sha256).hexdigest()
            if not hmac.compare_digest(sig, good):
                raise PermissionError("bad signature")
            body = json.loads(base64.urlsafe_b64decode(b + "=" * (-len(b) % 4)))
        except PermissionError:
            raise
        except Exception:
            raise PermissionError("malformed capability code")
        if body["exp"] < time.time():
            raise PermissionError("capability code expired")
        if scope not in body["scopes"]:
            raise PermissionError(f"capability lacks scope '{scope}'")
        return body


# ---------------------------------------------------------------- passwords
def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    dk = hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=1)
    return salt.hex() + "$" + dk.hex()


def check_password(password: str, stored: str) -> bool:
    salt_hex, dk_hex = stored.split("$")
    dk = hashlib.scrypt(password.encode(), salt=bytes.fromhex(salt_hex), n=2**14, r=8, p=1)
    return hmac.compare_digest(dk.hex(), dk_hex)


# ---------------------------------------------------------------- layer 1: input firewall
SQLI_PATTERN = re.compile(
    r"(--|/\*|\*/|;|\bunion\b|\bselect\b|\binsert\b|\bupdate\b|\bdelete\b|\bdrop\b|\balter\b|"
    r"\bexec\b|\bsleep\b|\bwaitfor\b|\bpragma\b|\battach\b|\bor\b\s+['\"\d\w]+\s*=\s*['\"\d\w]+|['\"`])",
    re.IGNORECASE)
USERNAME_RE = re.compile(r"^[A-Za-z0-9_]{3,32}$")
EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}$")
PHONE_RE = re.compile(r"^\+?[0-9]{7,15}$")


class InputRejected(ValueError):
    pass


def looks_like_sqli(value: str) -> bool:
    return bool(SQLI_PATTERN.search(value))


def check_username(v):
    if not isinstance(v, str) or not USERNAME_RE.match(v):
        raise InputRejected("username must be 3-32 letters, digits or underscore")
    return v


def check_email(v):
    if not isinstance(v, str) or len(v) > 254 or not EMAIL_RE.match(v):
        raise InputRejected("invalid email")
    return v


def check_phone(v):
    if not isinstance(v, str) or not PHONE_RE.match(v):
        raise InputRejected("invalid phone")
    return v


def check_password_policy(v):
    if not isinstance(v, str) or not 8 <= len(v) <= 128:
        raise InputRejected("password must be 8-128 characters")
    return v
