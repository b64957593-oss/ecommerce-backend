"""Password hashing, signed tokens and a rate limiter."""

import base64
import hashlib
import hmac
import json
import os
import threading
import time

SCRYPT = {"n": 16384, "r": 8, "p": 1, "dklen": 64}


def hash_password(password):
    salt = os.urandom(16)
    digest = hashlib.scrypt(password.encode(), salt=salt, **SCRYPT)
    return f"scrypt${base64.b64encode(salt).decode()}${base64.b64encode(digest).decode()}"


def verify_password(password, stored):
    try:
        scheme, salt, digest = stored.split("$")
        if scheme != "scrypt":
            return False
        expected = base64.b64decode(digest)
        actual = hashlib.scrypt(password.encode(), salt=base64.b64decode(salt), **SCRYPT)
    except ValueError:
        return False
    return hmac.compare_digest(expected, actual)


def _b64url(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _unb64url(text):
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


class TokenService:
    """Compact signed tokens (JWT-shaped, HS256). Stateless: checking one needs only the secret."""

    HEADER = _b64url(b'{"alg":"HS256","typ":"JWT"}')

    def __init__(self, secret, ttl_seconds=7 * 24 * 3600):
        self._secret = secret.encode()
        self._ttl = ttl_seconds

    def _sign(self, data):
        return _b64url(hmac.new(self._secret, data.encode(), hashlib.sha256).digest())

    def issue(self, user):
        now = int(time.time())
        claims = {"sub": user["id"], "role": user["role"], "iat": now, "exp": now + self._ttl}
        body = f"{self.HEADER}.{_b64url(json.dumps(claims).encode())}"
        return f"{body}.{self._sign(body)}"

    def verify(self, token):
        """The token's claims, or None if it is malformed, forged or expired."""
        body, _, signature = token.rpartition(".")
        if not hmac.compare_digest(self._sign(body).encode(), signature.encode()):
            return None
        try:
            claims = json.loads(_unb64url(body.split(".")[1]))
            return claims if claims["exp"] >= time.time() else None
        except (ValueError, KeyError, IndexError, TypeError):
            return None


class RateLimiter:
    """Fixed-window limiter, kept in memory, keyed by e.g. IP address."""

    def __init__(self, limit, window_seconds):
        self._limit = limit
        self._window = window_seconds
        self._hits = {}
        self._lock = threading.Lock()

    def allow(self, key):
        now = time.monotonic()
        with self._lock:
            start, count = self._hits.get(key, (None, 0))
            if start is None or now - start >= self._window:
                self._hits[key] = (now, 1)
                if len(self._hits) > 10_000:
                    self._hits = {k: v for k, v in self._hits.items() if now - v[0] < self._window}
                return True
            self._hits[key] = (start, count + 1)
            return count < self._limit
