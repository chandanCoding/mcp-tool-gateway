"""Minimal, dependency-free JWT (HS256) encode/verify with scope checks."""
from __future__ import annotations
import base64
import hashlib
import hmac
import json
import time
from dataclasses import dataclass

from .errors import AuthError


def _b64e(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def _b64d(seg: str) -> bytes:
    return base64.urlsafe_b64decode(seg + "=" * (-len(seg) % 4))


def encode(payload: dict, secret: str) -> str:
    header = {"alg": "HS256", "typ": "JWT"}
    h = _b64e(json.dumps(header, separators=(",", ":")).encode())
    p = _b64e(json.dumps(payload, separators=(",", ":")).encode())
    sig = _b64e(hmac.new(secret.encode(), f"{h}.{p}".encode(), hashlib.sha256).digest())
    return f"{h}.{p}.{sig}"


@dataclass
class Principal:
    subject: str
    scopes: frozenset[str]

    def has(self, scope: str) -> bool:
        return scope in self.scopes or "*" in self.scopes


def verify(token: str, secret: str) -> Principal:
    try:
        h, p, sig = token.split(".")
    except ValueError as exc:
        raise AuthError("malformed token") from exc
    expected = _b64e(hmac.new(secret.encode(), f"{h}.{p}".encode(), hashlib.sha256).digest())
    if not hmac.compare_digest(sig, expected):
        raise AuthError("invalid signature")
    payload = json.loads(_b64d(p))
    if "exp" in payload and payload["exp"] < time.time():
        raise AuthError("token expired")
    return Principal(payload.get("sub", "anonymous"),
                     frozenset(payload.get("scopes", [])))
