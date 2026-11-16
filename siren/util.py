"""Small helpers shared by every component: canonical JSON, encodings,
domain-separated hashing and ISO 8601 time handling."""

from __future__ import annotations

import base64
import datetime as _dt
import hashlib
import json
import struct
from typing import Any


# --------------------------------------------------------------------------
# Canonical JSON
# --------------------------------------------------------------------------

def canon(obj: Any) -> bytes:
    """Deterministic JSON encoding used for everything that is hashed or
    signed (sorted keys, no whitespace, UTF-8)."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode("utf-8")


def loads(data: bytes | str) -> Any:
    return json.loads(data)


# --------------------------------------------------------------------------
# Encodings
# --------------------------------------------------------------------------

def b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def b64d(text: str) -> bytes:
    if not isinstance(text, str):
        raise ValueError("expected base64 string")
    return base64.b64decode(text.encode("ascii"), validate=True)


# --------------------------------------------------------------------------
# Hashing
# --------------------------------------------------------------------------

def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def hash_parts(domain: str, *parts: bytes, alg: str = "sha512") -> bytes:
    """Hash of a domain separation tag and a list of byte strings.

    Every part is length-prefixed so that different splits of the same
    concatenation never collide (no ambiguity attacks)."""
    h = hashlib.new(alg)
    d = domain.encode("utf-8")
    h.update(struct.pack(">I", len(d)))
    h.update(d)
    for p in parts:
        if not isinstance(p, (bytes, bytearray)):
            raise TypeError("hash_parts expects bytes")
        h.update(struct.pack(">I", len(p)))
        h.update(p)
    return h.digest()


def obj_hash(obj: Any) -> str:
    """SHA-256 (hex) of the canonical encoding of a JSON object."""
    return sha256_hex(canon(obj))


# --------------------------------------------------------------------------
# Time (ISO 8601, UTC, "Z" suffix)
# --------------------------------------------------------------------------

def utc_now() -> _dt.datetime:
    return _dt.datetime.now(_dt.timezone.utc)


def iso(t: _dt.datetime, micro: bool = True) -> str:
    t = t.astimezone(_dt.timezone.utc)
    if micro:
        return t.strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    return t.strftime("%Y-%m-%dT%H:%M:%SZ")


def now_iso(micro: bool = True) -> str:
    return iso(utc_now(), micro)


def parse_iso(text: str) -> _dt.datetime:
    """Parse an ISO 8601 UTC timestamp that ends in 'Z'."""
    if not isinstance(text, str) or not text.endswith("Z"):
        raise ValueError(f"timestamp must be ISO 8601 UTC ending in 'Z': {text!r}")
    body = text[:-1]
    for fmt in ("%Y-%m-%dT%H:%M:%S.%f", "%Y-%m-%dT%H:%M:%S"):
        try:
            return _dt.datetime.strptime(body, fmt).replace(tzinfo=_dt.timezone.utc)
        except ValueError:
            continue
    raise ValueError(f"invalid ISO 8601 timestamp: {text!r}")


def seconds_between(a: str, b: str) -> float:
    """b - a in seconds, both ISO strings."""
    return (parse_iso(b) - parse_iso(a)).total_seconds()
