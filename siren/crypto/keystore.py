"""Password-protected key store (scrypt KDF + AES-256-GCM).

Member secrets (ring signing key, X25519 decryption key, ...) are never
written to disk in clear: they are serialised as JSON and encrypted with a
key derived from the member's passphrase with scrypt (memory-hard, so an
attacker who steals the file cannot brute-force the passphrase cheaply).
"""

from __future__ import annotations

import json
import os
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from ..util import b64d, b64e, canon

_AAD = b"SIREN/keystore/v1"


def _derive(passphrase: str, salt: bytes, n: int, r: int, p: int) -> bytes:
    return Scrypt(salt=salt, length=32, n=n, r=r, p=p).derive(passphrase.encode("utf-8"))


def save(path: Path, secrets_obj: dict, passphrase: str, n: int | None = None) -> None:
    n = n or int(os.environ.get("SIREN_SCRYPT_N", 2 ** 15))
    r, p = 8, 1
    salt = os.urandom(16)
    nonce = os.urandom(12)
    key = _derive(passphrase, salt, n, r, p)
    ct = AESGCM(key).encrypt(nonce, canon(secrets_obj), _AAD)
    blob = {"kdf": "scrypt", "n": n, "r": r, "p": p, "salt": b64e(salt),
            "aead": "AES-256-GCM", "nonce": b64e(nonce), "ct": b64e(ct)}
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(blob, indent=1))
    os.chmod(tmp, 0o600)
    tmp.replace(path)


def load(path: Path, passphrase: str) -> dict:
    blob = json.loads(Path(path).read_text())
    key = _derive(passphrase, b64d(blob["salt"]), blob["n"], blob["r"], blob["p"])
    try:
        pt = AESGCM(key).decrypt(b64d(blob["nonce"]), b64d(blob["ct"]), _AAD)
    except InvalidTag as exc:
        raise ValueError("wrong passphrase or corrupted key store") from exc
    return json.loads(pt)
