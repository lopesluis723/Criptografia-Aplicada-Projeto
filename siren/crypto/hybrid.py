"""Hybrid public-key encryption.

1. ``seal_multi`` / ``open_multi`` - multi-recipient, key-committing hybrid
   encryption used for every report, corroboration and Arbiter notice.

   * a fresh 256-bit content key K encrypts the payload with AES-256-GCM;
   * K is wrapped for *each active member of the epoch* with an X25519 KEM
     (one ephemeral key, per-recipient HKDF-SHA256 key encryption key bound
     to the ephemeral key, the recipient key, the recipient index and the
     header) - an "mKEM" in the style of HPKE base mode;
   * ``kc = SHA-256("SIREN/kc/v1" || K)`` is a *key commitment*: AES-GCM is
     not key-committing, so without kc a malicious sender could wrap two
     different keys that decrypt the same ciphertext into two different
     reports for two different members ("invisible salamanders" /
     partitioning).  Every recipient checks kc, so all members that accept a
     message read exactly the same plaintext, and the Arbiter can later prove
     which plaintext the author signed.

   The infrastructure never receives K, so neither the broker, the mixes nor
   the coordinator can read the content; revoked members are simply not in
   the recipient list of new messages.

2. ``seal_to`` / ``open_from`` - single-recipient ECIES (X25519 + HKDF +
   AES-GCM), used for onion layers of the mix network and for disputes sent
   to the Arbiter.
"""

from __future__ import annotations

import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.x25519 import (X25519PrivateKey,
                                                              X25519PublicKey)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from ..util import b64d, b64e, sha256

_ZERO_NONCE = b"\x00" * 12


class DecryptionError(Exception):
    pass


def x25519_keypair() -> tuple[bytes, bytes]:
    sk = X25519PrivateKey.generate()
    return sk.private_bytes_raw(), sk.public_key().public_bytes_raw()


def x25519_public(sk_raw: bytes) -> bytes:
    return X25519PrivateKey.from_private_bytes(sk_raw).public_key().public_bytes_raw()


def _kdf(shared: bytes, salt: bytes, info: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=salt, info=info).derive(shared)


def key_commitment(k: bytes) -> bytes:
    return sha256(b"SIREN/kc/v1" + k)


# --------------------------------------------------------------------------
# Multi-recipient encryption
# --------------------------------------------------------------------------

def new_content_key() -> bytes:
    return os.urandom(32)


def seal_multi(plaintext: bytes, recipients: list[bytes], aad: bytes,
               key: bytes | None = None) -> tuple[dict, bytes]:
    """Encrypt ``plaintext`` for every X25519 public key in ``recipients``.

    ``key`` may be supplied when the sender needs the key commitment before
    building the plaintext (the inner signature covers kc).
    Returns (envelope dict, content key K)."""
    k = key if key is not None else new_content_key()
    if len(k) != 32:
        raise ValueError("content key must be 32 bytes")
    kc = key_commitment(k)
    eph = X25519PrivateKey.generate()
    e_pub = eph.public_key().public_bytes_raw()
    wraps = []
    for j, pk in enumerate(recipients):
        shared = eph.exchange(X25519PublicKey.from_public_bytes(pk))
        kek = _kdf(shared, e_pub + pk, b"SIREN/wrap/v1" + sha256(aad))
        wraps.append(b64e(AESGCM(kek).encrypt(_ZERO_NONCE, k, kc + j.to_bytes(4, "big"))))
    nonce = os.urandom(12)
    ct = AESGCM(k).encrypt(nonce, plaintext, b"SIREN/content/v1" + kc + aad)
    env = {"eph": b64e(e_pub), "wraps": wraps, "nonce": b64e(nonce),
           "ct": b64e(ct), "kc": b64e(kc)}
    return env, k


def unwrap_key(env: dict, index: int, sk_raw: bytes, aad: bytes) -> bytes:
    """Recover the content key K from our wrap (``index`` = our position in
    the roster).  Raises DecryptionError if we are not a recipient."""
    try:
        sk = X25519PrivateKey.from_private_bytes(sk_raw)
        pk = sk.public_key().public_bytes_raw()
        e_pub = b64d(env["eph"])
        kc = b64d(env["kc"])
        if not 0 <= index < len(env["wraps"]):
            raise DecryptionError("no wrap for this recipient")
        shared = sk.exchange(X25519PublicKey.from_public_bytes(e_pub))
        kek = _kdf(shared, e_pub + pk, b"SIREN/wrap/v1" + sha256(aad))
        k = AESGCM(kek).decrypt(_ZERO_NONCE, b64d(env["wraps"][index]),
                                kc + index.to_bytes(4, "big"))
    except (InvalidTag, ValueError, KeyError) as exc:
        raise DecryptionError("cannot unwrap content key") from exc
    if key_commitment(k) != kc:
        raise DecryptionError("key commitment mismatch")
    return k


def open_with_key(env: dict, k: bytes, aad: bytes) -> bytes:
    try:
        kc = b64d(env["kc"])
        if key_commitment(k) != kc:
            raise DecryptionError("key commitment mismatch")
        return AESGCM(k).decrypt(b64d(env["nonce"]), b64d(env["ct"]),
                                 b"SIREN/content/v1" + kc + aad)
    except (InvalidTag, ValueError, KeyError) as exc:
        raise DecryptionError("authenticated decryption failed") from exc


def open_multi(env: dict, index: int, sk_raw: bytes, aad: bytes) -> tuple[bytes, bytes]:
    k = unwrap_key(env, index, sk_raw, aad)
    return open_with_key(env, k, aad), k


# --------------------------------------------------------------------------
# Single-recipient ECIES (binary format: eph_pub(32) || AES-GCM ciphertext)
# --------------------------------------------------------------------------

def seal_to(pk: bytes, plaintext: bytes, info: bytes, aad: bytes = b"") -> bytes:
    eph = X25519PrivateKey.generate()
    e_pub = eph.public_key().public_bytes_raw()
    shared = eph.exchange(X25519PublicKey.from_public_bytes(pk))
    key = _kdf(shared, e_pub + pk, info)
    return e_pub + AESGCM(key).encrypt(_ZERO_NONCE, plaintext, e_pub + pk + aad)


def open_from(sk_raw: bytes, blob: bytes, info: bytes, aad: bytes = b"") -> bytes:
    try:
        sk = X25519PrivateKey.from_private_bytes(sk_raw)
        pk = sk.public_key().public_bytes_raw()
        e_pub, ct = blob[:32], blob[32:]
        shared = sk.exchange(X25519PublicKey.from_public_bytes(e_pub))
        key = _kdf(shared, e_pub + pk, info)
        return AESGCM(key).decrypt(_ZERO_NONCE, ct, e_pub + pk + aad)
    except (InvalidTag, ValueError) as exc:
        raise DecryptionError("ECIES decryption failed") from exc


ECIES_OVERHEAD = 32 + 16
