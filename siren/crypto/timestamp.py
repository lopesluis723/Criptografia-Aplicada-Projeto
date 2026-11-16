"""Linked time-stamp tokens (RFC 3161 inspired, Haber-Stornetta linking).

A token binds a message imprint (SHA-256) to a generation time and a serial
number, and is signed by the TSA with Ed25519.  In addition every token
contains the hash of the *previous* token issued by the TSA, so the tokens
form a hash chain:

* the order of any two tokens is verifiable (serial + chain), which is what
  establishes "who reported first";
* the TSA cannot back-date or insert a token afterwards without breaking the
  chain that members and auditors already hold (tamper evidence even
  against a misbehaving TSA, beyond the honest-but-curious model);
* the TSA periodically issues *beacon* tokens.  Members embed the latest
  beacon inside every signed message: the beacon proves the message was
  created *after* the beacon time (lower bound) while the broker's token
  proves it existed *before* its own time (upper bound).  Messages whose
  window exceeds the freshness limit are rejected - this kills replays and
  pre-computed messages.

The TSA only ever sees hashes; it never sees content or member identities
(time-stamps are requested by the broker, not by members).
"""

from __future__ import annotations

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (Ed25519PrivateKey,
                                                               Ed25519PublicKey)

from ..util import b64d, b64e, canon, sha256_hex

GENESIS = "0" * 64


def _core(tok: dict) -> dict:
    return {k: v for k, v in tok.items() if k != "sig"}


def make_token(sk: Ed25519PrivateKey, *, serial: int, gen_time: str, imprint: str,
               prev: str, kind: str, tsa_id: str, policy: str = "siren-tsa-policy-1") -> dict:
    if kind not in ("stamp", "beacon"):
        raise ValueError("bad token kind")
    tok = {
        "v": 1,
        "tsa": tsa_id,
        "policy": policy,
        "serial": serial,
        "gen_time": gen_time,
        "hash_alg": "sha256",
        "imprint": imprint,
        "prev": prev,
        "kind": kind,
    }
    tok["sig"] = b64e(sk.sign(b"SIREN/tst/v1" + canon(tok)))
    return tok


def token_hash(tok: dict) -> str:
    return sha256_hex(canon(tok))


def verify_token(tok: dict, tsa_pub: Ed25519PublicKey, imprint: str | None = None) -> bool:
    try:
        if imprint is not None and tok.get("imprint") != imprint:
            return False
        tsa_pub.verify(b64d(tok["sig"]), b"SIREN/tst/v1" + canon(_core(tok)))
        return True
    except (InvalidSignature, KeyError, ValueError, TypeError):
        return False


def verify_chain(tokens: list[dict], tsa_pub: Ed25519PublicKey,
                 start_prev: str = GENESIS, start_serial: int = 1) -> tuple[bool, str]:
    """Verify a contiguous run of TSA tokens."""
    prev, serial = start_prev, start_serial
    for tok in tokens:
        if tok.get("serial") != serial:
            return False, f"serial gap at {serial} (got {tok.get('serial')})"
        if tok.get("prev") != prev:
            return False, f"broken link at serial {serial}"
        if not verify_token(tok, tsa_pub):
            return False, f"bad signature at serial {serial}"
        prev = token_hash(tok)
        serial += 1
    return True, "ok"


def beacon_imprint(serial: int, gen_time: str) -> str:
    return sha256_hex(b"SIREN/beacon/v1" + str(serial).encode() + gen_time.encode())


def load_ed25519_public(raw_b64: str) -> Ed25519PublicKey:
    return Ed25519PublicKey.from_public_bytes(b64d(raw_b64))
