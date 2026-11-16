"""Zero-knowledge proofs over the edwards25519 prime-order subgroup.

* Schnorr signatures / proofs of possession (PoP) of a member's ring key.
  Used at enrollment so that nobody can register a public key whose secret
  it does not know (prevents rogue-key and framing attacks), and to make the
  member *sign* its enrollment record (non-repudiable key binding).

* Chaum-Pedersen proof of discrete-log equality (DLEQ).  The Arbiter uses it
  to prove, publicly and without revealing its secret key y, that
      E2 - P = y * E1   and   Y = y * B,
  i.e. that the escrow contained in a disputed report really decrypts to the
  member key P it announces.
"""

from __future__ import annotations

from .ec import (B, GroupError, Point, base_mul, hash_to_scalar, random_scalar,
                 scalar_from_b64, scalar_to_b64, L)

_SCHNORR = "SIREN/schnorr/v1"
_DLEQ = "SIREN/dleq/v1"


def schnorr_sign(x: int, msg: bytes) -> dict:
    pub = base_mul(x)
    while True:
        k = random_scalar()
        R = base_mul(k)
        c = hash_to_scalar(_SCHNORR, pub.b, R.b, msg)
        s = (k + c * x) % L
        if c and s:
            return {"R": R.to_b64(), "s": scalar_to_b64(s)}


def schnorr_verify(pub: Point, msg: bytes, sig: dict) -> bool:
    try:
        R = Point.from_b64(sig["R"])
        s = scalar_from_b64(sig["s"])
        c = hash_to_scalar(_SCHNORR, pub.b, R.b, msg)
        return base_mul(s) == R + pub * c
    except (GroupError, KeyError, TypeError, ValueError):
        return False


def dleq_prove(x: int, g1: Point, h1: Point, g2: Point, h2: Point, context: bytes) -> dict:
    """Prove log_{g1} h1 == log_{g2} h2 (== x)."""
    while True:
        k = random_scalar()
        a1, a2 = g1 * k, g2 * k
        c = hash_to_scalar(_DLEQ, g1.b, h1.b, g2.b, h2.b, a1.b, a2.b, context)
        z = (k + c * x) % L
        if c and z:
            return {"c": scalar_to_b64(c), "z": scalar_to_b64(z)}


def dleq_verify(g1: Point, h1: Point, g2: Point, h2: Point, context: bytes, proof: dict) -> bool:
    try:
        c = scalar_from_b64(proof["c"])
        z = scalar_from_b64(proof["z"])
        a1 = g1 * z - h1 * c
        a2 = g2 * z - h2 * c
        return c == hash_to_scalar(_DLEQ, g1.b, h1.b, g2.b, h2.b, a1.b, a2.b, context)
    except (GroupError, KeyError, TypeError, ValueError):
        return False


__all__ = ["schnorr_sign", "schnorr_verify", "dleq_prove", "dleq_verify", "B"]
