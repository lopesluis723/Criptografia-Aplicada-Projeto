"""Signed epoch rosters.

A roster is the authoritative list of *active* members for an epoch.  It is
signed by the Federation Coordinator (Ed25519), chained to the previous
roster (prev_hash) and published in the broker log, where it is time-stamped
by the TSA like any other entry.  It determines, for that epoch:

* the ring of public keys an SLRS signature must use (authenticity /
  anonymity set);
* the recipients of every message (confidentiality: revoked members are
  simply not recipients);
* the RSA key of the epoch's blind admission tokens.

Every member sees the same roster, so the coordinator cannot give different
members different views (split-view / tagging attacks are detectable).
"""

from __future__ import annotations

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (Ed25519PrivateKey,
                                                               Ed25519PublicKey)

from ..crypto.ec import Point
from ..util import b64d, b64e, canon, sha256_hex

GENESIS = "0" * 64


def build(*, federation: str, epoch: int, issued_at: str, members: list[dict],
          token_key_pem: str, prev_hash: str, reason: str, revoked: list[str]) -> dict:
    ms = sorted(members, key=lambda m: m["member_id"])
    return {
        "type": "roster",
        "federation": federation,
        "epoch": epoch,
        "issued_at": issued_at,
        "prev_hash": prev_hash,
        "reason": reason,
        "members": [{"member_id": m["member_id"], "name": m["name"], "asn": m["asn"],
                     "sign_pk": m["sign_pk"], "enc_pk": m["enc_pk"], "cert_fp": m["cert_fp"]}
                    for m in ms],
        "revoked": sorted(revoked),
        "token_key": token_key_pem,
    }


def sign(roster: dict, sk: Ed25519PrivateKey) -> dict:
    r = dict(roster)
    r.pop("sig", None)
    r["sig"] = b64e(sk.sign(b"SIREN/roster/v1" + canon(r)))
    return r


def verify(roster: dict, pk: Ed25519PublicKey) -> bool:
    try:
        core = {k: v for k, v in roster.items() if k != "sig"}
        pk.verify(b64d(roster["sig"]), b"SIREN/roster/v1" + canon(core))
        return True
    except (InvalidSignature, KeyError, ValueError, TypeError):
        return False


def roster_hash(roster: dict) -> str:
    return sha256_hex(canon(roster))


def ring(roster: dict) -> list[Point]:
    return [Point.from_b64(m["sign_pk"]) for m in roster["members"]]


def ring_hash(roster: dict) -> str:
    return sha256_hex(b"".join(b64d(m["sign_pk"]) for m in roster["members"]))


def enc_keys(roster: dict) -> list[bytes]:
    return [b64d(m["enc_pk"]) for m in roster["members"]]


def index_of(roster: dict, member_id: str) -> int | None:
    for i, m in enumerate(roster["members"]):
        if m["member_id"] == member_id:
            return i
    return None


def member_by_sign_pk(roster: dict, sign_pk_b64: str) -> dict | None:
    for m in roster["members"]:
        if m["sign_pk"] == sign_pk_b64:
            return m
    return None


def is_active_fp(roster: dict, fp: str) -> dict | None:
    for m in roster["members"]:
        if m["cert_fp"] == fp:
            return m
    return None
