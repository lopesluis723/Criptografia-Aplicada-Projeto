"""Enrollment records: the non-repudiable binding member <-> keys.

At enrollment the member signs (Schnorr, with its ring secret x) the core
record {federation, member_id, name, asn, sign_pk, enc_pk}.  This is at the
same time a *proof of possession* of x (nobody can register a key it does
not own, so nobody can be framed with a key it never had) and an explicit,
signed acknowledgement that "sign_pk is my key".  The coordinator then
countersigns the record together with the TLS certificate fingerprint it
issued.  When the Arbiter opens a disputed report to sign_pk, this record is
what makes the attribution undeniable.
"""

from __future__ import annotations

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (Ed25519PrivateKey,
                                                               Ed25519PublicKey)

from ..crypto import zkp
from ..crypto.ec import GroupError, Point
from ..util import b64d, b64e, canon

_MEMBER_DOMAIN = b"SIREN/enroll/v1"
_FC_DOMAIN = b"SIREN/record/v1"


def core(federation: str, member_id: str, name: str, asn: int, sign_pk: str, enc_pk: str) -> dict:
    return {"federation": federation, "member_id": member_id, "name": name, "asn": asn,
            "sign_pk": sign_pk, "enc_pk": enc_pk}


def member_sign(core_obj: dict, x: int) -> dict:
    return zkp.schnorr_sign(x, _MEMBER_DOMAIN + canon(core_obj))


def member_verify(core_obj: dict, sig: dict) -> bool:
    try:
        return zkp.schnorr_verify(Point.from_b64(core_obj["sign_pk"]),
                                  _MEMBER_DOMAIN + canon(core_obj), sig)
    except (GroupError, KeyError):
        return False


def countersign(core_obj: dict, member_sig: dict, cert_fp: str, enrolled_at: str,
                sk: Ed25519PrivateKey) -> dict:
    rec = {"core": core_obj, "member_sig": member_sig, "cert_fp": cert_fp,
           "enrolled_at": enrolled_at}
    rec["fc_sig"] = b64e(sk.sign(_FC_DOMAIN + canon(rec)))
    return rec


def verify(rec: dict, fc_pk: Ed25519PublicKey) -> bool:
    try:
        body = {k: rec[k] for k in ("core", "member_sig", "cert_fp", "enrolled_at")}
        fc_pk.verify(b64d(rec["fc_sig"]), _FC_DOMAIN + canon(body))
    except (InvalidSignature, KeyError, ValueError, TypeError):
        return False
    return member_verify(rec["core"], rec["member_sig"])
