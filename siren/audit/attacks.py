"""Malicious message builders used by the audit.

These functions deliberately bypass the honest client to produce the
messages an attacker (outsider, malicious member, revoked member,
compromised infrastructure) could produce.  The audit then checks that the
broker and/or every honest member reject them, with the right reason.
"""

from __future__ import annotations

import copy
import json
import os
import uuid

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from ..crypto import hybrid, ringsig, timestamp
from ..crypto.ec import keypair
from ..net.http import ApiError
from ..protocol import messages as M
from ..protocol import roster as R
from ..util import b64d, b64e, canon, sha256


def envelope(roster: dict, inner: dict, token, key: bytes | None = None, max_content: int = 4096) -> dict:
    epoch, n = roster["epoch"], len(roster["members"])
    pt = M.pad(canon(inner), M.inner_bucket(n, max_content))
    enc, _ = hybrid.seal_multi(pt, R.enc_keys(roster), M.header_aad(epoch), key=key)
    return {"v": 1, "epoch": epoch, "token": token, "enc": enc}


def outsider_report(fed, roster: dict, beacon: dict, report: dict, token, escrow_pk) -> dict:
    """An outsider (key not in the roster) signs with a ring that includes
    its own key: the ring cannot match the roster."""
    x, P = keypair()
    ring = R.ring(roster) + [P]
    rh = R.ring_hash(roster)  # lies about the ring
    k = hybrid.new_content_key()
    kc = b64e(hybrid.key_commitment(k))
    msg = M.signing_message("report", roster["epoch"], rh, beacon, kc, report)
    sig = ringsig.sign(msg, ring, len(ring) - 1, x, M.corroboration_scope(fed, report["report_id"]),
                       escrow_pk=escrow_pk)
    inner = {"type": "report", "epoch": roster["epoch"], "ring": rh, "beacon": beacon, "kc": kc,
             "content": report, "sig": sig.to_dict()}
    return envelope(roster, inner, token, key=k)


def reseal_with_same_key(roster: dict, inner_plain: bytes, key: bytes, token) -> dict:
    """Replay: re-wrap an existing inner plaintext under the same content key
    (fresh ephemeral key and wraps, new token) - what a malicious member who
    received the original could do."""
    epoch = roster["epoch"]
    enc, _ = hybrid.seal_multi(inner_plain, R.enc_keys(roster), M.header_aad(epoch), key=key)
    return {"v": 1, "epoch": epoch, "token": token, "enc": enc}


def tampered_content(roster: dict, inner_plain: bytes, token, field: str = "severity",
                     value: str = "critical") -> dict:
    """Malicious member changes the content of someone else's report and
    re-encrypts it, keeping the original ring signature."""
    inner = json.loads(inner_plain)
    inner["content"][field] = value
    k = hybrid.new_content_key()
    inner["kc"] = b64e(hybrid.key_commitment(k))
    inner["content"]["report_id"] = str(uuid.uuid4())  # avoid the duplicate-id rule
    return envelope(roster, inner, token, key=k)


def partition_envelope(roster: dict, inner_plain: bytes, token, key: bytes) -> tuple[dict, list[int]]:
    """'Invisible salamander' style attack: half of the recipients get the
    real key, the other half a different key.  With key commitment the
    second half must reject the message (instead of reading something else)."""
    epoch = roster["epoch"]
    aad = M.header_aad(epoch)
    other = os.urandom(32)
    kc = hybrid.key_commitment(key)
    eph = X25519PrivateKey.generate()
    e_pub = eph.public_key().public_bytes_raw()
    wraps, wrong = [], []
    for j, pk in enumerate(R.enc_keys(roster)):
        kk = key if j % 2 == 0 else other
        if kk is other:
            wrong.append(j)
        shared = eph.exchange(X25519PublicKey.from_public_bytes(pk))
        kek = hybrid._kdf(shared, e_pub + pk, b"SIREN/wrap/v1" + sha256(aad))
        wraps.append(b64e(AESGCM(kek).encrypt(b"\x00" * 12, kk, kc + j.to_bytes(4, "big"))))
    nonce = os.urandom(12)
    ct = AESGCM(key).encrypt(nonce, inner_plain, b"SIREN/content/v1" + kc + aad)
    enc = {"eph": b64e(e_pub), "wraps": wraps, "nonce": b64e(nonce), "ct": b64e(ct), "kc": b64e(kc)}
    return {"v": 1, "epoch": epoch, "token": token, "enc": enc}, wrong


def submit_direct(fed, env: dict) -> tuple[int, str]:
    """POST an envelope straight to the broker (to read its verdict)."""
    try:
        r = fed.public.post(fed.bundle.url("broker") + "/submit", raw=canon(env))
        return 200, f"accepted at seq {r['seq']}"
    except ApiError as exc:
        return exc.status, exc.message


def restamp(fed, entry: dict) -> dict:
    """Simulate a fully compromised broker+TSA: re-sign the token of a
    modified entry with the TSA private key (test-harness privilege)."""
    sk = serialization.load_pem_private_key((fed.home / "tsa" / "sign.key").read_bytes(), None)
    e = copy.deepcopy(entry)
    tok = dict(e["tst"])
    tok["imprint"] = M.entry_imprint(e["seq"], e["kind"], e["body"])
    tok.pop("sig")
    e["tst"] = timestamp.make_token(sk, serial=tok["serial"], gen_time=tok["gen_time"],
                                    imprint=tok["imprint"], prev=tok["prev"], kind=tok["kind"],
                                    tsa_id=tok["tsa"])
    return e


def flip_ct_byte(entry: dict) -> dict:
    e = copy.deepcopy(entry)
    ct = bytearray(b64d(e["body"]["enc"]["ct"]))
    ct[len(ct) // 2] ^= 0x01
    e["body"]["enc"]["ct"] = b64e(bytes(ct))
    return e
