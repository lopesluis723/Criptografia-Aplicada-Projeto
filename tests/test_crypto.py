"""Unit tests for the cryptographic primitives (positive and negative)."""

import os

import pytest

from siren.crypto import blindrsa, hybrid, ringsig, timestamp, zkp
from siren.crypto.ec import (B, GroupError, L, Point, base_mul, hash_to_point, keypair,
                             random_scalar, scalar_from_b64, scalar_to_b64)


# ---------------------------------------------------------------- group ----

def test_group_basics():
    a, b = random_scalar(), random_scalar()
    assert base_mul(a) + base_mul(b) == base_mul((a + b) % L)
    assert B * a == base_mul(a)
    assert (B * a) * b == (B * b) * a
    assert base_mul(a) - base_mul(a + 1) == base_mul(L - 1)


def test_hash_to_point_is_in_subgroup_and_deterministic():
    h1 = hash_to_point("test", b"scope")
    h2 = hash_to_point("test", b"scope")
    h3 = hash_to_point("test", b"other")
    assert h1 == h2 and h1 != h3
    Point(h1.b)  # re-validation: canonical, main subgroup, not small order
    with pytest.raises(GroupError):
        h1 * L  # L * H = identity  <=>  H lies in the prime-order subgroup


def test_invalid_points_rejected():
    small_order = bytes.fromhex("0000000000000000000000000000000000000000000000000000000000000000")
    with pytest.raises(GroupError):
        Point(small_order)
    with pytest.raises(GroupError):
        Point(b"\x01" + b"\x00" * 31)  # identity
    with pytest.raises(GroupError):
        Point(os.urandom(31))


def test_scalar_encoding_canonical():
    k = random_scalar()
    assert scalar_from_b64(scalar_to_b64(k)) == k
    from siren.util import b64e
    with pytest.raises(GroupError):
        scalar_from_b64(b64e(L.to_bytes(32, "little")))


# ------------------------------------------------------ ring signatures ----

def _ring(n):
    keys = [keypair() for _ in range(n)]
    return [x for x, _ in keys], [p for _, p in keys]


@pytest.mark.parametrize("n", [1, 2, 5])
def test_slrs_all_positions(n):
    xs, ring = _ring(n)
    y, Y = keypair()
    for i in range(n):
        sig = ringsig.sign(b"msg", ring, i, xs[i], b"scope", escrow_pk=Y)
        assert ringsig.verify(b"msg", ring, b"scope", sig, escrow_pk=Y)
        # escrow opens to the real signer
        assert ringsig.open_escrow(sig, y) == ring[i]
        # serialisation round trip
        sig2 = ringsig.SLRSignature.from_dict(sig.to_dict())
        assert ringsig.verify(b"msg", ring, b"scope", sig2, escrow_pk=Y)


def test_slrs_rejects_tampering():
    xs, ring = _ring(4)
    _, Y = keypair()
    sig = ringsig.sign(b"msg", ring, 2, xs[2], b"scope", escrow_pk=Y)
    assert not ringsig.verify(b"msg2", ring, b"scope", sig, escrow_pk=Y)       # message
    assert not ringsig.verify(b"msg", ring, b"scope2", sig, escrow_pk=Y)       # scope
    assert not ringsig.verify(b"msg", ring[::-1], b"scope", sig, escrow_pk=Y)  # ring order
    assert not ringsig.verify(b"msg", ring[:3], b"scope", sig, escrow_pk=Y)    # smaller ring
    assert not ringsig.verify(b"msg", ring, b"scope", sig)                     # escrow dropped
    _, Y2 = keypair()
    assert not ringsig.verify(b"msg", ring, b"scope", sig, escrow_pk=Y2)       # other arbiter
    d = sig.to_dict()
    d["tag"] = base_mul(random_scalar()).to_b64()                               # tag swapped
    assert not ringsig.verify(b"msg", ring, b"scope", ringsig.SLRSignature.from_dict(d), escrow_pk=Y)
    d = sig.to_dict()
    d["escrow"]["e2"] = ring[0].to_b64()                                        # escrow swapped
    assert not ringsig.verify(b"msg", ring, b"scope", ringsig.SLRSignature.from_dict(d), escrow_pk=Y)


def test_slrs_non_member_cannot_sign():
    xs, ring = _ring(3)
    outsider, P = keypair()
    with pytest.raises(ValueError):
        ringsig.sign(b"m", ring, 0, outsider, b"s")
    # signing with a ring that contains the outsider is not accepted for the real ring
    sig = ringsig.sign(b"m", ring[:2] + [P], 2, outsider, b"s")
    assert not ringsig.verify(b"m", ring, b"s", sig)


def test_slrs_framing_attempt_fails():
    """A member tries to escrow another member's key -> invalid signature."""
    xs, ring = _ring(4)
    _, Y = keypair()
    sig = ringsig.sign(b"m", ring, 1, xs[1], b"s", escrow_pk=Y, _escrow_override=ring[3])
    assert not ringsig.verify(b"m", ring, b"s", sig, escrow_pk=Y)


def test_slrs_linkability_per_scope():
    xs, ring = _ring(3)
    a1 = ringsig.sign(b"m1", ring, 0, xs[0], b"report-1")
    a2 = ringsig.sign(b"m2", ring, 0, xs[0], b"report-1")
    a3 = ringsig.sign(b"m3", ring, 0, xs[0], b"report-2")
    b1 = ringsig.sign(b"m4", ring, 1, xs[1], b"report-1")
    assert ringsig.linked(a1, a2)          # same member, same scope -> linked
    assert not ringsig.linked(a1, a3)      # same member, other scope -> unlinkable
    assert not ringsig.linked(a1, b1)      # other member, same scope
    assert a1.tag == ringsig.tag_for(xs[0], b"report-1")


def test_slrs_signatures_do_not_contain_signer_key():
    xs, ring = _ring(5)
    _, Y = keypair()
    sig = ringsig.sign(b"m", ring, 3, xs[3], b"s", escrow_pk=Y)
    blob = str(sig.to_dict())
    for p in ring:
        assert p.to_b64() not in blob


# ------------------------------------------------------------------ zkp ----

def test_schnorr():
    x, P = keypair()
    sig = zkp.schnorr_sign(x, b"hello")
    assert zkp.schnorr_verify(P, b"hello", sig)
    assert not zkp.schnorr_verify(P, b"hullo", sig)
    _, P2 = keypair()
    assert not zkp.schnorr_verify(P2, b"hello", sig)


def test_dleq():
    y, Y = keypair()
    E1 = base_mul(random_scalar())
    D = E1 * y
    proof = zkp.dleq_prove(y, B, Y, E1, D, b"ctx")
    assert zkp.dleq_verify(B, Y, E1, D, b"ctx", proof)
    assert not zkp.dleq_verify(B, Y, E1, D + B, b"ctx", proof)
    assert not zkp.dleq_verify(B, Y, E1, D, b"other", proof)


# --------------------------------------------------------------- hybrid ----

def test_multi_recipient_encryption():
    keys = [hybrid.x25519_keypair() for _ in range(4)]
    pubs = [pk for _, pk in keys]
    env, k = hybrid.seal_multi(b"secret report", pubs, b"hdr")
    for i, (sk, _) in enumerate(keys):
        pt, k2 = hybrid.open_multi(env, i, sk, b"hdr")
        assert pt == b"secret report" and k2 == k
    # wrong index / wrong header / outsider
    with pytest.raises(hybrid.DecryptionError):
        hybrid.open_multi(env, 1, keys[0][0], b"hdr")
    with pytest.raises(hybrid.DecryptionError):
        hybrid.open_multi(env, 0, keys[0][0], b"other-hdr")
    outsider, _ = hybrid.x25519_keypair()
    for i in range(4):
        with pytest.raises(hybrid.DecryptionError):
            hybrid.open_multi(env, i, outsider, b"hdr")
    # key commitment: a different key never opens the envelope
    with pytest.raises(hybrid.DecryptionError):
        hybrid.open_with_key(env, os.urandom(32), b"hdr")
    assert hybrid.open_with_key(env, k, b"hdr") == b"secret report"


def test_multi_recipient_tamper_detected():
    sk, pk = hybrid.x25519_keypair()
    env, _ = hybrid.seal_multi(b"x" * 100, [pk], b"h")
    from siren.util import b64d, b64e
    ct = bytearray(b64d(env["ct"]))
    ct[10] ^= 1
    env["ct"] = b64e(bytes(ct))
    with pytest.raises(hybrid.DecryptionError):
        hybrid.open_multi(env, 0, sk, b"h")


def test_ecies():
    sk, pk = hybrid.x25519_keypair()
    blob = hybrid.seal_to(pk, b"layer", b"info", b"aad")
    assert hybrid.open_from(sk, blob, b"info", b"aad") == b"layer"
    with pytest.raises(hybrid.DecryptionError):
        hybrid.open_from(sk, blob, b"info2", b"aad")


# ------------------------------------------------------------ blind RSA ----

def test_blind_rsa_roundtrip_and_unlinkability():
    key = blindrsa.generate_key(2048)
    pub = key.public_key()
    msg = blindrsa.prepare(b"token-nonce")
    blinded, inv = blindrsa.blind(pub, msg)
    bsig = blindrsa.blind_sign(key, blinded)
    sig = blindrsa.finalize(pub, msg, bsig, inv)
    # the final signature is a standard RSASSA-PSS signature
    assert blindrsa.verify(pub, msg, sig)
    assert not blindrsa.verify(pub, msg + b"x", sig)
    # what the signer saw (blinded, bsig) shares nothing with (msg, sig)
    assert blinded != sig and bsig != sig and msg not in blinded


def test_blind_rsa_other_key_rejected():
    k1, k2 = blindrsa.generate_key(2048), blindrsa.generate_key(2048)
    msg = blindrsa.prepare(b"n")
    blinded, inv = blindrsa.blind(k1.public_key(), msg)
    sig = blindrsa.finalize(k1.public_key(), msg, blindrsa.blind_sign(k1, blinded), inv)
    assert not blindrsa.verify(k2.public_key(), msg, sig)


# ------------------------------------------------------------ timestamps ---

def test_timestamp_chain():
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    sk = Ed25519PrivateKey.generate()
    toks, prev = [], timestamp.GENESIS
    for i in range(1, 6):
        t = timestamp.make_token(sk, serial=i, gen_time=f"2026-01-01T00:00:0{i}.000000Z",
                                 imprint="ab" * 32, prev=prev, kind="stamp", tsa_id="tsa")
        toks.append(t)
        prev = timestamp.token_hash(t)
    ok, _ = timestamp.verify_chain(toks, sk.public_key())
    assert ok
    forged = dict(toks[2], gen_time="2025-01-01T00:00:00.000000Z")
    ok, why = timestamp.verify_chain(toks[:2] + [forged] + toks[3:], sk.public_key())
    assert not ok
    ok, why = timestamp.verify_chain(toks[:2] + toks[3:], sk.public_key())
    assert not ok and "gap" in why
