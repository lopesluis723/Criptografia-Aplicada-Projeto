"""RSA blind signatures - RFC 9474, variant RSABSSA-SHA384-PSS-Randomized.

Used for *anonymous admission tokens* (Privacy Pass style): at the start of
each epoch the Federation Coordinator blindly signs a quota of random token
nonces for every active member (authenticated with mTLS).  A member spends
one token per submission to the broker.  Because the signature is blind, the
coordinator cannot link a token it signed to the token later spent, and the
broker learns only "some active member of this epoch submitted this".  Each
epoch uses a fresh RSA key published in the signed roster, so a revoked
member's unspent tokens become useless immediately (and every member can
check that everyone received the same key - no tagging by key choice).

Protocol (RFC 9474 section 4):
    Prepare:   msg' = random(32) || msg
    Blind:     encoded = EMSA-PSS-ENCODE(msg'), z = encoded * r^e mod n
    BlindSign: s' = z^d mod n            (coordinator, sees only z)
    Finalize:  s  = s' * r^-1 mod n      (standard RSASSA-PSS signature)
Verification is a plain RSASSA-PSS verification (done here with the
``cryptography`` library, which independently checks our encoding).
"""

from __future__ import annotations

import hashlib
import math
import os
import secrets

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

_HASH = hashlib.sha384
_HLEN = 48
_SLEN = 48


def generate_key(bits: int = 2048) -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=bits)


def public_pem(key) -> str:
    pub = key.public_key() if hasattr(key, "public_key") else key
    return pub.public_bytes(serialization.Encoding.PEM,
                            serialization.PublicFormat.SubjectPublicKeyInfo).decode()


def load_public_pem(pem: str) -> rsa.RSAPublicKey:
    return serialization.load_pem_public_key(pem.encode())


def _i2osp(x: int, length: int) -> bytes:
    return x.to_bytes(length, "big")


def _os2ip(b: bytes) -> int:
    return int.from_bytes(b, "big")


def _mgf1(seed: bytes, length: int) -> bytes:
    out = b""
    counter = 0
    while len(out) < length:
        out += _HASH(seed + counter.to_bytes(4, "big")).digest()
        counter += 1
    return out[:length]


def _emsa_pss_encode(msg: bytes, em_bits: int) -> bytes:
    """EMSA-PSS-ENCODE from RFC 8017 section 9.1.1."""
    m_hash = _HASH(msg).digest()
    em_len = math.ceil(em_bits / 8)
    if em_len < _HLEN + _SLEN + 2:
        raise ValueError("encoding error")
    salt = os.urandom(_SLEN)
    m_prime = b"\x00" * 8 + m_hash + salt
    h = _HASH(m_prime).digest()
    ps = b"\x00" * (em_len - _SLEN - _HLEN - 2)
    db = ps + b"\x01" + salt
    db_mask = _mgf1(h, em_len - _HLEN - 1)
    masked_db = bytearray(a ^ b for a, b in zip(db, db_mask))
    masked_db[0] &= 0xFF >> (8 * em_len - em_bits)
    return bytes(masked_db) + h + b"\xbc"


def prepare(msg: bytes) -> bytes:
    """Randomized message preparation (RFC 9474 section 4.1)."""
    return os.urandom(32) + msg


def blind(pub: rsa.RSAPublicKey, prepared_msg: bytes) -> tuple[bytes, int]:
    """Return (blinded message, inverse blinding factor)."""
    nums = pub.public_numbers()
    n, e = nums.n, nums.e
    k = (n.bit_length() + 7) // 8
    encoded = _emsa_pss_encode(prepared_msg, n.bit_length() - 1)
    m = _os2ip(encoded)
    if math.gcd(m, n) != 1:
        raise ValueError("invalid input")
    while True:
        r = secrets.randbelow(n - 2) + 2
        if math.gcd(r, n) == 1:
            break
    inv = pow(r, -1, n)
    z = (m * pow(r, e, n)) % n
    return _i2osp(z, k), inv


def blind_sign(key: rsa.RSAPrivateKey, blinded: bytes) -> bytes:
    """Coordinator side.  Signs a value it cannot interpret."""
    nums = key.private_numbers()
    n = nums.public_numbers.n
    e = nums.public_numbers.e
    k = (n.bit_length() + 7) // 8
    if len(blinded) != k:
        raise ValueError("unexpected input size")
    m = _os2ip(blinded)
    if m >= n:
        raise ValueError("invalid message length")
    # CRT exponentiation
    p, q = nums.p, nums.q
    sp = pow(m, nums.dmp1, p)
    sq = pow(m, nums.dmq1, q)
    s = (sq + q * ((nums.iqmp * (sp - sq)) % p)) % n
    if pow(s, e, n) != m:  # fault-attack countermeasure (RFC 9474 4.3)
        raise ValueError("signing failure")
    return _i2osp(s, k)


def finalize(pub: rsa.RSAPublicKey, prepared_msg: bytes, blind_sig: bytes, inv: int) -> bytes:
    n = pub.public_numbers().n
    k = (n.bit_length() + 7) // 8
    if len(blind_sig) != k:
        raise ValueError("unexpected input size")
    s = (_os2ip(blind_sig) * inv) % n
    sig = _i2osp(s, k)
    if not verify(pub, prepared_msg, sig):
        raise ValueError("invalid signature after unblinding")
    return sig


def verify(pub: rsa.RSAPublicKey, prepared_msg: bytes, sig: bytes) -> bool:
    try:
        pub.verify(sig, prepared_msg,
                   padding.PSS(mgf=padding.MGF1(hashes.SHA384()), salt_length=_SLEN),
                   hashes.SHA384())
        return True
    except InvalidSignature:
        return False
