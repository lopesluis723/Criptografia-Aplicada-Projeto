r"""Scoped-linkable ring signatures with optional verifiable identity escrow.

This is the core anonymity primitive of SIREN ("SLRS").  It combines

* an AOS / LSAG style ring signature (Abe-Ohkubo-Suzuki 2002, Liu-Wei-Wong
  2004) over the ring ``R = (P_1, ..., P_n)`` of *all active members* of the
  current epoch: the verifier learns that the signer owns one of the secret
  keys, but not which one;
* a **scope-based linkability tag** ``T = x * H_p(scope)``: two signatures
  produced by the same member for the same scope carry the same tag (this
  is how double corroboration and self corroboration are detected), while
  tags for different scopes are unlinkable under DDH;
* an optional **identity escrow**: an ElGamal encryption, under the
  Federation Arbiter's key ``Y``, of the signer's own public key,
  ``(E1, E2) = (r*B, P_pi + r*Y)``, *proven inside the same ring proof* to
  encrypt the key of the actual signer.  Only the Arbiter can decrypt it, and
  it cannot be made to point to another member (non-frameability), which is
  what gives accountability / non-repudiation to reports.

Statement proven (OR over i = 1..n, Fiat-Shamir in the random oracle model):

    exists (x, r):   P_i = x*B   and   T = x*H
                     [ and  E1 = r*B  and  E2 - P_i = r*Y ]      (escrow)

Signature: (c_0, s_1..s_n, [t_1..t_n], T, [E1, E2]) - size (n+1) or (2n+1)
scalars plus 1 or 3 points.  Verification recomputes the challenge ring
c_{i+1} = H(ctx, L_i...) and checks that it closes (c_n == c_0).

Security sketch (see the report for details):
* anonymity: the proof is witness-indistinguishable; T and (E1, E2) are
  pseudo-random under DDH, so the signer index is hidden even from the
  Federation Coordinator, the infrastructure and the other members;
* unforgeability / non-frameability: special soundness of the Sigma-protocol
  plus forking lemma - a valid signature yields (x, r) for *some* ring index
  i, and the escrow then decrypts to that P_i;
* linkability: T is a deterministic function of (x, scope).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional, Sequence

from .ec import (B, GroupError, Point, base_mul, hash_to_point, hash_to_scalar,
                 random_scalar, scalar_from_b64, scalar_to_b64, L)

_CTX = "SIREN/SLRS/ctx/v1"
_CH = "SIREN/SLRS/challenge/v1"
_SCOPE = "SIREN/SLRS/scope/v1"


def scope_point(scope: bytes) -> Point:
    """Base point for linkability tags of a given scope."""
    return hash_to_point(_SCOPE, scope)


def tag_for(x: int, scope: bytes) -> Point:
    """Linkability tag a member with secret x would produce for ``scope``."""
    return scope_point(scope) * x


@dataclass
class SLRSignature:
    c0: int
    s: list
    tag: Point
    t: Optional[list] = None
    e1: Optional[Point] = None
    e2: Optional[Point] = None

    @property
    def has_escrow(self) -> bool:
        return self.e1 is not None

    def to_dict(self) -> dict:
        d = {
            "alg": "SLRS-ed25519-sha512-v1",
            "c0": scalar_to_b64(self.c0),
            "s": [scalar_to_b64(v) for v in self.s],
            "tag": self.tag.to_b64(),
        }
        if self.has_escrow:
            d["t"] = [scalar_to_b64(v) for v in self.t]
            d["escrow"] = {"e1": self.e1.to_b64(), "e2": self.e2.to_b64()}
        return d

    @classmethod
    def from_dict(cls, d: dict) -> "SLRSignature":
        if not isinstance(d, dict) or d.get("alg") != "SLRS-ed25519-sha512-v1":
            raise GroupError("unknown signature algorithm")
        s = [scalar_from_b64(v) for v in d["s"]]
        t = e1 = e2 = None
        if "escrow" in d:
            t = [scalar_from_b64(v) for v in d["t"]]
            if len(t) != len(s):
                raise GroupError("inconsistent response vectors")
            e1 = Point.from_b64(d["escrow"]["e1"])
            e2 = Point.from_b64(d["escrow"]["e2"])
        return cls(c0=scalar_from_b64(d["c0"]), s=s, tag=Point.from_b64(d["tag"]),
                   t=t, e1=e1, e2=e2)


def _context(msg: bytes, ring: Sequence[Point], h: Point, tag: Point,
             escrow_pk: Optional[Point], e1: Optional[Point], e2: Optional[Point]) -> bytes:
    from ..util import hash_parts
    parts = [msg, len(ring).to_bytes(4, "big")]
    parts += [p.b for p in ring]
    parts += [h.b, tag.b]
    if escrow_pk is not None:
        parts += [b"escrow", escrow_pk.b, e1.b, e2.b]
    else:
        parts += [b"no-escrow"]
    return hash_parts(_CTX, *parts)


def _challenge(ctx: bytes, pts: Sequence[Point]) -> int:
    return hash_to_scalar(_CH, ctx, *[p.b for p in pts])


def sign(msg: bytes, ring: Sequence[Point], index: int, x: int, scope: bytes,
         escrow_pk: Optional[Point] = None, *, _escrow_override: Optional[Point] = None
         ) -> SLRSignature:
    """Sign ``msg`` on behalf of ``ring`` with the secret ``x`` of ring[index].

    ``_escrow_override`` exists only so that the audit suite can simulate a
    malicious member that tries to escrow somebody else's key (framing);
    the resulting signature never verifies.
    """
    n = len(ring)
    if n == 0 or not 0 <= index < n:
        raise ValueError("bad ring index")
    if ring[index] != base_mul(x):
        raise ValueError("secret key does not match ring[index]")
    for _attempt in range(8):  # retry on (negligible) zero scalars
        try:
            return _sign_once(msg, list(ring), index, x, scope, escrow_pk, _escrow_override)
        except GroupError:
            continue
    raise RuntimeError("signing failed repeatedly")  # pragma: no cover


def _sign_once(msg, ring, index, x, scope, escrow_pk, escrow_override):
    n = len(ring)
    h = scope_point(scope)
    tag = h * x
    e1 = e2 = None
    r = None
    if escrow_pk is not None:
        r = random_scalar()
        e1 = base_mul(r)
        target = escrow_override if escrow_override is not None else ring[index]
        e2 = target + escrow_pk * r
    ctx = _context(msg, ring, h, tag, escrow_pk, e1, e2)

    c = [0] * n
    s = [0] * n
    t = [0] * n if escrow_pk is not None else None

    alpha = random_scalar()
    commits = [base_mul(alpha), h * alpha]
    if escrow_pk is not None:
        beta = random_scalar()
        commits += [base_mul(beta), escrow_pk * beta]
    c[(index + 1) % n] = _challenge(ctx, commits)

    i = (index + 1) % n
    while i != index:
        s[i] = random_scalar()
        commits = [base_mul(s[i]) + ring[i] * c[i], h * s[i] + tag * c[i]]
        if escrow_pk is not None:
            t[i] = random_scalar()
            commits += [base_mul(t[i]) + e1 * c[i],
                        escrow_pk * t[i] + (e2 - ring[i]) * c[i]]
        c[(i + 1) % n] = _challenge(ctx, commits)
        i = (i + 1) % n

    s[index] = (alpha - c[index] * x) % L
    if escrow_pk is not None:
        t[index] = (beta - c[index] * r) % L
    if c[0] == 0 or any(v == 0 for v in s) or (t is not None and any(v == 0 for v in t)):
        raise GroupError("zero scalar, retry")
    return SLRSignature(c0=c[0], s=s, tag=tag, t=t, e1=e1, e2=e2)


def verify(msg: bytes, ring: Sequence[Point], scope: bytes, sig: SLRSignature,
           escrow_pk: Optional[Point] = None) -> bool:
    """Return True iff ``sig`` is a valid SLRS on ``msg`` for ``ring`` and
    ``scope``.  If ``escrow_pk`` is given the signature *must* carry a valid
    escrow for that key (and vice versa)."""
    try:
        n = len(ring)
        if n == 0 or len(sig.s) != n:
            return False
        if (escrow_pk is None) != (not sig.has_escrow):
            return False
        if sig.has_escrow and len(sig.t) != n:
            return False
        h = scope_point(scope)
        ctx = _context(msg, list(ring), h, sig.tag, escrow_pk, sig.e1, sig.e2)
        c = sig.c0
        for i in range(n):
            commits = [base_mul(sig.s[i]) + ring[i] * c, h * sig.s[i] + sig.tag * c]
            if escrow_pk is not None:
                commits += [base_mul(sig.t[i]) + sig.e1 * c,
                            escrow_pk * sig.t[i] + (sig.e2 - ring[i]) * c]
            c = _challenge(ctx, commits)
        return c == sig.c0
    except (GroupError, ValueError, TypeError):
        return False


def linked(a: SLRSignature, b: SLRSignature) -> bool:
    """Same member and same scope  <=>  same tag."""
    return a.tag == b.tag


def open_escrow(sig: SLRSignature, arbiter_secret: int) -> Point:
    """Arbiter-side decryption of the escrow: P = E2 - y*E1."""
    if not sig.has_escrow:
        raise ValueError("signature has no escrow")
    return sig.e2 - sig.e1 * arbiter_secret


__all__ = ["SLRSignature", "sign", "verify", "linked", "open_escrow",
           "scope_point", "tag_for", "B"]
