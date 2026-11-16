"""Prime-order group used by the signature and escrow schemes.

We work in the prime-order subgroup (order L = 2^252 + 2774...) of the
edwards25519 curve.  All group operations are delegated to libsodium through
PyNaCl, which is constant time and well audited:

* every point received from the outside is validated with
  ``crypto_core_ed25519_is_valid_point`` (canonical encoding, on the curve,
  inside the main subgroup and not of small order) - this rules out the
  cofactor / small-subgroup attacks that affect naive uses of Ed25519;
* scalar multiplication uses the ``noclamp`` variants, so scalars are plain
  integers modulo L;
* hashing to the group uses Elligator 2 (``crypto_core_ed25519_from_uniform``,
  which also clears the cofactor) applied twice and added together, in the
  spirit of RFC 9380 ``hash_to_curve``; nobody knows the discrete logarithm
  of the resulting point, which is what linkability tags require.
"""

from __future__ import annotations

import secrets

from nacl import bindings as _nb
from nacl import exceptions as _nexc

from ..util import b64d, b64e, hash_parts

# Order of the prime subgroup.
L = 2 ** 252 + 27742317777372353535851937790883648493

_IDENTITY = b"\x01" + b"\x00" * 31


class GroupError(ValueError):
    """Invalid point, identity element or zero scalar."""


def _sc(k: int) -> bytes:
    k %= L
    if k == 0:
        raise GroupError("zero scalar")
    return k.to_bytes(32, "little")


class Point:
    """Element of the prime-order subgroup (32-byte compressed encoding)."""

    __slots__ = ("b",)

    def __init__(self, data: bytes, _trusted: bool = False):
        if not _trusted:
            if (not isinstance(data, (bytes, bytearray)) or len(data) != 32
                    or not _nb.crypto_core_ed25519_is_valid_point(bytes(data))):
                raise GroupError("invalid group element")
        elif data == _IDENTITY:
            raise GroupError("identity element")
        self.b = bytes(data)

    # -- arithmetic -------------------------------------------------------
    def __add__(self, other: "Point") -> "Point":
        try:
            return Point(_nb.crypto_core_ed25519_add(self.b, other.b), True)
        except _nexc.CryptoError as exc:  # pragma: no cover - defensive
            raise GroupError(str(exc)) from exc

    def __sub__(self, other: "Point") -> "Point":
        try:
            return Point(_nb.crypto_core_ed25519_sub(self.b, other.b), True)
        except _nexc.CryptoError as exc:  # pragma: no cover - defensive
            raise GroupError(str(exc)) from exc

    def __mul__(self, k: int) -> "Point":
        try:
            return Point(_nb.crypto_scalarmult_ed25519_noclamp(_sc(k), self.b), True)
        except _nexc.CryptoError as exc:
            raise GroupError("scalar multiplication failed") from exc

    __rmul__ = __mul__

    # -- comparison / encoding --------------------------------------------
    def __eq__(self, other: object) -> bool:
        return isinstance(other, Point) and secrets.compare_digest(self.b, other.b)

    def __hash__(self) -> int:
        return hash(self.b)

    def __repr__(self) -> str:
        return f"Point({self.b.hex()[:16]}...)"

    def to_b64(self) -> str:
        return b64e(self.b)

    @classmethod
    def from_b64(cls, text: str) -> "Point":
        try:
            raw = b64d(text)
        except Exception as exc:
            raise GroupError("bad point encoding") from exc
        return cls(raw)


def base_mul(k: int) -> Point:
    """k * B for the standard base point B (fast, precomputed tables)."""
    try:
        return Point(_nb.crypto_scalarmult_ed25519_base_noclamp(_sc(k)), True)
    except _nexc.CryptoError as exc:
        raise GroupError("base multiplication failed") from exc


B = base_mul(1)


def random_scalar() -> int:
    """Uniform scalar in [1, L-1] from the OS CSPRNG."""
    return secrets.randbelow(L - 1) + 1


def hash_to_scalar(domain: str, *parts: bytes) -> int:
    """Random-oracle style hash into Z_L (SHA-512, reduced mod L; the bias is
    below 2^-250)."""
    return int.from_bytes(hash_parts(domain, *parts, alg="sha512"), "little") % L


def hash_to_point(domain: str, *parts: bytes) -> Point:
    """Hash into the prime-order subgroup with unknown discrete logarithm."""
    d = hash_parts(domain, *parts, alg="sha512")
    p1 = Point(_nb.crypto_core_ed25519_from_uniform(d[:32]), True)
    p2 = Point(_nb.crypto_core_ed25519_from_uniform(d[32:]), True)
    return p1 + p2


def scalar_to_b64(k: int) -> str:
    return b64e((k % L).to_bytes(32, "little"))


def scalar_from_b64(text: str) -> int:
    raw = b64d(text)
    if len(raw) != 32:
        raise GroupError("bad scalar length")
    k = int.from_bytes(raw, "little")
    if k >= L:
        # Non-canonical scalars would make signatures malleable.
        raise GroupError("non-canonical scalar")
    return k


def keypair() -> tuple[int, Point]:
    x = random_scalar()
    return x, base_mul(x)
