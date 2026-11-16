"""Layered (onion) encryption for the 2-hop mix cascade.

    member --TLS--> mix1 --TLS--> mix2 --TLS--> broker | arbiter

The member wraps its submission twice:

    layer2 = ECIES_mix2( type || next="broker" || payload )
    layer1 = ECIES_mix1( FORWARD || next="mix2" || layer2 )

* mix1 learns the member's network address but only sees an opaque blob
  addressed to mix2;
* mix2 sees the final destination and the (still end-to-end encrypted)
  envelope, but only knows that it came from mix1;
* the broker / arbiter only see mix2.

Payloads have a fixed size per epoch, so every packet at a given hop has the
same length (no size correlation, no way to tell reports, corroborations,
disputes and dummy cover packets apart).  ``DUMMY`` packets are discarded
by mix2; since mix1 cannot distinguish them, they provide cover traffic.
"""

from __future__ import annotations

from ..crypto.hybrid import open_from, seal_to

INFO = b"SIREN/mix/v1"
FORWARD = 0
DUMMY = 1
_NAME = 16


def _name(hop: str) -> bytes:
    b = hop.encode()
    if len(b) > _NAME:
        raise ValueError("hop name too long")
    return b.ljust(_NAME, b"\x00")


def wrap(mix_pk: bytes, typ: int, next_hop: str, payload: bytes) -> bytes:
    return seal_to(mix_pk, bytes([typ]) + _name(next_hop) + payload, INFO)


def peel(mix_sk: bytes, blob: bytes) -> tuple[int, str, bytes]:
    pt = open_from(mix_sk, blob, INFO)
    return pt[0], pt[1:1 + _NAME].rstrip(b"\x00").decode(), pt[1 + _NAME:]


def build(final_dest: str, payload: bytes, mix1_pk: bytes, mix2_pk: bytes,
          dummy: bool = False) -> tuple[bytes, bytes]:
    """Return (packet for mix1, inner layer for mix2)."""
    layer2 = wrap(mix2_pk, DUMMY if dummy else FORWARD, final_dest, payload)
    layer1 = wrap(mix1_pk, FORWARD, "mix2", layer2)
    return layer1, layer2
