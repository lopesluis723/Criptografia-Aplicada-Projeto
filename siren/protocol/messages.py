"""Message formats.

Layering of a published message
-------------------------------

    outer envelope  (seen by mixes / broker / TSA hash only)
      { "v": 1, "epoch": e, "token": <blind admission token>,
        "enc": { "eph", "wraps"[n], "nonce", "ct", "kc" } }
                     |
                     |  AES-256-GCM under K, K wrapped for the n members
                     v
    inner message   (readable only by the active members of epoch e)
      { "type": "report" | "corroboration",
        "epoch": e, "ring": H(ring of epoch e), "beacon": <TSA beacon>,
        "kc": <key commitment of the outer envelope>,
        "content": <report JSON as specified by the project | corroboration>,
        "sig": <SLRS ring signature, with identity escrow for reports> }

Inner plaintexts are padded to a size that depends only on the roster
size, so reports and corroborations are indistinguishable by size for the
infrastructure.
"""

from __future__ import annotations

import ipaddress
import re
import uuid

from ..util import canon, hash_parts, parse_iso, sha256_hex

INCIDENT_TYPES = ("ddos", "scanning", "botnet_c2", "prefix_hijacking", "other")
SEVERITIES = ("low", "medium", "high", "critical")
MITIGATIONS = ("rate_limiting", "blackholing", "filtering", "monitoring")

REPORT_FIELDS = ("report_id", "incident_type", "indicators", "observation_period",
                 "severity", "recommended_mitigation")
INDICATOR_FIELDS = ("source_prefixes", "source_asns", "destination_ports", "protocols")

_UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")
_ISO_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,6})?Z$")
_PROTO_RE = re.compile(r"^[a-z][a-z0-9_-]{0,15}$")

INNER_TYPES = ("report", "corroboration")


class SchemaError(ValueError):
    pass


# --------------------------------------------------------------------------
# Report content (the interoperable JSON object of the project statement)
# --------------------------------------------------------------------------

def new_report(incident_type: str, indicators: dict, start: str, end: str,
               severity: str, recommended_mitigation: str) -> dict:
    rep = {
        "report_id": str(uuid.uuid4()),
        "incident_type": incident_type,
        "indicators": {
            "source_prefixes": list(indicators.get("source_prefixes", [])),
            "source_asns": list(indicators.get("source_asns", [])),
            "destination_ports": list(indicators.get("destination_ports", [])),
            "protocols": list(indicators.get("protocols", [])),
        },
        "observation_period": {"start": start, "end": end},
        "severity": severity,
        "recommended_mitigation": recommended_mitigation,
    }
    validate_report(rep)
    return rep


def validate_report(rep: dict, max_bytes: int = 4096) -> None:
    """Strict validation: exactly the fields and values allowed by the
    project specification (unknown fields are rejected, so no side channel
    can be smuggled inside the content)."""
    if not isinstance(rep, dict) or set(rep) != set(REPORT_FIELDS):
        raise SchemaError("report must contain exactly the fields " + ", ".join(REPORT_FIELDS))
    if not isinstance(rep["report_id"], str) or not _UUID_RE.match(rep["report_id"]):
        raise SchemaError("report_id must be a random (version 4) UUID")
    if rep["incident_type"] not in INCIDENT_TYPES:
        raise SchemaError("invalid incident_type")
    if rep["severity"] not in SEVERITIES:
        raise SchemaError("invalid severity")
    if rep["recommended_mitigation"] not in MITIGATIONS:
        raise SchemaError("invalid recommended_mitigation")
    ind = rep["indicators"]
    if not isinstance(ind, dict) or set(ind) != set(INDICATOR_FIELDS):
        raise SchemaError("indicators must contain exactly " + ", ".join(INDICATOR_FIELDS))
    for p in _list(ind["source_prefixes"], "source_prefixes"):
        if not isinstance(p, str):
            raise SchemaError("prefix must be a string")
        try:
            ipaddress.ip_network(p, strict=True)
        except ValueError as exc:
            raise SchemaError(f"invalid prefix {p!r}") from exc
    for a in _list(ind["source_asns"], "source_asns"):
        if not isinstance(a, int) or isinstance(a, bool) or not 0 <= a <= 4294967295:
            raise SchemaError(f"invalid ASN {a!r}")
    for port in _list(ind["destination_ports"], "destination_ports"):
        if not isinstance(port, int) or isinstance(port, bool) or not 0 <= port <= 65535:
            raise SchemaError(f"invalid port {port!r}")
    for proto in _list(ind["protocols"], "protocols"):
        if not isinstance(proto, str) or not _PROTO_RE.match(proto):
            raise SchemaError(f"invalid protocol {proto!r}")
    op = rep["observation_period"]
    if not isinstance(op, dict) or set(op) != {"start", "end"}:
        raise SchemaError("observation_period must contain start and end")
    for k in ("start", "end"):
        if not isinstance(op[k], str) or not _ISO_RE.match(op[k]):
            raise SchemaError("observation_period uses ISO 8601 UTC (e.g. 2026-11-20T14:05:00Z)")
    if parse_iso(op["start"]) > parse_iso(op["end"]):
        raise SchemaError("observation_period.start is after end")
    if len(canon(rep)) > max_bytes:
        raise SchemaError("report too large")


def _list(v, name):
    if not isinstance(v, list) or len(v) > 64:
        raise SchemaError(f"{name} must be a list (max 64 items)")
    return v


def validate_corroboration(c: dict) -> None:
    if not isinstance(c, dict) or set(c) - {"report_id", "comment"} or "report_id" not in c:
        raise SchemaError("corroboration content must be {report_id, comment?}")
    if not isinstance(c["report_id"], str) or not _UUID_RE.match(c["report_id"]):
        raise SchemaError("bad report_id")
    if "comment" in c and (not isinstance(c["comment"], str) or len(c["comment"]) > 280):
        raise SchemaError("comment must be a string up to 280 chars")


# --------------------------------------------------------------------------
# Scopes for linkability tags
# --------------------------------------------------------------------------

def corroboration_scope(federation: str, report_id: str) -> bytes:
    """Scope of the tag carried by a report AND by every corroboration of
    it.  Equal tags => same member: used to reject double corroboration and
    self corroboration."""
    return f"{federation}|corroborate|{report_id}".encode()


def dispute_scope(federation: str, report_id: str) -> bytes:
    return f"{federation}|dispute|{report_id}".encode()


# --------------------------------------------------------------------------
# Inner messages
# --------------------------------------------------------------------------

def signing_message(mtype: str, epoch: int, ring_hash: str, beacon: dict | None,
                    kc: str, content: dict) -> bytes:
    """Bytes covered by the ring signature.  Binds the content to the type,
    the epoch, the exact ring, the freshness beacon and the key commitment
    of the outer envelope (no cut-and-paste into another envelope)."""
    from ..crypto.timestamp import token_hash
    core = {"type": mtype, "epoch": epoch, "ring": ring_hash,
            "beacon": token_hash(beacon) if beacon else None,
            "kc": kc, "content": content}
    return hash_parts("SIREN/inner/v1", canon(core))


def header_aad(epoch: int) -> bytes:
    return canon({"v": 1, "epoch": epoch})


# --------------------------------------------------------------------------
# Sizes and padding (traffic-analysis resistance)
# --------------------------------------------------------------------------

def inner_bucket(n_members: int, max_content: int = 4096) -> int:
    """Padded size of every inner plaintext in an epoch with n members.
    Large enough for a maximal report with escrow (2n+1 scalars, 3 points)."""
    need = max_content + 2048 + 100 * n_members
    return 1024 * ((need + 1023) // 1024)


def pad(data: bytes, size: int) -> bytes:
    """JSON is padded with trailing spaces (ignored by the parser)."""
    if len(data) > size:
        raise ValueError(f"message too large ({len(data)} > {size})")
    return data + b" " * (size - len(data))


def mix_payload_size(n_members: int, max_content: int = 4096) -> int:
    """Size of the innermost onion payload (final HTTP body at the last mix)."""
    inner = inner_bucket(n_members, max_content)
    need = (inner + 16) * 4 // 3 + 70 * n_members + 2048
    return 1024 * ((need + 1023) // 1024)


def entry_imprint(seq: int, kind: str, body: dict) -> str:
    """What the broker asks the TSA to stamp for log entry ``seq``."""
    return sha256_hex(canon({"seq": seq, "kind": kind, "body": body}))


def envelope_hash(body: dict) -> str:
    return sha256_hex(canon(body))


# --------------------------------------------------------------------------
# Admission tokens
# --------------------------------------------------------------------------

def token_message(federation: str, epoch: int, nonce: bytes) -> bytes:
    return f"SIREN/token/v1|{federation}|{epoch}|".encode() + nonce
