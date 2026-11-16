"""Honest-but-curious leak scanner.

Reads *everything* the infrastructure stored or logged (state files, logs,
the broker log, the TSA chain, the mixes' files, process output) and searches
for plaintext that a curious server must never obtain: report contents
(report ids, prefixes, ASNs written as text, comments, dispute reasons) and
the link between members and anonymous messages.

The markers are chosen so that they cannot appear by accident inside base64
data (they contain '-', '.', '/' or spaces, which the standard base64
alphabet does not produce in that combination).
"""

from __future__ import annotations

import json
from pathlib import Path

SERVICE_DIRS = ("broker", "tsa", "fc", "arbiter", "mix1", "mix2")


def _files(home: Path, service: str):
    d = home / service
    if d.exists():
        for p in d.rglob("*"):
            if p.is_file() and not p.name.endswith((".key", ".pem")):
                yield p
    logs = home / "logs"
    for suffix in (".log", ".out"):
        p = logs / f"{service}{suffix}"
        if p.exists():
            yield p


def scan_services(home: Path, markers: dict[str, str]) -> dict[str, list[dict]]:
    """markers: label -> string.  Returns service -> hits."""
    out: dict[str, list[dict]] = {}
    for svc in SERVICE_DIRS:
        hits = []
        for p in _files(home, svc):
            data = p.read_bytes()
            for label, m in markers.items():
                if m.encode() in data:
                    hits.append({"file": str(p.relative_to(home)), "marker": label, "value": m})
        out[svc] = hits
    return out


def scan_broker_anonymous_entries(home: Path, identity_markers: dict[str, str]) -> list[dict]:
    """Member identifiers must never appear in anonymous or arbiter entries."""
    p = home / "broker" / "log.jsonl"
    hits = []
    for line in p.read_text().splitlines():
        if not line.strip():
            continue
        e = json.loads(line)
        if e["kind"] == "roster":
            continue
        blob = json.dumps(e)
        for label, m in identity_markers.items():
            if m in blob:
                hits.append({"seq": e["seq"], "marker": label})
    return hits


def scan_events(events: list[dict], markers: dict[str, str]) -> list[dict]:
    hits = []
    blob = [json.dumps(ev) for ev in events]
    for label, m in markers.items():
        for i, b in enumerate(blob):
            if m in b:
                hits.append({"event": i, "marker": label})
                break
    return hits
