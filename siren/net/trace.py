"""Flow tracing for the monitoring console.

Every component reports, for each message it sends or receives, *what it
can actually see*: who the peer is from its point of view (authenticated
identity, anonymous mix, unauthenticated TCP client), whether the payload
is opaque ciphertext, a hash, or plaintext, and which fields are visible.

The console correlates these events (by payload digest) and shows the real
path of every message next to what each party learns, which is how the
"information goes where it should, and nowhere else" property is checked
interactively.

IMPORTANT: tracing is an observability/testing instrument.  Events contain
metadata only (sizes, truncated SHA-256 digests, field names) - never
content or keys - and the leak scanner verifies this.  Tracing is enabled
only when SIREN_TRACE_URL is set; a production deployment would not run it
(a global observer is exactly the adversary the mixes defend against).
"""

from __future__ import annotations

import json
import os
import queue
import threading
import time
import urllib.request

from ..util import sha256_hex

_URL = os.environ.get("SIREN_TRACE_URL")
_q: "queue.Queue[dict]" = queue.Queue(maxsize=10000)
_started = False
_lock = threading.Lock()


def digest(data: bytes | str | None) -> str | None:
    if data is None:
        return None
    if isinstance(data, str):
        data = data.encode()
    return sha256_hex(data)[:16]


def enabled() -> bool:
    return bool(_URL)


def set_url(url: str | None) -> None:
    global _URL
    _URL = url


def emit(actor: str, event: str, *, peer: str, kind: str, channel: str = "TLS 1.3",
         size: int | None = None, digest_in: str | None = None, digest_out: str | None = None,
         identity: str = "", content: str = "", fields: list | None = None,
         note: str = "", ok: bool = True) -> None:
    """Record one observation.

    actor      component that observes (e.g. "broker", "member:isp-a")
    event      send | recv | store | reject | verify | open | ...
    peer       the other party, *as known by the actor*
    identity   what the actor knows about the originator's identity
    content    what the actor can see of the content (opaque / hash / plaintext)
    """
    if not _URL:
        return
    ev = {"ts": time.time(), "actor": actor, "event": event, "peer": peer, "kind": kind,
          "channel": channel, "size": size, "din": digest_in, "dout": digest_out,
          "identity": identity, "content": content, "fields": fields or [],
          "note": note, "ok": ok}
    _ensure_worker()
    try:
        _q.put_nowait(ev)
    except queue.Full:  # pragma: no cover
        pass


def _ensure_worker() -> None:
    global _started
    with _lock:
        if _started:
            return
        _started = True
        threading.Thread(target=_worker, name="trace", daemon=True).start()


def _worker() -> None:
    while True:
        batch = [_q.get()]
        try:
            while len(batch) < 200:
                batch.append(_q.get_nowait())
        except queue.Empty:
            pass
        url = _URL
        if not url:
            continue
        try:
            req = urllib.request.Request(url.rstrip("/") + "/api/trace",
                                         data=json.dumps(batch).encode(),
                                         headers={"Content-Type": "application/json"})
            urllib.request.urlopen(req, timeout=2).read()
        except Exception:
            pass  # console not running: drop silently


def flush(timeout: float = 2.0) -> None:
    end = time.time() + timeout
    while not _q.empty() and time.time() < end:
        time.sleep(0.05)
