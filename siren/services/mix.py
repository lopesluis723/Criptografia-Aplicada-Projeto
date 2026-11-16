"""Mix node (anonymous submission channel).

Each node peels one onion layer and then *pools* the packets: the pool is
flushed after a randomised interval (or when ``mix_batch`` packets are
waiting), each packet gets an extra random delay, and every flush is sent in
random order.  This breaks the timing and ordering correlation between what
enters and what leaves a node.  A replay cache (hash of the ephemeral key of
each layer) prevents an attacker from re-injecting a captured packet to see
where it comes out.

mix1 only forwards to mix2; mix2 only forwards to the broker or the
arbiter (fixed allow-list, the nodes cannot be used as open relays).
"""

from __future__ import annotations

import argparse
import random
import threading
import time

from ..crypto.hybrid import DecryptionError
from ..net import onion
from ..net.http import ApiError
from ..net.trace import digest
from ..util import b64d, sha256_hex
from .base import BaseService, start_parent_watchdog

_ROUTES = {"mix1": {"mix2"}, "mix2": {"broker", "arbiter"}}
_ENDPOINT = {"mix2": "/relay", "broker": "/submit", "arbiter": "/dispute"}


class Mix(BaseService):
    def __init__(self, name: str = "mix1", home=None):
        super().__init__(name, home)
        self.sk = b64d((self.dir / "mix.key").read_text().strip())
        self.pool: list[tuple[float, str, bytes, str, str]] = []
        self.pool_lock = threading.Condition()
        self.seen: set[str] = set()
        self.rng = random.SystemRandom()
        self.route("POST", "/relay", self.h_relay)

    def h_relay(self, req):
        blob = req.body
        if len(blob) < 64:
            raise ApiError(400, "packet too short")
        rid = sha256_hex(blob[:32])
        with self.pool_lock:
            if rid in self.seen:
                self.trace("reject", peer="unauthenticated TLS client", kind="onion",
                           size=len(blob), digest_in=digest(blob), identity="unknown",
                           content="replayed packet", note="replay cache hit", ok=False)
                raise ApiError(409, "replayed packet")
            self.seen.add(rid)
        try:
            typ, nxt, payload = onion.peel(self.sk, blob)
        except DecryptionError:
            raise ApiError(400, "cannot decrypt layer") from None
        prev = "mix1 (TLS certificate)" if self.peer_service(req) == "mix1" else "unauthenticated TLS client (network address only)"
        if typ == onion.DUMMY:
            self.trace("recv", peer=prev, kind="cover-traffic", size=len(blob), digest_in=digest(blob),
                       identity="unknown", content="dummy packet, dropped", note="cover traffic")
            return {"accepted": True}
        if nxt not in _ROUTES[self.name]:
            raise ApiError(400, "next hop not allowed")
        delay = self.rng.uniform(0, float(self.params["mix_max_delay_s"]))
        dout = digest(payload.rstrip() if nxt != "mix2" else payload)
        with self.pool_lock:
            self.pool.append((time.time() + delay, nxt, payload, digest(blob), dout))
            self.pool_lock.notify()
        self.trace("recv", peer=prev, kind="onion", size=len(blob), digest_in=digest(blob),
                   digest_out=dout,
                   identity="sender unknown" if self.name == "mix2" else
                   "network address of the sender only (no certificate)",
                   content="one onion layer removed; payload still encrypted",
                   fields=[f"next={nxt}", "opaque payload"])
        return {"accepted": True}

    def _flusher(self):
        interval = float(self.params["mix_interval_s"])
        batch = int(self.params["mix_batch"])
        while True:
            # Timed pool mix with early flush: a round lasts a random time in
            # [0.5, 1.5] x interval, or ends as soon as `batch` packets wait.
            deadline = time.time() + interval * self.rng.uniform(0.5, 1.5)
            with self.pool_lock:
                while time.time() < deadline and len(self.pool) < batch:
                    self.pool_lock.wait(timeout=max(0.0, deadline - time.time()))
                now = time.time()
                ready = [p for p in self.pool if p[0] <= now]
                self.pool = [p for p in self.pool if p[0] > now]
            if not ready:
                time.sleep(0.05)
                continue
            self.rng.shuffle(ready)
            with open(self.dir / "flushes.txt", "a") as fh:
                fh.write(f"{time.time():.3f} {len(ready)}\n")
            for _, nxt, payload, din, dout in ready:
                url = self.bundle.url(nxt) + _ENDPOINT[nxt]
                try:
                    self.client.post(url, raw=payload)
                    ok, note = True, "forwarded"
                except ApiError as exc:
                    ok, note = False, f"next hop answered {exc.status}: {exc.message}"
                self.trace("send", peer=f"{nxt}", kind="onion" if nxt == "mix2" else "submission",
                           size=len(payload), digest_in=din, digest_out=dout,
                           identity="this mix is the visible source", content="opaque",
                           note=f"batch of {len(ready)} (shuffled); {note}", ok=ok)

    def start_background_tasks(self):
        threading.Thread(target=self._flusher, daemon=True, name="flusher").start()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--home", default=None)
    ap.add_argument("--name", default="mix1", choices=["mix1", "mix2"])
    args = ap.parse_args()
    start_parent_watchdog()
    m = Mix(args.name, args.home)
    m.start_background_tasks()
    m.run()


if __name__ == "__main__":
    main()
