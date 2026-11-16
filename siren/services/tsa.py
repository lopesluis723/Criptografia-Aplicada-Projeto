"""Time-Stamp Authority.

* ``POST /stamp`` (services only: broker, coordinator, arbiter) - issue a
  linked time-stamp token over a SHA-256 imprint.  Members never contact the
  TSA directly for stamping, so the TSA never sees who submits what: it only
  receives hashes from the broker.
* ``GET /beacon`` - latest beacon token (issued every ``beacon_interval_s``).
* ``GET /chain?since=N`` - the whole public hash chain, for auditing.
"""

from __future__ import annotations

import json
import threading
import time

from cryptography.hazmat.primitives import serialization

from ..crypto import timestamp
from ..net.http import ApiError
from ..util import now_iso
from .base import BaseService, main_for


class TSA(BaseService):
    def __init__(self, home=None):
        super().__init__("tsa", home)
        self.sk = serialization.load_pem_private_key((self.dir / "sign.key").read_bytes(), None)
        self.tsa_id = self.bundle.svc("tsa")["id"]
        self.chain_file = self.dir / "chain.jsonl"
        self.lock = threading.Lock()
        self.chain: list[dict] = []
        if self.chain_file.exists():
            self.chain = [json.loads(l) for l in self.chain_file.read_text().splitlines() if l.strip()]
        self.latest_beacon = next((t for t in reversed(self.chain) if t["kind"] == "beacon"), None)
        self.route("POST", "/stamp", self.h_stamp)
        self.route("GET", "/beacon", self.h_beacon)
        self.route("GET", "/chain", self.h_chain)

    def _issue(self, imprint: str | None, kind: str) -> dict:
        with self.lock:
            serial = len(self.chain) + 1
            prev = timestamp.token_hash(self.chain[-1]) if self.chain else timestamp.GENESIS
            gen_time = now_iso()
            if kind == "beacon":
                imprint = timestamp.beacon_imprint(serial, gen_time)
            tok = timestamp.make_token(self.sk, serial=serial, gen_time=gen_time, imprint=imprint,
                                       prev=prev, kind=kind, tsa_id=self.tsa_id)
            self.chain.append(tok)
            with open(self.chain_file, "a") as fh:
                fh.write(json.dumps(tok) + "\n")
            if kind == "beacon":
                self.latest_beacon = tok
            return tok

    def h_stamp(self, req):
        who = self.require_service(req, "broker", "fc", "arbiter")
        imprint = req.json.get("imprint") if isinstance(req.json, dict) else None
        if not isinstance(imprint, str) or len(imprint) != 64:
            raise ApiError(400, "imprint must be a SHA-256 hex digest")
        int(imprint, 16)
        tok = self._issue(imprint, "stamp")
        self.trace("recv", peer=f"{who} (service certificate)", kind="timestamp-request",
                   size=len(req.body), identity=f"requesting service: {who}; never a member",
                   content="SHA-256 imprint only (no content)", fields=["imprint"],
                   note=f"issued token serial {tok['serial']}", channel="mTLS 1.3")
        return tok

    def h_beacon(self, req):
        if self.latest_beacon is None:
            self._issue(None, "beacon")
        return self.latest_beacon

    def h_chain(self, req):
        since = int(req.q("since", "0"))
        return {"tokens": self.chain[since:since + 5000], "length": len(self.chain)}

    def start_background_tasks(self):
        def loop():
            while True:
                self._issue(None, "beacon")
                time.sleep(float(self.params["beacon_interval_s"]))
        threading.Thread(target=loop, daemon=True, name="beacons").start()


if __name__ == "__main__":
    main_for(TSA)
