"""Distribution broker (publish/subscribe with store-and-forward).

The broker keeps an append-only log of entries; every entry is time-stamped
by the TSA over H(seq, kind, body), so the log order is the trusted order of
publication ("who reported first") and cannot be rewritten.

Entry kinds
* ``roster``  - published by the coordinator (mTLS, FC certificate)
* ``anon``    - anonymous submissions, arriving from the last mix node.
                Admission requires an unspent blind token of the current
                epoch; the broker verifies it without learning who holds it.
* ``arbiter`` - notices / resolutions published by the Arbiter (mTLS)

Members (mTLS, active certificate) download everything since their cursor,
so offline members catch up and everyone receives every message (uniform
download - the access pattern reveals nothing about authorship).

What the broker sees: epoch numbers, ciphertexts of fixed size, one wrap
per active member, blind tokens, the source = mix2.  It never holds a
content key and never learns which member authored an entry.
"""

from __future__ import annotations

import json
import threading
import time

from ..crypto import blindrsa, timestamp
from ..net.http import ApiError
from ..protocol import messages as M
from ..protocol import roster as R
from ..util import b64d, canon
from .base import BaseService, main_for


class Broker(BaseService):
    def __init__(self, home=None):
        super().__init__("broker", home)
        self.fed = self.params["federation"]
        self.fc_pk = timestamp.load_ed25519_public(self.bundle.svc("fc")["roster_pk"])
        self.log_file = self.dir / "log.jsonl"
        self.spent_file = self.dir / "spent_tokens.txt"
        self.lock = threading.RLock()  # held across check + spend + append
        self.entries: list[dict] = []
        if self.log_file.exists():
            self.entries = [json.loads(l) for l in self.log_file.read_text().splitlines() if l.strip()]
        self.spent = set()
        if self.spent_file.exists():
            self.spent = set(self.spent_file.read_text().split())
        self.bodies = {M.envelope_hash(e["body"]) for e in self.entries}
        self.roster = next((e["body"] for e in reversed(self.entries) if e["kind"] == "roster"), None)
        self.beacon = None
        self.submit_sources: dict[str, int] = {}
        self.route("POST", "/roster", self.h_roster)
        self.route("POST", "/submit", self.h_submit)
        self.route("POST", "/publish", self.h_publish)
        self.route("GET", "/fetch", self.h_fetch)
        self.route("GET", r"/entry/(?P<seq>\d+)", self.h_entry)
        self.route("GET", "/beacon", self.h_beacon)
        self.route("GET", "/stats", self.h_stats)

    # ------------------------------------------------------------------
    def _append(self, kind: str, body: dict) -> dict:
        with self.lock:
            seq = len(self.entries) + 1
            imprint = M.entry_imprint(seq, kind, body)
            try:
                tst = self.client.post(self.bundle.url("tsa") + "/stamp", {"imprint": imprint})
            except ApiError as exc:
                raise ApiError(503, f"TSA unavailable: {exc.message}") from None
            entry = {"seq": seq, "kind": kind, "body": body, "tst": tst}
            self.entries.append(entry)
            with open(self.log_file, "a") as fh:
                fh.write(json.dumps(entry) + "\n")
            self.bodies.add(M.envelope_hash(body))
            if kind == "roster":
                self.roster = body
            return entry

    def _check_envelope(self, env, with_token: bool) -> None:
        ro = self.roster
        if ro is None or not ro["members"]:
            raise ApiError(409, "federation has no active members yet")
        if not isinstance(env, dict) or set(env) != {"v", "epoch", "token", "enc"} or env["v"] != 1:
            raise ApiError(400, "malformed envelope")
        if env["epoch"] != ro["epoch"]:
            raise ApiError(409, f"stale epoch {env['epoch']} (active epoch is {ro['epoch']})")
        enc = env["enc"]
        n = len(ro["members"])
        try:
            if set(enc) != {"eph", "wraps", "nonce", "ct", "kc"} or len(enc["wraps"]) != n:
                raise ValueError("recipient list must have one wrap per active member")
            if len(b64d(enc["eph"])) != 32 or len(b64d(enc["kc"])) != 32 or len(b64d(enc["nonce"])) != 12:
                raise ValueError("bad header field sizes")
            if any(len(b64d(w)) != 48 for w in enc["wraps"]):
                raise ValueError("bad wrap size")
            if len(b64d(enc["ct"])) != M.inner_bucket(n, int(self.params["max_content_bytes"])) + 16:
                raise ValueError("ciphertext is not of the uniform padded size")
        except (ValueError, TypeError, KeyError) as exc:
            raise ApiError(400, f"malformed envelope: {exc}") from None
        if M.envelope_hash(env) in self.bodies:
            raise ApiError(409, "duplicate envelope (replay)")
        if with_token:
            tok = env["token"]
            try:
                if set(tok) != {"epoch", "nonce", "prefix", "sig"} or tok["epoch"] != ro["epoch"]:
                    raise ValueError
                nonce, prefix, sig = b64d(tok["nonce"]), b64d(tok["prefix"]), b64d(tok["sig"])
                if len(nonce) != 32 or len(prefix) != 32:
                    raise ValueError
            except (ValueError, TypeError, KeyError):
                raise ApiError(403, "malformed admission token") from None
            if tok["nonce"] in self.spent:
                raise ApiError(403, "admission token already spent (replay)")
            pub = blindrsa.load_public_pem(ro["token_key"])
            if not blindrsa.verify(pub, prefix + M.token_message(self.fed, ro["epoch"], nonce), sig):
                raise ApiError(403, "invalid admission token (not issued for this epoch)")
        elif env["token"] is not None:
            raise ApiError(400, "unexpected token")

    # ------------------------------------------------------------------
    def h_roster(self, req):
        self.require_service(req, "fc")
        ro = req.json
        if not R.verify(ro, self.fc_pk):
            raise ApiError(403, "bad roster signature")
        cur = self.roster["epoch"] if self.roster else 0
        if ro["epoch"] <= cur:
            raise ApiError(409, f"already have epoch {cur}")
        if ro["epoch"] != cur + 1:
            raise ApiError(409, "epoch out of order")
        prev = R.roster_hash(self.roster) if self.roster else R.GENESIS
        if ro["prev_hash"] != prev:
            raise ApiError(409, "roster chain broken")
        e = self._append("roster", ro)
        self.log(f"roster epoch {ro['epoch']} appended at seq {e['seq']}")
        self.trace("store", peer="fc (service certificate)", kind="roster", channel="mTLS 1.3",
                   identity="Federation Coordinator", content="public roster (signed by FC)",
                   note=f"seq {e['seq']} epoch {ro['epoch']}")
        return {"seq": e["seq"], "epoch": ro["epoch"]}

    def h_submit(self, req):
        src = self.peer_service(req) or "unauthenticated client"
        try:
            env = json.loads(req.body)
        except ValueError:
            raise ApiError(400, "invalid JSON") from None
        with self.lock:
            try:
                self._check_envelope(env, with_token=True)
            except ApiError as exc:
                self.log(f"rejected submission from {src}: {exc.message}")
                self.trace("reject", peer=f"{src}", kind="submission", size=len(req.body),
                           digest_in=_d(req.body.rstrip()), identity="anonymous",
                           content="opaque ciphertext", note=exc.message, ok=False)
                raise
            self.spent.add(env["token"]["nonce"])
            with open(self.spent_file, "a") as fh:
                fh.write(env["token"]["nonce"] + "\n")
            e = self._append("anon", env)
        self.submit_sources[src] = self.submit_sources.get(src, 0) + 1
        with open(self.dir / "submit_sources.txt", "a") as fh:
            fh.write(f"{e['seq']} {src}\n")
        self.log(f"anonymous entry seq {e['seq']} (epoch {env['epoch']}, from {src})")
        self.trace("store", peer=f"{src} (TLS certificate of the last mix)", kind="submission",
                   size=len(req.body), digest_in=_d(req.body.rstrip()),
                   digest_out=_d(canon(env)), identity="anonymous: only the last mix is visible",
                   content="opaque: fixed-size AES-GCM ciphertext, n key wraps, blind token",
                   fields=["epoch", "token(blind)", f"wraps[{len(env['enc']['wraps'])}]",
                           "ct", "kc"],
                   note=f"seq {e['seq']}, TSA serial {e['tst']['serial']}")
        return {"seq": e["seq"]}

    def h_publish(self, req):
        self.require_service(req, "arbiter")
        env = req.json
        with self.lock:
            self._check_envelope(env, with_token=False)
            e = self._append("arbiter", env)
        self.log(f"arbiter entry seq {e['seq']}")
        self.trace("store", peer="arbiter (service certificate)", kind="arbiter-notice",
                   channel="mTLS 1.3", identity="Federation Arbiter",
                   content="opaque ciphertext (for members only)", note=f"seq {e['seq']}")
        return {"seq": e["seq"]}

    def _reader(self, req) -> str:
        who = self.peer_service(req)
        if who in ("arbiter",):
            return who
        if self.roster and req.peer_fp:
            m = R.is_active_fp(self.roster, req.peer_fp)
            if m:
                return "member:" + m["member_id"]
        raise ApiError(403, "active member certificate required (revoked or unknown)")

    def h_fetch(self, req):
        who = self._reader(req)
        since = max(0, int(req.q("since", "0")))
        limit = min(500, int(req.q("limit", "200")))
        out = self.entries[since:since + limit]
        if out:
            self.trace("send", peer=f"{who} (mTLS client certificate)", kind="fetch",
                       channel="mTLS 1.3", identity=f"{who} downloads ALL entries (uniform)",
                       content="opaque ciphertexts", note=f"entries {since + 1}..{since + len(out)}")
        return {"entries": out, "head": len(self.entries), "beacon": self.beacon}

    def h_entry(self, req, seq):
        self._reader(req)
        i = int(seq)
        if not 1 <= i <= len(self.entries):
            raise ApiError(404, "no such entry")
        return self.entries[i - 1]

    def h_beacon(self, req):
        self._reader(req)
        return self.beacon

    def h_stats(self, req):
        kinds = {}
        for e in self.entries:
            kinds[e["kind"]] = kinds.get(e["kind"], 0) + 1
        return {"entries": len(self.entries), "kinds": kinds,
                "epoch": self.roster["epoch"] if self.roster else 0,
                "active_members": len(self.roster["members"]) if self.roster else 0,
                "spent_tokens": len(self.spent), "submit_sources": self.submit_sources}

    def start_background_tasks(self):
        def loop():
            while True:
                try:
                    self.beacon = self.client.get(self.bundle.url("tsa") + "/beacon")
                except ApiError:
                    pass
                time.sleep(max(0.5, float(self.params["beacon_interval_s"]) / 2))
        threading.Thread(target=loop, daemon=True, name="beacon-refresh").start()


def _d(b: bytes) -> str:
    from ..net.trace import digest
    return digest(b)


if __name__ == "__main__":
    main_for(Broker)
