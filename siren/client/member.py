"""Member client.

A member holds three secrets, all generated locally and never sent anywhere:

* ``x``       - ring signing key (edwards25519 scalar), public key P = x*B
* ``enc_sk``  - X25519 key used to unwrap content keys
* TLS key     - for its mTLS client certificate

They are stored in an scrypt/AES-GCM key store; the local state (decrypted
feed, content keys of received messages, unspent tokens) is encrypted with
a random state key kept in that key store.

Channels used by the client
* FC (enrollment: anonymous TLS + invitation code; tokens: mTLS)
* broker /fetch (mTLS - every member downloads *everything*)
* mix1 /relay (anonymous TLS, no client certificate) for every submission:
  reports, corroborations, disputes and cover traffic.
"""

from __future__ import annotations

import json
import os
import threading
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from ..config import home_dir, load_bundle
from ..crypto import blindrsa, hybrid, keystore, pki, ringsig
from ..crypto.ec import base_mul, keypair, scalar_from_b64, scalar_to_b64
from ..net import onion, trace
from ..net.http import ApiError, Client
from ..protocol import messages as M
from ..protocol import records
from ..protocol import roster as R
from ..protocol.verify import FeedProcessor, TrustContext
from ..util import b64d, b64e, canon, now_iso, seconds_between


class MemberError(Exception):
    pass


class Member:
    def __init__(self, home, member_id: str, passphrase: str):
        self.home = home_dir(home)
        self.bundle = load_bundle(self.home)
        self.ctx = TrustContext(self.bundle)
        self.fed = self.ctx.federation
        self.member_id = member_id
        self.dir = self.home / "members" / member_id
        self.passphrase = passphrase
        sec = keystore.load(self.dir / "keystore.json", passphrase)
        self.x = scalar_from_b64(sec["x"])
        self.P = base_mul(self.x)
        self.enc_sk = b64d(sec["enc_sk"])
        self._state_key = b64d(sec["state_key"])
        ca = self.bundle.root_ca_file
        self.anon = Client(pki.client_context(ca))  # never presents a certificate
        self.auth = Client(pki.client_context(ca, self.dir / "tls.pem", self.dir / "tls.key",
                                              password=passphrase.encode()))
        st = self._load_state()
        self.tokens: dict = st.get("tokens", {"epoch": None, "list": []})
        self.sent: list = st.get("sent", [])
        self.online: bool = st.get("online", True)
        self.status: str = st.get("status", "active")
        self.proc = FeedProcessor(self.ctx, member_id, self.enc_sk, st.get("feed"))
        self.beacon = None
        self.lock = threading.RLock()
        self.last_envelope: dict | None = None
        self.last_onion: bytes | None = None

    # ------------------------------------------------------------------
    # enrollment
    # ------------------------------------------------------------------
    @classmethod
    def enroll(cls, home, member_id: str, name: str, asn: int, code: str, passphrase: str) -> "Member":
        home = home_dir(home)
        bundle = load_bundle(home)
        ctx = TrustContext(bundle)
        d = home / "members" / member_id
        if (d / "keystore.json").exists():
            raise MemberError("member already enrolled on this machine")
        x, P = keypair()
        enc_sk, enc_pk = hybrid.x25519_keypair()
        tls_key = pki.new_key()
        core = records.core(ctx.federation, member_id, name, asn, P.to_b64(), b64e(enc_pk))
        req = {"member_id": member_id, "code": code, "name": name, "asn": asn,
               "sign_pk": P.to_b64(), "enc_pk": b64e(enc_pk),
               "csr": pki.make_csr(tls_key, member_id),
               "member_sig": records.member_sign(core, x)}
        client = Client(pki.client_context(bundle.root_ca_file))
        r = client.post(bundle.url("fc") + "/enroll", req)
        rec = r["record"]
        if rec["core"] != core or not records.verify(rec, ctx.fc_pk):
            raise MemberError("coordinator returned an invalid enrollment record")
        cert = pki.load_cert_pem(r["cert"])
        if pki.fingerprint(cert) != rec["cert_fp"]:
            raise MemberError("certificate does not match the record")
        d.mkdir(parents=True, exist_ok=True)
        keystore.save(d / "keystore.json", {"x": scalar_to_b64(x), "enc_sk": b64e(enc_sk),
                                            "state_key": b64e(os.urandom(32))}, passphrase)
        (d / "tls.key").write_text(pki.key_pem(tls_key, passphrase.encode()))
        os.chmod(d / "tls.key", 0o600)
        (d / "tls.pem").write_text(r["cert"] + r["chain"])
        (d / "record.json").write_text(json.dumps(rec, indent=1))
        trace.emit(f"member:{member_id}", "send", peer="fc", kind="enrollment",
                   identity=f"{member_id} (invitation code)",
                   content="public keys, CSR, Schnorr proof of possession",
                   note="private keys never leave the member")
        return cls(home, member_id, passphrase)

    # ------------------------------------------------------------------
    # local state (encrypted at rest)
    # ------------------------------------------------------------------
    def _load_state(self) -> dict:
        p = self.dir / "state.bin"
        if not p.exists():
            return {}
        blob = p.read_bytes()
        try:
            return json.loads(AESGCM(self._state_key).decrypt(blob[:12], blob[12:], b"SIREN/state/v1"))
        except InvalidTag as exc:
            raise MemberError("local state corrupted") from exc

    def save(self) -> None:
        with self.lock:
            st = {"feed": self.proc.to_state(), "tokens": self.tokens, "sent": self.sent,
                  "online": self.online, "status": self.status}
            nonce = os.urandom(12)
            blob = nonce + AESGCM(self._state_key).encrypt(nonce, canon(st), b"SIREN/state/v1")
            tmp = self.dir / "state.tmp"
            tmp.write_bytes(blob)
            tmp.replace(self.dir / "state.bin")

    # ------------------------------------------------------------------
    # synchronisation (store-and-forward catch-up)
    # ------------------------------------------------------------------
    def sync(self, force: bool = False) -> list[dict]:
        with self.lock:
            if not self.online and not force:
                return []
            results = []
            while True:
                try:
                    r = self.auth.get(self.bundle.url("broker") + "/fetch",
                                      {"since": self.proc.last_seq})
                except ApiError as exc:
                    if exc.status == 403:
                        self.status = "revoked"
                        self.save()
                    raise
                for e in r["entries"]:
                    res = self.proc.process(e)
                    results.append(res)
                    if res["status"] == "integrity-error":
                        self.save()
                        raise MemberError(f"broker log integrity failure: {res['reason']}")
                if r.get("beacon"):
                    self.beacon = r["beacon"]
                if self.proc.last_seq >= r["head"] or not r["entries"]:
                    break
            if results:
                trace.emit(f"member:{self.member_id}", "recv", peer="broker", kind="fetch",
                           channel="mTLS 1.3", identity="member authenticated (downloads everything)",
                           content="decrypts locally with its own wrap",
                           note=f"{len(results)} new entries, "
                                f"{sum(1 for x in results if x['status'] == 'accepted')} accepted, "
                                f"{sum(1 for x in results if x['status'] == 'rejected')} rejected")
            ro = self.proc.roster
            if ro and R.index_of(ro, self.member_id) is not None:
                self.status = "active"
                self._ensure_tokens()
            elif ro and self.member_id in ro.get("revoked", []):
                self.status = "revoked"
            self.save()
            return results

    def _ensure_tokens(self) -> None:
        """Fetch the full token quota as soon as a new epoch is seen (uniform
        behaviour: the coordinator learns nothing about who will publish)."""
        ro = self.proc.roster
        if self.tokens.get("epoch") == ro["epoch"]:
            return
        pub = blindrsa.load_public_pem(ro["token_key"])
        pending = []
        for _ in range(int(self.ctx.params["token_quota"])):
            nonce = os.urandom(32)
            prepared = blindrsa.prepare(M.token_message(self.fed, ro["epoch"], nonce))
            blinded, inv = blindrsa.blind(pub, prepared)
            pending.append((nonce, prepared, blinded, inv))
        r = self.auth.post(self.bundle.url("fc") + "/tokens",
                           {"epoch": ro["epoch"], "blinded": [b64e(p[2]) for p in pending]})
        toks = []
        for (nonce, prepared, _, inv), s in zip(pending, r["sigs"]):
            sig = blindrsa.finalize(pub, prepared, b64d(s), inv)
            toks.append({"epoch": ro["epoch"], "nonce": b64e(nonce),
                         "prefix": b64e(prepared[:32]), "sig": b64e(sig)})
        self.tokens = {"epoch": ro["epoch"], "list": toks}
        trace.emit(f"member:{self.member_id}", "send", peer="fc", kind="token-issuance",
                   channel="mTLS 1.3", identity=f"{self.member_id} (authenticated)",
                   content=f"{len(toks)} blinded token requests; unblinded locally",
                   note=f"epoch {ro['epoch']}")

    # ------------------------------------------------------------------
    # publishing
    # ------------------------------------------------------------------
    def _active_roster(self) -> tuple[dict, int]:
        self.sync(force=True)
        ro = self.proc.roster
        idx = R.index_of(ro, self.member_id) if ro else None
        if idx is None:
            raise MemberError("not an active member of the current epoch (revoked?)")
        if self.beacon is None:
            raise MemberError("no TSA beacon available yet")
        return ro, idx

    def _send_onion(self, dest: str, body: bytes, n: int, kind: str, dummy: bool = False) -> bytes:
        s = self.bundle.data["services"]
        payload = M.pad(body, M.mix_payload_size(n, self.ctx.max_content))
        packet, _ = onion.build(dest, payload, b64d(s["mix1"]["pk"]), b64d(s["mix2"]["pk"]), dummy)
        trace.emit(f"member:{self.member_id}", "send", peer="mix1", kind=kind, size=len(packet),
                   digest_in=trace.digest(body), digest_out=trace.digest(packet),
                   identity="sent WITHOUT client certificate (anonymous channel)",
                   content="onion: 2 layers (mix1, mix2) around the end-to-end envelope",
                   note=f"final destination: {dest}")
        self.anon.post(self.bundle.url("mix1") + "/relay", raw=packet)
        self.last_onion = packet
        return packet

    def _publish(self, mtype: str, content: dict, *, escrow: bool, _escrow_override=None,
                 _ring_override=None, _token_override=None, _beacon_override=None) -> dict:
        with self.lock:
            ro, idx = self._active_roster()
            epoch, n = ro["epoch"], len(ro["members"])
            ring = R.ring(ro) if _ring_override is None else _ring_override
            rh = R.ring_hash(ro) if _ring_override is None else _ring_override_hash(_ring_override)
            beacon = self.beacon if _beacon_override is None else _beacon_override
            k = hybrid.new_content_key()
            kc = b64e(hybrid.key_commitment(k))
            msg = M.signing_message(mtype, epoch, rh, beacon, kc, content)
            scope = M.corroboration_scope(self.fed, content["report_id"])
            my_index = idx if _ring_override is None else _ring_override.index(self.P)
            sig = ringsig.sign(msg, ring, my_index, self.x, scope,
                               escrow_pk=self.ctx.escrow_pk if escrow else None,
                               _escrow_override=_escrow_override)
            inner = {"type": mtype, "epoch": epoch, "ring": rh, "beacon": beacon, "kc": kc,
                     "content": content, "sig": sig.to_dict()}
            pt = M.pad(canon(inner), M.inner_bucket(n, self.ctx.max_content))
            enc, _ = hybrid.seal_multi(pt, R.enc_keys(ro), M.header_aad(epoch), key=k)
            token = _token_override
            if token is None:
                if not self.tokens.get("list"):
                    raise MemberError("no admission tokens left for this epoch")
                token = self.tokens["list"].pop()
            env = {"v": 1, "epoch": epoch, "token": token, "enc": enc}
            body = canon(env)
            self._send_onion("broker", body, n, kind=mtype)
            self.last_envelope = env
            rec = {"type": mtype, "report_id": content["report_id"], "time": now_iso(),
                   "envelope_hash": M.envelope_hash(env), "epoch": epoch}
            self.sent.append(rec)
            self.save()
            return rec

    def publish_report(self, content: dict, **kw) -> dict:
        M.validate_report(content, self.ctx.max_content)
        if seconds_between(now_iso(), content["observation_period"]["end"]) > self.ctx.skew:
            raise MemberError("observation period ends in the future: every member would reject "
                              "the report (it must end before the TSA time-stamp)")
        return self._publish("report", content, escrow=True, **kw)

    def my_tag(self, report_id: str) -> str:
        return ringsig.tag_for(self.x, M.corroboration_scope(self.fed, report_id)).to_b64()

    def corroborate(self, report_id: str, comment: str = "", force: bool = False, **kw) -> dict:
        rep = self.proc.reports.get(report_id)
        if rep is None:
            raise MemberError("unknown report (sync first)")
        if not force:
            tag = self.my_tag(report_id)
            if tag == rep["tag"]:
                raise MemberError("members cannot corroborate their own reports")
            if any(c["tag"] == tag for c in rep["corroborations"]):
                raise MemberError("you already corroborated this report")
        content = {"report_id": report_id}
        if comment:
            content["comment"] = comment
        return self._publish("corroboration", content, escrow=False, **kw)

    def dispute_body(self, report_id: str, reason: str) -> tuple[bytes, int]:
        """Build the (Arbiter-encrypted, ring-signed) dispute for a report."""
        rep = self.proc.reports.get(report_id)
        if rep is None:
            raise MemberError("unknown report (sync first)")
        ro, idx = self._active_roster()
        epoch, n = ro["epoch"], len(ro["members"])
        content = {"report_id": report_id, "report_seq": rep["seq"],
                   "report_envelope_hash": rep["envelope_hash"], "reason": reason[:1000],
                   "evidence_key": rep["key"]}
        rh = R.ring_hash(ro)
        msg = M.signing_message("dispute", epoch, rh, self.beacon, "", content)
        sig = ringsig.sign(msg, R.ring(ro), idx, self.x, M.dispute_scope(self.fed, report_id))
        inner = {"type": "dispute", "epoch": epoch, "ring": rh, "beacon": self.beacon,
                 "kc": "", "content": content, "sig": sig.to_dict()}
        pt = M.pad(canon(inner), M.inner_bucket(n, self.ctx.max_content))
        blob = hybrid.seal_to(self.ctx.arbiter_enc_pk, pt, b"SIREN/dispute/v1",
                              M.header_aad(epoch))
        return canon({"v": 1, "epoch": epoch, "blob": b64e(blob)}), n

    def dispute(self, report_id: str, reason: str) -> dict:
        with self.lock:
            body, n = self.dispute_body(report_id, reason)
            self._send_onion("arbiter", body, n, kind="dispute")
            rec = {"type": "dispute", "report_id": report_id, "time": now_iso()}
            self.sent.append(rec)
            self.save()
            return rec

    def send_cover(self) -> None:
        """One dummy packet (dropped by mix2, indistinguishable at mix1)."""
        ro = self.proc.roster
        if ro and ro["members"]:
            self._send_onion("broker", b"{}", len(ro["members"]), kind="cover", dummy=True)

    # ------------------------------------------------------------------
    # views
    # ------------------------------------------------------------------
    def reports(self) -> list[dict]:
        out = []
        for r in self.proc.summary():
            rep = self.proc.reports[r["report_id"]]
            tag = self.my_tag(r["report_id"])
            r["mine"] = tag == rep["tag"]
            r["i_corroborated"] = any(c["tag"] == tag for c in rep["corroborations"])
            out.append(r)
        return out

    def rejected(self) -> list[dict]:
        return [x for x in self.proc.results if x["status"] in ("rejected", "integrity-error")]


def _ring_override_hash(ring) -> str:
    from ..util import sha256_hex
    return sha256_hex(b"".join(p.b for p in ring))
