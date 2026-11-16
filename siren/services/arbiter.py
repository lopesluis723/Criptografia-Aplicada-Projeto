"""Federation Arbiter (dispute resolution).

A member that considers a report false sends a *dispute* through the mix
cascade, encrypted to the Arbiter:

    { report_id, report_seq, report_envelope_hash, reason,
      evidence_key = K (content key of the disputed report) }
    + SLRS signature with scope "dispute|report_id"  (anonymous, one dispute
      per member and report, no escrow -> the disputer stays anonymous even
      to the Arbiter)

The Arbiter

 1. checks the dispute (active-member ring signature, TSA freshness);
 2. fetches the disputed entry from the broker, checks its TSA token, opens
    it with K (key commitment => this is *the* plaintext every member read)
    and re-verifies the report signature and its escrow proof;
 3. when ``dispute_threshold`` distinct members disputed the report, decrypts
    the escrow  P = E2 - y*E1  and publishes, encrypted to all active
    members, a signed *resolution* with the member identity, a Chaum-Pedersen
    proof that the escrow really opens to P and the member's own signed
    enrollment record for P.  Every member re-verifies all of it.

Limits on the Arbiter's power (by construction, not by policy only)
* the escrow travels *inside* the end-to-end encrypted payload: without a
  member handing over K, the Arbiter cannot even see the escrow of a report,
  so it cannot de-anonymise non-disputed reports;
* corroborations and disputes carry no escrow: their authors can never be
  identified, not even by the Arbiter;
* the opening is per report (fresh escrow randomness each time): revealing
  the author of one report does not link that author to any other report.
"""

from __future__ import annotations

import json
import threading

from cryptography.hazmat.primitives import serialization

from ..crypto import hybrid, ringsig, timestamp, zkp
from ..crypto.ec import B, GroupError, scalar_from_b64
from ..net.http import ApiError
from ..net.trace import digest
from ..protocol import messages as M
from ..protocol import records
from ..protocol import roster as R
from ..protocol.verify import (Rejected, TrustContext, arbiter_sign_payload, check_dispute,
                               check_inner, opening_context)
from ..util import b64d, b64e, canon, now_iso, sha256_hex
from .base import BaseService, JsonState, main_for


class Arbiter(BaseService):
    def __init__(self, home=None):
        super().__init__("arbiter", home)
        self.ctx = TrustContext(self.bundle)
        self.sign_sk = serialization.load_pem_private_key((self.dir / "sign.key").read_bytes(), None)
        self.escrow_x = scalar_from_b64((self.dir / "escrow.key").read_text().strip())
        self.enc_sk = b64d((self.dir / "enc.key").read_text().strip())
        self.state = JsonState(self.dir / "disputes.json", {"disputes": {}})
        self.lock = threading.Lock()
        self.route("POST", "/dispute", self.h_dispute)

    # ------------------------------------------------------------------
    def _rosters(self) -> dict[int, dict]:
        data = self.client.get(self.bundle.url("fc") + "/rosters")["rosters"]
        out, prev = {}, R.GENESIS
        for ro in data:
            if not R.verify(ro, self.ctx.fc_pk) or ro["prev_hash"] != prev:
                raise ApiError(502, "coordinator served an invalid roster chain")
            out[ro["epoch"]] = ro
            prev = R.roster_hash(ro)
        return out

    def _publish(self, mtype: str, content: dict, roster: dict) -> int:
        epoch = roster["epoch"]
        k = hybrid.new_content_key()
        kc = b64e(hybrid.key_commitment(k))
        sig = b64e(self.sign_sk.sign(arbiter_sign_payload(mtype, epoch, kc, content)))
        inner = {"type": mtype, "epoch": epoch, "kc": kc, "content": content, "arbiter_sig": sig}
        n = len(roster["members"])
        pt = M.pad(canon(inner), M.inner_bucket(n, self.ctx.max_content))
        enc, _ = hybrid.seal_multi(pt, R.enc_keys(roster), M.header_aad(epoch), key=k)
        env = {"v": 1, "epoch": epoch, "token": None, "enc": enc}
        r = self.client.post(self.bundle.url("broker") + "/publish", env)
        self.trace("send", peer="broker", kind=mtype, channel="mTLS 1.3",
                   identity="Arbiter (service certificate)",
                   content="encrypted to the active members only", note=f"seq {r['seq']}")
        return r["seq"]

    # ------------------------------------------------------------------
    def h_dispute(self, req):
        src = self.peer_service(req) or "unauthenticated client"
        try:
            body = json.loads(req.body)
            epoch = body["epoch"]
            pt = hybrid.open_from(self.enc_sk, b64d(body["blob"]), b"SIREN/dispute/v1",
                                  M.header_aad(epoch))
            inner = json.loads(pt)
        except (ValueError, KeyError, TypeError, hybrid.DecryptionError):
            raise ApiError(400, "undecryptable dispute") from None
        # independent time reference for the freshness check
        tst = self.client.post(self.bundle.url("tsa") + "/stamp", {"imprint": sha256_hex(pt.rstrip())})
        rosters = self._rosters()
        current = rosters[max(rosters)]
        try:
            if epoch != current["epoch"]:
                raise Rejected("dispute signed for a stale epoch")
            c, sig = check_dispute(self.ctx, inner, roster=current, ref_time=tst["gen_time"])
            rid = c["report_id"]
            with self.lock:
                d = self.state.data["disputes"].setdefault(rid, {
                    "report_id": rid, "tags": [], "status": "pending",
                    "report_seq": c["report_seq"], "received": []})
                tag = sig.tag.to_b64()
                if tag in d["tags"]:
                    raise Rejected("this member already disputed this report")
                rsig, rep_epoch, entry = self._verify_disputed_report(c, rosters)
                d["tags"].append(tag)
                d["received"].append(tst["gen_time"])
                self.state.save()
                count, thr = len(d["tags"]), int(self.params["dispute_threshold"])
                self.trace("recv", peer=f"{src} (last mix)", kind="dispute", size=len(req.body),
                           digest_in=digest(req.body.rstrip()),
                           identity="disputer anonymous (ring signature, no escrow)",
                           content="dispute + content key of the disputed report ONLY",
                           fields=["report_id", "reason", "evidence_key"],
                           note=f"{count}/{thr} distinct disputes")
                if count >= thr and d["status"] != "opened":
                    self._open_and_publish(d, c, rsig, rosters[rep_epoch], entry, current, count)
                else:
                    self._publish("dispute_notice", {"report_id": rid, "disputes": count,
                                                     "threshold": thr, "status": d["status"]}, current)
        except Rejected as exc:
            self.log(f"dispute rejected: {exc}")
            self.trace("reject", peer=f"{src}", kind="dispute", identity="anonymous",
                       content="dispute", note=str(exc), ok=False)
            raise ApiError(409, str(exc)) from None
        return {"accepted": True}

    def _verify_disputed_report(self, c: dict, rosters: dict):
        try:
            entry = self.client.get(self.bundle.url("broker") + f"/entry/{int(c['report_seq'])}")
        except ApiError:
            raise Rejected("disputed entry not found at the broker") from None
        if not timestamp.verify_token(entry["tst"], self.ctx.tsa_pk,
                                      imprint=M.entry_imprint(entry["seq"], entry["kind"], entry["body"])):
            raise Rejected("disputed entry has an invalid time-stamp")
        env = entry["body"]
        if entry["kind"] != "anon" or M.envelope_hash(env) != c["report_envelope_hash"]:
            raise Rejected("dispute does not match the log entry")
        try:
            pt = hybrid.open_with_key(env["enc"], b64d(c["evidence_key"]), M.header_aad(env["epoch"]))
            inner = json.loads(pt)
        except (hybrid.DecryptionError, ValueError):
            raise Rejected("evidence key does not open the disputed report") from None
        ro = rosters[env["epoch"]]
        mtype, content, rsig = check_inner(self.ctx, inner, epoch=env["epoch"], roster=ro,
                                           kc=env["enc"]["kc"], ref_time=entry["tst"]["gen_time"])
        if mtype != "report" or content["report_id"] != c["report_id"]:
            raise Rejected("disputed entry is not that report")
        return rsig, env["epoch"], entry

    def _open_and_publish(self, d, c, rsig, roster_r, entry, current, count):
        P = ringsig.open_escrow(rsig, self.escrow_x)
        m = R.member_by_sign_pk(roster_r, P.to_b64())
        if m is None:  # impossible for a valid signature (soundness)
            raise Rejected("escrow does not open to a member")
        env_hash = M.envelope_hash(entry["body"])
        proof = zkp.dleq_prove(self.escrow_x, B, self.ctx.escrow_pk, rsig.e1, rsig.e2 - P,
                               opening_context(c["report_id"], entry["seq"], env_hash))
        reg = self.client.get(self.bundle.url("fc") + "/registry")["records"]
        rec = next((r["record"] for r in reg if r["member_id"] == m["member_id"]), None)
        if rec is None or not records.verify(rec, self.ctx.fc_pk):
            raise Rejected("enrollment record unavailable")
        content = {"report_id": c["report_id"], "report_seq": entry["seq"],
                   "report_envelope_hash": env_hash,
                   "reporter": {"member_id": m["member_id"], "name": m["name"], "asn": m["asn"],
                                "sign_pk": m["sign_pk"]},
                   "proof": proof, "record": rec, "disputes": count, "decided_at": now_iso()}
        seq = self._publish("resolution", content, current)
        d["status"] = "opened"
        d["opened_member"] = m["member_id"]
        d["resolution_seq"] = seq
        self.state.save()
        self.log(f"report seq {entry['seq']} opened after {count} dispute(s)")
        self.trace("open", peer="-", kind="escrow-opening", identity=f"reporter = {m['member_id']}",
                   content="only the disputed report; DLEQ proof published",
                   note=f"resolution at seq {seq}")


if __name__ == "__main__":
    main_for(Arbiter)
