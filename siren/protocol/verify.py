"""Member-side verification pipeline.

Every member independently processes the broker log, entry by entry, in
log order.  Nothing is trusted on the word of the broker: for every entry

 1. log integrity  - consecutive sequence numbers, valid TSA token over
                     H(seq, kind, body), strictly increasing TSA serials and
                     times (the broker cannot reorder, drop or alter entries
                     without detection);
 2. roster entries - FC signature, epoch = previous + 1, hash chained;
 3. messages       - epoch of the message == epoch active at that log
                     position (strict: revoked members and stale replays are
                     rejected), decryption with our own wrap, key
                     commitment, inner fields bound to the envelope, TSA
                     beacon freshness window, strict schema validation, ring
                     == roster of the epoch, SLRS signature (+ escrow for
                     reports);
 4. state rules    - unique report_id (first time-stamp wins, later copies
                     are replays), corroboration of an existing report,
                     tag != reporter tag (no self corroboration), tag not
                     seen before for that report (no double corroboration);
 5. arbiter notices/resolutions - Arbiter signature, DLEQ proof that the
                     escrow of the disputed report opens to the announced key,
                     signed enrollment record of that key.

All members therefore compute exactly the same view (same accepted
reports, same corroboration counts, same dispute outcomes).
"""

from __future__ import annotations

import json

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from ..crypto import hybrid, ringsig, timestamp, zkp
from ..crypto.ec import B, GroupError, Point
from ..util import b64d, b64e, canon, parse_iso, seconds_between
from . import messages as M
from . import records
from . import roster as R


class Rejected(Exception):
    """Message is well-formed in the log but must not be accepted."""


class NotRecipient(Rejected):
    """We were not a member of that epoch (joined later): unreadable by design."""


class LogIntegrityError(Exception):
    """The log entry itself is corrupt (tampering / reordering)."""


class TrustContext:
    """Public keys and parameters every verifier needs (from the bundle)."""

    def __init__(self, bundle):
        s = bundle.data["services"]
        self.params = bundle.params
        self.federation = self.params["federation"]
        self.tsa_pk = timestamp.load_ed25519_public(s["tsa"]["sign_pk"])
        self.fc_pk = timestamp.load_ed25519_public(s["fc"]["roster_pk"])
        self.arbiter_pk = timestamp.load_ed25519_public(s["arbiter"]["sign_pk"])
        self.escrow_pk = Point.from_b64(s["arbiter"]["escrow_pk"])
        self.arbiter_enc_pk = b64d(s["arbiter"]["enc_pk"])
        self.window = float(self.params["freshness_window_s"])
        self.skew = float(self.params["clock_skew_s"])
        self.max_content = int(self.params["max_content_bytes"])


# --------------------------------------------------------------------------
# Stateless checks
# --------------------------------------------------------------------------

def check_beacon(ctx: TrustContext, beacon, ref_time: str) -> None:
    if not isinstance(beacon, dict) or beacon.get("kind") != "beacon":
        raise Rejected("missing TSA freshness beacon")
    if not timestamp.verify_token(beacon, ctx.tsa_pk):
        raise Rejected("invalid TSA beacon signature")
    age = seconds_between(beacon["gen_time"], ref_time)
    if age < -ctx.skew:
        raise Rejected("beacon is newer than the time-stamp (impossible ordering)")
    if age > ctx.window:
        raise Rejected(f"stale message: created {age:.0f}s before being time-stamped "
                       f"(limit {ctx.window:.0f}s) - replay?")


_INNER_FIELDS = {"type", "epoch", "ring", "beacon", "kc", "content", "sig"}


def check_inner(ctx: TrustContext, inner: dict, *, epoch: int, roster: dict, kc: str,
                ref_time: str) -> tuple[str, dict, ringsig.SLRSignature]:
    """Type-independent checks + signature verification for reports and
    corroborations.  Returns (type, content, signature)."""
    if not isinstance(inner, dict) or set(inner) != _INNER_FIELDS:
        raise Rejected("malformed inner message")
    mtype = inner["type"]
    if mtype not in M.INNER_TYPES:
        raise Rejected(f"unknown message type {mtype!r}")
    if inner["epoch"] != epoch:
        raise Rejected("inner epoch differs from envelope epoch")
    if inner["ring"] != R.ring_hash(roster):
        raise Rejected("signature ring is not the active roster of the epoch")
    if inner["kc"] != kc:
        raise Rejected("inner message not bound to this envelope (cut-and-paste/replay)")
    check_beacon(ctx, inner["beacon"], ref_time)
    content = inner["content"]
    try:
        if mtype == "report":
            M.validate_report(content, ctx.max_content)
            end = content["observation_period"]["end"]
            if seconds_between(ref_time, end) > ctx.skew:
                raise Rejected("observation period ends after the time-stamp")
        else:
            M.validate_corroboration(content)
    except M.SchemaError as exc:
        raise Rejected(f"schema violation: {exc}") from None
    try:
        sig = ringsig.SLRSignature.from_dict(inner["sig"])
    except (GroupError, KeyError, TypeError, ValueError):
        raise Rejected("malformed signature") from None
    msg = M.signing_message(mtype, epoch, inner["ring"], inner["beacon"], kc, content)
    scope = M.corroboration_scope(ctx.federation, content["report_id"])
    escrow = ctx.escrow_pk if mtype == "report" else None
    if mtype == "corroboration" and sig.has_escrow:
        raise Rejected("corroborations must not carry identity escrow")
    if not ringsig.verify(msg, R.ring(roster), scope, sig, escrow_pk=escrow):
        raise Rejected("invalid ring signature (not produced by an active member, "
                       "forged, tampered, or escrow does not match the signer)")
    return mtype, content, sig


_DISPUTE_FIELDS = {"type", "epoch", "ring", "beacon", "kc", "content", "sig"}


def check_dispute(ctx: TrustContext, inner: dict, *, roster: dict, ref_time: str
                  ) -> tuple[dict, ringsig.SLRSignature]:
    if not isinstance(inner, dict) or set(inner) != _DISPUTE_FIELDS or inner["type"] != "dispute":
        raise Rejected("malformed dispute")
    if inner["epoch"] != roster["epoch"]:
        raise Rejected("dispute epoch is not the active epoch")
    if inner["ring"] != R.ring_hash(roster):
        raise Rejected("dispute ring is not the active roster")
    check_beacon(ctx, inner["beacon"], ref_time)
    c = inner["content"]
    if (not isinstance(c, dict) or set(c) != {"report_id", "report_seq", "report_envelope_hash",
                                               "reason", "evidence_key"}
            or not isinstance(c["reason"], str) or len(c["reason"]) > 1000):
        raise Rejected("malformed dispute content")
    sig = ringsig.SLRSignature.from_dict(inner["sig"])
    msg = M.signing_message("dispute", inner["epoch"], inner["ring"], inner["beacon"], "", c)
    scope = M.dispute_scope(ctx.federation, c["report_id"])
    if sig.has_escrow or not ringsig.verify(msg, R.ring(roster), scope, sig):
        raise Rejected("invalid dispute signature")
    return c, sig


def arbiter_sign_payload(mtype: str, epoch: int, kc: str, content: dict) -> bytes:
    return b"SIREN/arbiter/v1" + canon({"type": mtype, "epoch": epoch, "kc": kc,
                                        "content": content})


def opening_context(report_id: str, report_seq: int, envelope_hash: str) -> bytes:
    return canon({"report_id": report_id, "report_seq": report_seq,
                  "envelope_hash": envelope_hash})


def verify_resolution(ctx: TrustContext, res: dict, report: dict, roster_of_report: dict) -> str | None:
    """Return None if the resolution is valid for ``report``, else a reason."""
    try:
        if res["report_seq"] != report["seq"] or res["report_envelope_hash"] != report["envelope_hash"]:
            return "resolution refers to a different log entry"
        rep = res["reporter"]
        P = Point.from_b64(rep["sign_pk"])
        e1 = Point.from_b64(report["escrow"]["e1"])
        e2 = Point.from_b64(report["escrow"]["e2"])
        context = opening_context(report["report_id"], report["seq"], report["envelope_hash"])
        if not zkp.dleq_verify(B, ctx.escrow_pk, e1, e2 - P, context, res["proof"]):
            return "DLEQ proof of correct opening is invalid"
        m = R.member_by_sign_pk(roster_of_report, rep["sign_pk"])
        if m is None or m["member_id"] != rep["member_id"]:
            return "opened key is not a member of the report's epoch"
        rec = res["record"]
        if rec["core"]["sign_pk"] != rep["sign_pk"] or rec["core"]["member_id"] != rep["member_id"]:
            return "enrollment record does not match"
        if not records.verify(rec, ctx.fc_pk):
            return "enrollment record signatures invalid"
        return None
    except (GroupError, KeyError, TypeError, ValueError) as exc:
        return f"malformed resolution ({exc})"


# --------------------------------------------------------------------------
# Stateful feed processing
# --------------------------------------------------------------------------

_ENV_FIELDS = {"v", "epoch", "token", "enc"}
_ENC_FIELDS = {"eph", "wraps", "nonce", "ct", "kc"}


class FeedProcessor:
    """Processes the broker log for one member (or for an auditor)."""

    def __init__(self, ctx: TrustContext, member_id: str | None, enc_sk: bytes | None,
                 state: dict | None = None):
        self.ctx = ctx
        self.member_id = member_id
        self.enc_sk = enc_sk
        s = state or {}
        self.rosters: dict[int, dict] = {int(k): v for k, v in s.get("rosters", {}).items()}
        self.current_epoch: int = s.get("current_epoch", 0)
        self.last_seq: int = s.get("last_seq", 0)
        self.last_tst: dict | None = s.get("last_tst")
        self.reports: dict[str, dict] = s.get("reports", {})
        self.order: list[str] = s.get("order", [])
        self.results: list[dict] = s.get("results", [])
        self.envelopes: dict[str, int] = s.get("envelopes", {})

    def to_state(self) -> dict:
        return {"rosters": {str(k): v for k, v in self.rosters.items()},
                "current_epoch": self.current_epoch, "last_seq": self.last_seq,
                "last_tst": self.last_tst, "reports": self.reports, "order": self.order,
                "results": self.results, "envelopes": self.envelopes}

    @property
    def roster(self) -> dict | None:
        return self.rosters.get(self.current_epoch)

    # ------------------------------------------------------------------
    def process(self, entry: dict) -> dict:
        res = {"seq": entry.get("seq"), "kind": entry.get("kind"), "status": "accepted",
               "type": None, "report_id": None, "reason": "",
               "time": (entry.get("tst") or {}).get("gen_time")}
        try:
            self._check_log(entry)
        except LogIntegrityError as exc:
            res.update(status="integrity-error", reason=str(exc))
            return res  # not recorded: the entry is not part of our log
        try:
            kind = entry["kind"]
            if kind == "roster":
                self._roster(entry, res)
            elif kind == "anon":
                self._anon(entry, res)
            elif kind == "arbiter":
                self._arbiter(entry, res)
            else:
                raise Rejected("unknown entry kind")
        except NotRecipient as exc:
            res.update(status="not-recipient", reason=str(exc))
        except Rejected as exc:
            res.update(status="rejected", reason=str(exc))
        except (KeyError, TypeError, ValueError, AttributeError, GroupError) as exc:
            res.update(status="rejected", reason=f"malformed message ({type(exc).__name__})")
        self.results.append(res)
        return res

    def _check_log(self, entry: dict) -> None:
        try:
            seq, kind, body, tst = entry["seq"], entry["kind"], entry["body"], entry["tst"]
        except (KeyError, TypeError):
            raise LogIntegrityError("malformed log entry") from None
        if seq != self.last_seq + 1:
            raise LogIntegrityError(f"sequence gap or reordering (expected {self.last_seq + 1}, got {seq})")
        if not timestamp.verify_token(tst, self.ctx.tsa_pk, imprint=M.entry_imprint(seq, kind, body)):
            raise LogIntegrityError("TSA time-stamp token invalid or does not match the entry")
        if self.last_tst is not None:
            if tst["serial"] <= self.last_tst["serial"]:
                raise LogIntegrityError("TSA serial not increasing (reordering)")
            if parse_iso(tst["gen_time"]) < parse_iso(self.last_tst["gen_time"]):
                raise LogIntegrityError("TSA time going backwards")
        self.last_seq = seq
        self.last_tst = tst

    def _roster(self, entry, res):
        ro = entry["body"]
        res["type"] = "roster"
        if not R.verify(ro, self.ctx.fc_pk):
            raise Rejected("roster signature invalid")
        if ro.get("federation") != self.ctx.federation:
            raise Rejected("roster for another federation")
        if ro["epoch"] != self.current_epoch + 1:
            raise Rejected("roster epoch out of sequence")
        prev = R.roster_hash(self.rosters[self.current_epoch]) if self.current_epoch else R.GENESIS
        if ro["prev_hash"] != prev:
            raise Rejected("roster chain broken")
        self.rosters[ro["epoch"]] = ro
        self.current_epoch = ro["epoch"]
        res["reason"] = f"epoch {ro['epoch']}: {ro['reason']} ({len(ro['members'])} active members)"

    def _open(self, body) -> tuple[dict, dict, bytes, int]:
        if not isinstance(body, dict) or not isinstance(body.get("enc"), dict):
            raise Rejected("malformed envelope")
        epoch = body.get("epoch")
        if epoch != self.current_epoch:
            raise Rejected(f"envelope for epoch {epoch} but epoch {self.current_epoch} is active "
                           f"(stale, replayed or revoked sender)")
        ro = self.rosters[epoch]
        if len(body["enc"].get("wraps", [])) != len(ro["members"]):
            raise Rejected("recipient list does not match the roster")
        idx = R.index_of(ro, self.member_id) if self.member_id else None
        if idx is None or self.enc_sk is None:
            raise NotRecipient("not a recipient of this message (not an active member in that epoch)")
        try:
            pt, k = hybrid.open_multi(body["enc"], idx, self.enc_sk, M.header_aad(epoch))
        except hybrid.DecryptionError as exc:
            raise Rejected(f"decryption failed: {exc}") from None
        try:
            inner = json.loads(pt)
        except ValueError:
            raise Rejected("inner message is not JSON") from None
        return inner, ro, k, epoch

    def _anon(self, entry, res):
        body = entry["body"]
        if set(body) != _ENV_FIELDS or set(body["enc"]) != _ENC_FIELDS:
            raise Rejected("malformed envelope")
        env_hash = M.envelope_hash(body)
        if env_hash in self.envelopes:
            raise Rejected("duplicate envelope (replay)")
        inner, ro, k, epoch = self._open(body)
        ref = entry["tst"]["gen_time"]
        mtype, content, sig = check_inner(self.ctx, inner, epoch=epoch, roster=ro,
                                          kc=body["enc"]["kc"], ref_time=ref)
        res["type"] = mtype
        rid = content["report_id"]
        res["report_id"] = rid
        if mtype == "report":
            if rid in self.reports:
                raise Rejected("report_id already published earlier (replay / duplicate) - "
                               "first time-stamp wins")
            self.reports[rid] = {
                "report_id": rid, "seq": entry["seq"], "time": ref,
                "tst_serial": entry["tst"]["serial"], "epoch": epoch,
                "envelope_hash": env_hash, "content": content,
                "tag": sig.tag.to_b64(),
                "escrow": {"e1": sig.e1.to_b64(), "e2": sig.e2.to_b64()},
                "key": b64e(k),  # content key, kept locally (needed to dispute)
                "corroborations": [], "dispute": None, "resolution": None,
            }
            self.order.append(rid)
            res["reason"] = f"{content['incident_type']} / {content['severity']}"
        else:
            rep = self.reports.get(rid)
            if rep is None:
                raise Rejected("corroboration of an unknown report")
            tag = sig.tag.to_b64()
            if tag == rep["tag"]:
                raise Rejected("self-corroboration: linkability tag equals the reporter's tag")
            if any(c["tag"] == tag for c in rep["corroborations"]):
                raise Rejected("double corroboration: this member already corroborated the report")
            rep["corroborations"].append({"seq": entry["seq"], "time": ref, "tag": tag,
                                          "comment": content.get("comment", "")})
            res["reason"] = f"now {len(rep['corroborations'])} independent corroboration(s)"
        self.envelopes[env_hash] = entry["seq"]

    def _arbiter(self, entry, res):
        body = entry["body"]
        if set(body) != _ENV_FIELDS or body.get("token") is not None:
            raise Rejected("malformed arbiter envelope")
        inner, ro, k, epoch = self._open(body)
        if (not isinstance(inner, dict) or set(inner) != {"type", "epoch", "kc", "content", "arbiter_sig"}
                or inner["epoch"] != epoch or inner["kc"] != body["enc"]["kc"]):
            raise Rejected("malformed arbiter message")
        try:
            self.ctx.arbiter_pk.verify(b64d(inner["arbiter_sig"]),
                                       arbiter_sign_payload(inner["type"], epoch, inner["kc"],
                                                            inner["content"]))
        except (InvalidSignature, ValueError):
            raise Rejected("Arbiter signature invalid") from None
        c = inner["content"]
        res["type"] = inner["type"]
        res["report_id"] = c.get("report_id")
        rep = self.reports.get(c.get("report_id"))
        if rep is None:
            raise Rejected("arbiter message about an unknown report")
        if inner["type"] == "dispute_notice":
            rep["dispute"] = {"disputes": c["disputes"], "threshold": c["threshold"],
                              "status": c["status"], "time": entry["tst"]["gen_time"]}
            res["reason"] = f"{c['disputes']}/{c['threshold']} dispute(s)"
        elif inner["type"] == "resolution":
            why = verify_resolution(self.ctx, c, rep, self.rosters[rep["epoch"]])
            if why:
                raise Rejected(f"invalid resolution: {why}")
            rep["resolution"] = {"member_id": c["reporter"]["member_id"],
                                 "name": c["reporter"]["name"], "asn": c["reporter"]["asn"],
                                 "sign_pk": c["reporter"]["sign_pk"],
                                 "decided_at": c["decided_at"], "disputes": c["disputes"],
                                 "verified": True, "seq": entry["seq"]}
            if rep["dispute"]:
                rep["dispute"]["status"] = "opened"
            res["reason"] = f"reporter identified: {c['reporter']['member_id']} (proof verified)"
        else:
            raise Rejected("unknown arbiter message type")

    # ------------------------------------------------------------------
    def summary(self) -> list[dict]:
        out = []
        for rid in self.order:
            r = self.reports[rid]
            out.append({"report_id": rid, "seq": r["seq"], "time": r["time"],
                        "tst_serial": r["tst_serial"], "epoch": r["epoch"],
                        "content": r["content"], "corroborations": len(r["corroborations"]),
                        "dispute": r["dispute"], "resolution": r["resolution"]})
        return out
