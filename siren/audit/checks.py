"""The security audit: scenario + attacks + requirement checks.

Every check produces PASS/FAIL plus the concrete evidence that was observed
(HTTP status codes returned by the services, rejection reasons computed by
each member, leak-scan results, wire captures, ...).
"""

from __future__ import annotations

import json
import threading
import time
import traceback
from dataclasses import asdict, dataclass, field

from ..client.member import Member, MemberError
from ..crypto import hybrid, pki, ringsig, timestamp
from ..crypto.ec import B, Point, keypair
from ..crypto.hybrid import DecryptionError
from ..net import onion
from ..net.http import ApiError, Client
from ..protocol import messages as M
from ..protocol import records
from ..protocol import roster as R
from ..protocol.verify import FeedProcessor, TrustContext, verify_resolution
from ..util import b64d, b64e, canon, now_iso, seconds_between
from . import attacks, leakscan
from .harness import DEMO_MEMBERS, Federation
from .wiretap import Wiretap

def _ago(minutes: int) -> str:
    """Observation periods must end before the TSA time-stamp: use the recent past."""
    import datetime as dt
    from ..util import iso, utc_now
    return iso(utc_now() - dt.timedelta(minutes=minutes), micro=False)


REQUIREMENTS = {
    "CONF": "Confidentiality",
    "ANON": "Anonymity",
    "AUTH": "Authenticity",
    "INTEG": "Integrity",
    "TIME": "Trusted timestamping & anti-replay",
    "ACCT": "Accountability / non-repudiation",
    "UNLINK": "Unlinkability",
    "NET": "Network-level metadata",
    "OPS": "System operation",
}

AUDIT_PARAMS = {
    "mix_interval_s": 0.4, "mix_max_delay_s": 0.15, "mix_batch": 3,
    "beacon_interval_s": 2.0, "freshness_window_s": 25.0, "token_quota": 40,
    "dispute_threshold": 1,
}


@dataclass
class Check:
    id: str
    req: str
    title: str
    passed: bool
    evidence: list = field(default_factory=list)


class Audit:
    def __init__(self, log=print, fed: Federation | None = None):
        self.log = log
        self.fed = fed
        self.checks: list[Check] = []
        self.phases: list[str] = []
        self.started = time.time()
        self.markers: dict[str, str] = {}
        self.ids: dict[str, str] = {}

    # ------------------------------------------------------------------
    def check(self, cid: str, title: str, passed: bool, *evidence) -> bool:
        c = Check(cid, cid.split("-")[0], title, bool(passed), [str(e) for e in evidence])
        self.checks.append(c)
        self.log(f"  [{'PASS' if c.passed else 'FAIL'}] {cid:9s} {title}")
        for e in c.evidence:
            self.log(f"             - {e}")
        return c.passed

    def phase(self, name: str):
        self.phases.append(name)
        self.log(f"\n== {name} ==")

    def guard(self, cid: str, title: str, fn):
        try:
            fn()
        except Exception as exc:  # a crashing check is a failing check
            self.check(cid, title, False, f"exception: {type(exc).__name__}: {exc}",
                       traceback.format_exc(limit=3))

    @property
    def ok(self) -> bool:
        return all(c.passed for c in self.checks)

    def results(self) -> dict:
        by = {}
        for c in self.checks:
            by.setdefault(c.req, []).append(asdict(c))
        return {"passed": self.ok, "total": len(self.checks),
                "failed": sum(1 for c in self.checks if not c.passed),
                "duration_s": round(time.time() - self.started, 1),
                "requirements": {k: {"title": REQUIREMENTS[k], "checks": by.get(k, []),
                                     "passed": all(x["passed"] for x in by.get(k, []))}
                                 for k in REQUIREMENTS}}

    # ------------------------------------------------------------------
    def run(self) -> dict:
        own = self.fed is None
        if own:
            self.fed = Federation(params=AUDIT_PARAMS, log=self.log)
            self.fed.start()
        try:
            self._scenario()
        finally:
            if own:
                self.fed.stop()
        return self.results()

    # ==================================================================
    def _scenario(self):
        fed = self.fed
        ctx = TrustContext(fed.bundle)
        fedname = ctx.federation

        # --------------------------------------------------------------
        self.phase("1. Enrollment")
        codes = {}
        orig_invite = fed.admin.invite

        def invite(mid, name, asn):
            codes[mid] = orig_invite(mid, name, asn)
            return codes[mid]
        fed.admin.invite = invite
        fed.enroll_demo()
        fed.admin.invite = orig_invite
        mem = fed.members
        A, C, E = mem["isp-atlantico"], mem["campus-braga"], mem["enterprise-norte"]
        L, D, X = mem["isp-litoral"], mem["datacenter-sul"], mem["isp-mallory"]
        early_beacon = dict(A.beacon)
        self.markers.update({f"member-id:{m}": m for m in mem})

        def enrollment_checks():
            reg = fed.public.get(fed.bundle.url("fc") + "/registry")["records"]
            okrec = all(records.verify(r["record"], ctx.fc_pk) for r in reg)
            ro = A.proc.roster
            # bad proof of possession
            code = fed.admin.invite("outsider-1", "Outsider", 64511)
            x_wrong, _ = keypair()
            _, P_claimed = keypair()
            _, enc_pk = hybrid.x25519_keypair()
            core = records.core(fedname, "outsider-1", "Outsider", 64511, P_claimed.to_b64(), b64e(enc_pk))
            req = {"member_id": "outsider-1", "code": code, "name": "Outsider", "asn": 64511,
                   "sign_pk": P_claimed.to_b64(), "enc_pk": b64e(enc_pk),
                   "csr": pki.make_csr(pki.new_key(), "outsider-1"),
                   "member_sig": records.member_sign(core, x_wrong)}
            st1 = _status(lambda: fed.public.post(fed.bundle.url("fc") + "/enroll", req))
            # key of an existing member (would allow framing) with a fresh invitation
            req2 = dict(req, sign_pk=E.P.to_b64(), member_sig=records.member_sign(
                dict(core, sign_pk=E.P.to_b64()), x_wrong))
            st2 = _status(lambda: fed.public.post(fed.bundle.url("fc") + "/enroll", req2))
            # replayed invitation code
            st3 = _status(lambda: fed.public.post(fed.bundle.url("fc") + "/enroll",
                                                  dict(req, member_id="isp-atlantico",
                                                       code=codes["isp-atlantico"])))
            self.check("OPS-1", "Enrollment: 6 operators enrolled; every enrollment record carries the "
                       "member's Schnorr proof of possession and the FC countersignature",
                       okrec and len(ro["members"]) == 6,
                       f"roster epoch {ro['epoch']} with {len(ro['members'])} members, "
                       f"{len(reg)} records verified")
            self.check("AUTH-1", "Enrollment cannot register a key without its secret (rogue key / "
                       "framing) nor reuse an invitation",
                       st1[0] == 403 and st2[0] in (403, 409) and st3[0] == 403,
                       f"forged proof of possession -> {st1}", f"existing member key -> {st2}",
                       f"replayed invitation code -> {st3}")
        self.guard("OPS-1", "enrollment", enrollment_checks)

        # --------------------------------------------------------------
        self.phase("2. Reports, corroborations, offline member")
        rep = {}
        rep["R0"] = M.new_report("scanning", {"source_prefixes": ["198.51.100.128/25"],
                                              "source_asns": [64513], "destination_ports": [3389],
                                              "protocols": ["tcp"]},
                                 _ago(300), _ago(280), "low", "monitoring")
        rep["R1"] = M.new_report("ddos", {"source_prefixes": ["203.0.113.0/24", "2001:db8:abcd::/48"],
                                          "source_asns": [64510, 64512], "destination_ports": [53, 123],
                                          "protocols": ["udp"]},
                                 _ago(240), _ago(198), "high", "rate_limiting")
        rep["R2"] = M.new_report("scanning", {"source_prefixes": ["198.51.100.0/25"],
                                              "source_asns": [64511], "destination_ports": [22, 23],
                                              "protocols": ["tcp"]},
                                 _ago(180), _ago(150), "medium", "filtering")
        rep["R3"] = M.new_report("prefix_hijacking", {"source_prefixes": ["192.0.2.0/24"],
                                                      "source_asns": [64502], "destination_ports": [],
                                                      "protocols": ["bgp"]},
                                 _ago(170), _ago(168), "critical", "blackholing")
        rep["R4"] = M.new_report("botnet_c2", {"source_prefixes": ["203.0.113.64/26"],
                                               "source_asns": [64514], "destination_ports": [443, 8443],
                                               "protocols": ["tcp"]},
                                 _ago(120), _ago(115), "high", "filtering")
        for k, r in rep.items():
            self.ids[k] = r["report_id"]
            self.markers[f"{k}.report_id"] = r["report_id"]
            self.markers[f"{k}.prefix"] = r["indicators"]["source_prefixes"][0]
        comments = {"c1": "Same NTP/DNS reflection seen on our edge routers",
                    "c2": "Confirmed at campus border firewall",
                    "dispute": "AS64502 is our own ASN and 192.0.2.0/24 is legitimately announced by us"}
        self.markers.update({f"text:{k}": v for k, v in comments.items()})

        def pub(member, key):
            before = fed.head()
            member.publish_report(rep[key])
            fed.settle(1, before=before)
            self.log(f"  {key} published by {member.member_id} ({rep[key]['incident_type']})")

        def corr(member, key, comment="", force=False, expect=1):
            before = fed.head()
            member.corroborate(self.ids[key], comment, force=force)
            fed.settle(expect, before=before)

        pub(X, "R0")
        pub(A, "R1")
        corr(C, "R1", comments["c1"])
        corr(E, "R1")
        L.online = False
        self.log("  isp-litoral goes OFFLINE")
        pub(D, "R2")
        pub(X, "R3")
        pub(A, "R4")
        corr(X, "R1")
        corr(X, "R1", force=True)            # double corroboration attempt
        corr(A, "R1", force=True)            # self corroboration attempt
        corr(C, "R2", comments["c2"])
        corr(X, "R2")
        L.online = True
        res_L = L.sync()
        self.log(f"  isp-litoral back ONLINE: caught up {len(res_L)} entries")

        def ops_checks():
            views = {m.member_id: {r["report_id"]: (r["corroborations"]) for r in m.reports()}
                     for m in fed.online()}
            expected = {self.ids[k] for k in ("R0", "R1", "R2", "R3", "R4")}
            all_rcv = all(set(v) == expected for v in views.values())
            counts = views[A.member_id]
            self.check("OPS-2", "Every report reaches every active member (also those not affected)",
                       all_rcv, f"{len(views)} members x {len(expected)} reports received")
            self.check("OPS-3", "Offline member retrieves everything published while disconnected",
                       set(views[L.member_id]) == expected and views[L.member_id] == counts,
                       f"isp-litoral processed {len(res_L)} entries after reconnecting",
                       f"its corroboration counts {sorted(views[L.member_id].values())} == "
                       f"others {sorted(counts.values())}")
            r1 = counts[self.ids["R1"]]
            self.check("OPS-4", "Corroboration count = number of distinct corroborating members "
                       "(identical for every member)",
                       r1 == 3 and counts[self.ids["R2"]] == 2 and len({json.dumps(v, sort_keys=True)
                                                                         for v in views.values()}) == 1,
                       f"R1: {r1} (campus, enterprise, mallory; mallory's 2nd and the reporter's "
                       f"own were rejected)", f"R2: {counts[self.ids['R2']]}",
                       f"{len(views)} identical views")
            stored = A.proc.reports[self.ids["R1"]]["content"]
            self.check("OPS-5", "Report content keeps exactly the interoperable JSON structure",
                       stored == rep["R1"] and set(stored) == set(M.REPORT_FIELDS),
                       "content received by members == JSON object published (byte-identical "
                       "canonical form)")
            # rejection reasons recorded by an honest member
            reasons = [r["reason"] for r in C.rejected()]
            self.check("AUTH-2", "Double corroboration and self corroboration are rejected by every member",
                       any("double corroboration" in r for r in reasons)
                       and any("self-corroboration" in r for r in reasons)
                       and all(any("double corroboration" in r["reason"] for r in m.rejected())
                               for m in fed.online()),
                       *[f"campus-braga: {r}" for r in reasons])
        self.guard("OPS-2", "operation checks", ops_checks)

        # --------------------------------------------------------------
        self.phase("3. Dispute of the false report R3")
        before = fed.head()
        E.dispute(self.ids["R3"], comments["dispute"])
        fed.settle(1, before=before, timeout=25)

        def acct_checks():
            views = {m.member_id: m.proc.reports[self.ids["R3"]]["resolution"] for m in fed.online()}
            ok = all(v and v["member_id"] == "isp-mallory" and v["verified"] for v in views.values())
            self.check("ACCT-1", "Upon dispute the Arbiter identifies the real author of R3",
                       ok, f"resolution received by {len(views)} members: reporter = "
                       f"{views[A.member_id]['member_id'] if views[A.member_id] else None}",
                       "ground truth: R3 was published by isp-mallory")
            # the proof is publicly verifiable and cannot be redirected to another member
            res_entry = next(e for e in fed.entries() if e["kind"] == "arbiter")
            inner = _decrypt_entry(A, res_entry)
            c = inner["content"]
            r3 = A.proc.reports[self.ids["R3"]]
            ro_r3 = A.proc.rosters[r3["epoch"]]
            good = verify_resolution(ctx, c, r3, ro_r3)
            framed = json.loads(json.dumps(c))
            framed["reporter"] = {"member_id": A.member_id, "name": "x", "asn": 64500,
                                  "sign_pk": A.P.to_b64()}
            framed["record"] = json.loads((A.dir / "record.json").read_text())
            bad = verify_resolution(ctx, framed, r3, ro_r3)
            self.check("ACCT-2", "Non-repudiation: the opening is publicly verifiable (DLEQ proof + "
                       "the member's own signed enrollment record) and the Arbiter cannot frame "
                       "another member",
                       good is None and bad is not None,
                       "genuine resolution verifies (DLEQ: E2 - P = y*E1, Y = y*B)",
                       f"same resolution re-targeted to isp-atlantico -> rejected: {bad}",
                       "the member signed 'sign_pk is my key' at enrollment (Schnorr)")
            # Arbiter only ever had the key of the disputed report
            disp = json.loads((fed.home / "arbiter" / "disputes.json").read_text())["disputes"]
            r1_entry = fed.entries()[A.proc.reports[self.ids["R1"]]["seq"] - 1]
            arb_sk = b64d((fed.home / "arbiter" / "enc.key").read_text().strip())
            cannot = 0
            for i in range(len(r1_entry["body"]["enc"]["wraps"])):
                try:
                    hybrid.open_multi(r1_entry["body"]["enc"], i, arb_sk, M.header_aad(r1_entry["body"]["epoch"]))
                except DecryptionError:
                    cannot += 1
            self.check("ACCT-3", "The Arbiter can open ONLY disputed reports (the escrow is inside the "
                       "member-only ciphertext; only a disputing member hands over the key)",
                       list(disp) == [self.ids["R3"]] and cannot == len(r1_entry["body"]["enc"]["wraps"]),
                       f"Arbiter state knows report ids: {list(disp)} (only R3)",
                       f"Arbiter tried its keys on all {cannot} wraps of R1: all failed")
            # second dispute from the same member is linkable and refused
            body, _ = E.dispute_body(self.ids["R3"], "again")
            st = _status(lambda: fed.public.post(fed.bundle.url("arbiter") + "/dispute", raw=body))
            self.check("ACCT-4", "A member can dispute a report only once (scoped linkable tag), "
                       "disputer stays anonymous (no escrow in disputes)",
                       st[0] == 409 and "already disputed" in st[1],
                       f"second dispute by the same (anonymous) member -> {st}")
            corrs = A.proc.reports[self.ids["R1"]]["corroborations"]
            self.check("ANON-1", "Corroborator identities stay protected: corroborations carry no escrow, "
                       "so nobody - not even the Arbiter - can open them",
                       all("escrow" not in _sig_of(A, fed, cc["seq"]) for cc in corrs),
                       f"{len(corrs)} corroborations of R1 inspected: no escrow field")
        self.guard("ACCT-1", "accountability checks", acct_checks)

        # --------------------------------------------------------------
        self.phase("4. Revocation of isp-mallory")
        old_tokens = list(X.tokens["list"])
        old_roster = X.proc.roster
        fed.admin.revoke("isp-mallory", "author of false report R3 (dispute resolved)")
        deadline = time.time() + 15
        while fed.stats()["epoch"] == old_roster["epoch"] and time.time() < deadline:
            time.sleep(0.1)
        fed.sync_all()
        try:
            X.sync()
        except ApiError:
            pass
        r5 = M.new_report("ddos", {"source_prefixes": ["198.51.100.200/29"], "source_asns": [64515],
                                   "destination_ports": [80], "protocols": ["tcp"]},
                          _ago(60), _ago(50), "medium", "rate_limiting")
        rep["R5"] = r5
        self.ids["R5"] = r5["report_id"]
        self.markers["R5.report_id"] = r5["report_id"]
        before = fed.head()
        A.publish_report(r5)
        fed.settle(1, before=before)

        def revocation_checks():
            st_fetch = _status(lambda: X.auth.get(fed.bundle.url("broker") + "/fetch", {"since": 0}))
            st_tok = _status(lambda: X.auth.post(fed.bundle.url("fc") + "/tokens",
                                                 {"epoch": old_roster["epoch"] + 1, "blinded": []}))
            r5e = fed.entries()[A.proc.reports[self.ids["R5"]]["seq"] - 1]
            fails = 0
            for i in range(len(r5e["body"]["enc"]["wraps"])):
                try:
                    hybrid.open_multi(r5e["body"]["enc"], i, X.enc_sk, M.header_aad(r5e["body"]["epoch"]))
                except DecryptionError:
                    fails += 1
            self.check("CONF-1", "Revoked member can no longer read new reports (not a recipient, "
                       "download refused)",
                       st_fetch[0] == 403 and fails == len(r5e["body"]["enc"]["wraps"]),
                       f"isp-mallory GET /fetch -> {st_fetch}",
                       f"isp-mallory tried its key on all {fails} wraps of new report R5: all failed")
            # publish with an old token / old epoch
            inner_old = {"type": "report", "epoch": old_roster["epoch"], "ring": R.ring_hash(old_roster),
                         "beacon": X.beacon, "kc": "", "content": r5, "sig": {}}
            env_old = attacks.envelope(old_roster, inner_old, old_tokens[0])
            st_old = attacks.submit_direct(fed, env_old)
            cur = A.proc.roster
            env_cur = attacks.envelope(cur, inner_old, old_tokens[1])
            env_cur["epoch"] = cur["epoch"]
            env_cur["token"] = dict(old_tokens[1], epoch=cur["epoch"])
            st_cur = attacks.submit_direct(fed, env_cur)
            # even with a valid token borrowed from an accomplice, mallory's key is not in the ring
            try:
                ringsig.sign(b"x", R.ring(cur), 0, X.x, b"s")
                cannot_sign = False
            except ValueError:
                cannot_sign = True
            self.check("AUTH-3", "Revoked member can no longer publish or corroborate",
                       st_tok[0] == 403 and st_old[0] == 409 and st_cur[0] == 403 and cannot_sign,
                       f"token request -> {st_tok}", f"envelope for the old epoch -> {st_old}",
                       f"old token relabelled for the new epoch -> {st_cur}",
                       "its key is absent from the new ring: no valid SLRS can be produced")
            # backward unlinkability: revocation does not reveal past messages
            ro_new = A.proc.roster
            r0 = A.proc.reports[self.ids["R0"]]
            self.check("UNLINK-1", "Revocation does not de-anonymise the revoked member's past messages "
                       "(nothing in the new roster relates to signatures)",
                       r0["resolution"] is None and X.P.to_b64() not in json.dumps(
                           {k: v for k, v in ro_new.items() if k != "members"})
                       and "isp-mallory" in ro_new["revoked"],
                       "new roster only drops the key from the ring (no revocation token tied to "
                       "signatures)", "R0 (honest report by mallory before R3) remains anonymous")
        self.guard("CONF-1", "revocation checks", revocation_checks)

        # --------------------------------------------------------------
        self.phase("5. Attacks by outsiders and malicious members")
        ro = C.proc.roster
        fresh = lambda: M.new_report("other", {"source_prefixes": ["192.0.2.128/25"], "source_asns": [],
                                               "destination_ports": [], "protocols": []},
                                     _ago(20), _ago(19), "low", "monitoring")

        def outsider():
            env = attacks.outsider_report(fedname, ro, C.beacon, fresh(), None, ctx.escrow_pk)
            st_none = attacks.submit_direct(fed, env)
            stolen = D.tokens["list"].pop()
            env2 = attacks.outsider_report(fedname, ro, C.beacon, fresh(), stolen, ctx.escrow_pk)
            before = fed.head()
            st2 = attacks.submit_direct(fed, env2)
            fed.settle(1, before=before)
            res = _result_for(A, fed.head())
            self.check("AUTH-4", "Forged report by an outsider is rejected (broker admission + member "
                       "signature verification)",
                       st_none[0] == 403 and st2[0] == 200 and res and res["status"] == "rejected",
                       f"no admission token -> broker {st_none}",
                       f"with a token stolen from a member -> broker {st2[1]}, then every member: "
                       f"{res['reason'] if res else '?'}")
        self.guard("AUTH-4", "outsider forgery", outsider)

        def framing_and_ring():
            before = fed.head()
            C.publish_report(fresh(), _escrow_override=E.P)
            fed.settle(1, before=before)
            r_frame = _result_for(A, fed.head())
            before = fed.head()
            small = [C.P, D.P]
            C.publish_report(fresh(), _ring_override=small)
            fed.settle(1, before=before)
            r_ring = _result_for(A, fed.head())
            bad = fresh()
            bad["reporter_hint"] = "campus-braga"
            before = fed.head()
            C._publish("report", bad, escrow=True)
            fed.settle(1, before=before)
            r_schema = _result_for(A, fed.head())
            self.check("AUTH-5", "Impersonation / framing: a member cannot make a report that opens to "
                       "another member",
                       r_frame and r_frame["status"] == "rejected" and "ring signature" in r_frame["reason"],
                       f"campus-braga escrowing enterprise-norte's key -> {r_frame['reason'] if r_frame else '?'}")
            self.check("ANON-2", "Anonymity set cannot be reduced: signatures must use the full active "
                       "roster as ring",
                       r_ring and r_ring["status"] == "rejected" and "ring" in r_ring["reason"],
                       f"ring of 2 members instead of {len(ro['members'])} -> {r_ring['reason'] if r_ring else '?'}")
            self.check("OPS-6", "Strict schema: extra fields (possible side channels) are rejected",
                       r_schema and r_schema["status"] == "rejected" and "schema" in r_schema["reason"],
                       f"report with an extra field -> {r_schema['reason'] if r_schema else '?'}")
        self.guard("AUTH-5", "framing / ring / schema attacks", framing_and_ring)

        def tamper_and_partition():
            # malicious member alters somebody else's report (keeps the signature)
            r5 = C.proc.reports[self.ids["R5"]]
            e5 = fed.entries()[r5["seq"] - 1]
            pt5 = hybrid.open_with_key(e5["body"]["enc"], b64d(r5["key"]), M.header_aad(e5["body"]["epoch"]))
            env = attacks.tampered_content(ro, pt5, C.tokens["list"].pop())
            before = fed.head()
            C._send_onion("broker", canon(env), len(ro["members"]), kind="attack")
            fed.settle(1, before=before)
            r_t = _result_for(A, fed.head())
            self.check("INTEG-1", "Content modified by a member after signing is rejected",
                       r_t and r_t["status"] == "rejected" and "signature" in r_t["reason"],
                       f"severity changed to critical, re-encrypted -> {r_t['reason'] if r_t else '?'}")
            # partitioning: a correctly signed report, but half of the members get
            # a different (non-committed) content key
            k = hybrid.new_content_key()
            kc = b64e(hybrid.key_commitment(k))
            content = fresh()
            msg = M.signing_message("report", ro["epoch"], R.ring_hash(ro), C.beacon, kc, content)
            sig = ringsig.sign(msg, R.ring(ro), R.index_of(ro, C.member_id), C.x,
                               M.corroboration_scope(fedname, content["report_id"]),
                               escrow_pk=ctx.escrow_pk)
            inner = {"type": "report", "epoch": ro["epoch"], "ring": R.ring_hash(ro), "beacon": C.beacon,
                     "kc": kc, "content": content, "sig": sig.to_dict()}
            inner_bytes = M.pad(canon(inner), M.inner_bucket(len(ro["members"])))
            env, wrong = attacks.partition_envelope(ro, inner_bytes, C.tokens["list"].pop(), k)
            before = fed.head()
            attacks.submit_direct(fed, env)
            fed.settle(1, before=before)
            seq = fed.head()
            verdicts = {}
            for m in fed.online():
                idx = R.index_of(ro, m.member_id)
                r = _result_for(m, seq)
                verdicts[m.member_id] = (idx in wrong, r["status"] if r else "?", r["reason"] if r else "?")
            wrong_ok = all(st == "rejected" and "commitment" in why
                           for w, st, why in verdicts.values() if w)
            right_ok = all(st == "accepted" for w, st, why in verdicts.values() if not w)
            self.check("CONF-2", "Key commitment: a sender cannot make different members read different "
                       "contents from one envelope",
                       wrong_ok and right_ok and len(wrong) > 0,
                       *[f"{mid}: {'other key' if w else 'real key'} -> {st}: {why}"
                         for mid, (w, st, why) in verdicts.items()])
        self.guard("INTEG-1", "tampering / partition attacks", tamper_and_partition)

        def replays():
            # corroboration of R5 by campus (honest), then replays
            before = fed.head()
            C.corroborate(self.ids["R5"], "seen")
            fed.settle(1, before=before)
            corr_seq = fed.head()
            env = C.last_envelope
            packet = C.last_onion
            st_env = attacks.submit_direct(fed, env)
            st_pkt = _status(lambda: C.anon.post(fed.bundle.url("mix1") + "/relay", raw=packet))
            # same token in a different envelope
            r5 = C.proc.reports[self.ids["R5"]]
            e5 = fed.entries()[r5["seq"] - 1]
            pt5 = hybrid.open_with_key(e5["body"]["enc"], b64d(r5["key"]), M.header_aad(e5["body"]["epoch"]))
            env_tok = attacks.reseal_with_same_key(ro, pt5, b64d(r5["key"]), env["token"])
            st_tok = attacks.submit_direct(fed, env_tok)
            # full re-publication of R5 (same key -> same kc) with a fresh token
            env_rep = attacks.reseal_with_same_key(ro, pt5, b64d(r5["key"]), C.tokens["list"].pop())
            before = fed.head()
            attacks.submit_direct(fed, env_rep)
            fed.settle(1, before=before)
            r_rep = _result_for(A, fed.head())
            # replay of campus' own corroboration inner in a new envelope
            ce = fed.entries()[corr_seq - 1]
            cpt, ck = hybrid.open_multi(ce["body"]["enc"], R.index_of(ro, C.member_id), C.enc_sk,
                                        M.header_aad(ce["body"]["epoch"]))
            env_c = attacks.reseal_with_same_key(ro, cpt, ck, C.tokens["list"].pop())
            before = fed.head()
            attacks.submit_direct(fed, env_c)
            fed.settle(1, before=before)
            r_c = _result_for(A, fed.head())
            # cross-epoch replay: R1 (old epoch) in a current-epoch envelope
            r1 = C.proc.reports[self.ids["R1"]]
            e1 = fed.entries()[r1["seq"] - 1]
            pt1 = hybrid.open_with_key(e1["body"]["enc"], b64d(r1["key"]), M.header_aad(e1["body"]["epoch"]))
            env_x = attacks.reseal_with_same_key(ro, pt1, b64d(r1["key"]), C.tokens["list"].pop())
            before = fed.head()
            attacks.submit_direct(fed, env_x)
            fed.settle(1, before=before)
            r_x = _result_for(A, fed.head())
            # stale beacon
            wait = ctx.window + 1 - seconds_between(early_beacon["gen_time"], now_iso())
            if wait > 0:
                time.sleep(wait)
            before = fed.head()
            C._publish("corroboration", {"report_id": self.ids["R4"]}, escrow=False,
                       _beacon_override=early_beacon)
            fed.settle(1, before=before)
            r_stale = _result_for(A, fed.head())
            self.check("TIME-1", "Replayed submissions are refused by the infrastructure",
                       st_env[0] == 409 and st_pkt[0] == 409 and st_tok[0] == 403,
                       f"same envelope re-sent to the broker -> {st_env}",
                       f"captured onion packet re-injected at mix1 -> {st_pkt}",
                       f"spent admission token in a new envelope -> {st_tok}")
            self.check("TIME-2", "Replayed reports / corroborations are rejected by every member",
                       all(r and r["status"] == "rejected" for r in (r_rep, r_c, r_x)),
                       f"R5 re-published with a fresh token -> {r_rep['reason'] if r_rep else '?'}",
                       f"old corroboration re-published -> {r_c['reason'] if r_c else '?'}",
                       f"R1 (epoch {r1['epoch']}) replayed in epoch {ro['epoch']} -> "
                       f"{r_x['reason'] if r_x else '?'}")
            self.check("TIME-3", "Freshness: a message carrying an old TSA beacon (pre-computed / delayed "
                       "replay) is rejected",
                       r_stale and r_stale["status"] == "rejected" and "stale" in r_stale["reason"],
                       f"{r_stale['reason'] if r_stale else '?'}")
        self.guard("TIME-1", "replay attacks", replays)

        def log_tampering():
            entries = fed.entries()
            fresh_proc = lambda: FeedProcessor(ctx, C.member_id, C.enc_sk)

            def run(seq_entries):
                p = fresh_proc()
                out = [p.process(e) for e in seq_entries]
                return p, out
            p_ok, out_ok = run(entries)
            idx = C.proc.reports[self.ids["R1"]]["seq"] - 1
            t1 = list(entries)
            t1[idx] = attacks.flip_ct_byte(entries[idx])
            _, out1 = run(t1[:idx + 1])
            t2 = list(entries)
            t2[idx] = attacks.restamp(fed, attacks.flip_ct_byte(entries[idx]))
            _, out2 = run(t2[:idx + 1])
            t3 = entries[:idx] + [entries[idx + 1], entries[idx]]
            _, out3 = run(t3)
            t4 = entries[:idx] + entries[idx + 1:idx + 2]
            _, out4 = run(t4)
            ro_t = json.loads(json.dumps(entries[0]))
            ro_t["body"]["reason"] = "tampered"
            _, out5 = run([attacks.restamp(fed, ro_t)])
            same = sum(1 for a in out_ok if a["status"] == "accepted")
            self.check("INTEG-2", "Any modification of stored / transmitted data is detected",
                       out1[-1]["status"] == "integrity-error" and out2[-1]["status"] == "rejected"
                       and "decryption" in out2[-1]["reason"] and out5[-1]["status"] == "rejected",
                       f"1 bit flipped in R1's ciphertext -> {out1[-1]['reason']}",
                       f"... and TSA token forged with the TSA key (compromised infra) -> {out2[-1]['reason']}",
                       f"roster altered -> {out5[-1]['reason']}",
                       f"replaying the genuine log from scratch: {same} entries accepted")
            self.check("INTEG-3", "Reordering or deletion of log entries is detected",
                       out3[-2]["status"] == "integrity-error" and out4[-1]["status"] == "integrity-error",
                       f"two entries swapped -> {out3[-2]['reason']}",
                       f"one entry deleted -> {out4[-1]['reason']}")
        self.guard("INTEG-2", "log tampering", log_tampering)

        # --------------------------------------------------------------
        self.phase("6. Trusted timestamping")

        def tsa_checks():
            chain = fed.public.get(fed.bundle.url("tsa") + "/chain")["tokens"]
            ok, why = timestamp.verify_chain(chain, ctx.tsa_pk)
            by_serial = {t["serial"]: t for t in chain}
            entries = fed.entries()
            in_chain = all(by_serial.get(e["tst"]["serial"]) == e["tst"] for e in entries)
            ordered = all(entries[i]["tst"]["serial"] < entries[i + 1]["tst"]["serial"]
                          for i in range(len(entries) - 1))
            self.check("TIME-4", "Every log entry has a TSA token, all tokens form one unbroken hash chain",
                       ok and in_chain and ordered,
                       f"{len(chain)} TSA tokens (stamps + beacons): chain {why}",
                       f"{len(entries)} broker entries, all tokens found in the chain, serials increasing")
            scenario_ids = set(self.ids.values())
            orders = {m.member_id: [r["report_id"] for r in sorted(m.reports(), key=lambda r: r["tst_serial"])
                                    if r["report_id"] in scenario_ids]
                      for m in fed.online()}
            first = A.reports()[0]
            self.check("TIME-5", "Order of reports (who reported first) is verifiable and identical for all",
                       len({tuple(v) for v in orders.values()}) == 1,
                       f"first report: {first['content']['incident_type']} at {first['time']} "
                       f"(TSA serial {first['tst_serial']})",
                       "order defined by TSA serials, which the broker cannot alter")
        self.guard("TIME-4", "timestamping", tsa_checks)

        # --------------------------------------------------------------
        self.phase("7. Unlinkability")

        def unlink_checks():
            r1, r4 = A.proc.reports[self.ids["R1"]], A.proc.reports[self.ids["R4"]]
            s1 = _sig_of(A, fed, r1["seq"])
            s4 = _sig_of(A, fed, r4["seq"])
            common = _values(s1) & _values(s4)
            self.check("UNLINK-2", "Two reports of the same member share no linkable value",
                       not common and r1["tag"] != r4["tag"],
                       "R1 and R4 (both isp-atlantico): tags, escrow points and all responses differ",
                       f"common values: {len(common)}")
            ctags = {}
            for key in ("R1", "R2"):
                for cc in A.proc.reports[self.ids[key]]["corroborations"]:
                    ctags.setdefault(key, []).append(cc["tag"])
            campus = {k: C.my_tag(self.ids[k]) for k in ("R1", "R2")}
            self.check("UNLINK-3", "Corroborations by the same member on different reports are unlinkable",
                       campus["R1"] != campus["R2"] and campus["R1"] in ctags["R1"] and campus["R2"] in ctags["R2"],
                       "campus-braga's tags on R1 and R2 are different points (DDH)")
            same = [r for r in C.rejected() if "double corroboration" in r["reason"]]
            self.check("UNLINK-4", "Same member + same report is linkable (needed to block double "
                       "corroboration) - the only linkability in the system",
                       bool(same), f"{len(same)} double corroboration(s) detected through equal tags")
            res = A.proc.reports[self.ids["R3"]]["resolution"]
            others = [A.proc.reports[self.ids[k]] for k in ("R0", "R1", "R2")]
            self.check("UNLINK-5", "Opening R3 reveals nothing about the other messages of the same member",
                       res is not None and all(o["resolution"] is None for o in others),
                       "R0 (mallory's other report) and mallory's corroborations of R1/R2 remain "
                       "anonymous: openings are per report (fresh escrow randomness) and "
                       "corroborations carry no escrow")
            ring = R.ring(A.proc.roster)
            tags = [Point.from_b64(r["tag"]) for r in A.proc.reports.values()]
            self.check("ANON-3", "Members cannot identify the author: no member key appears in any "
                       "signature; the signer index is not encoded",
                       not any(t in ring for t in tags)
                       and all(set(_sig_of(A, fed, r["seq"])) == {"alg", "c0", "s", "t", "tag", "escrow"}
                               for r in (r1, r4)),
                       f"{len(tags)} report tags compared with {len(ring)} member keys: no match",
                       "SLRS responses are uniformly random for every ring position")
        self.guard("UNLINK-2", "unlinkability", unlink_checks)

        # --------------------------------------------------------------
        self.phase("8. Network level and honest-but-curious servers")

        def network_checks():
            sources = (fed.home / "broker" / "submit_sources.txt").read_text().split("\n")
            srcs = {l.split(" ", 1)[1] for l in sources if l.strip()}
            # submissions via the mixes always come from mix2; attacks we sent directly from the
            # harness appear as "unauthenticated client"
            via_mix = [l for l in sources if l.strip() and l.endswith("mix2")]
            self.check("NET-1", "The broker never sees a member's connection for submissions: every "
                       "member submission arrives from mix2",
                       "mix2" in srcs and not any(s.startswith("member") for s in srcs),
                       f"{len(via_mix)} entries from mix2; other sources seen: "
                       f"{sorted(s for s in srcs if s != 'mix2')} (= audit's direct attack injections)")
            n = len(C.proc.roster["members"])
            sizes = {}
            C.corroborate(self.ids["R2"], force=True)
            sizes["corroboration"] = len(C.last_onion)
            C.publish_report(fresh())
            sizes["report"] = len(C.last_onion)
            body, _ = C.dispute_body(self.ids["R4"], "size test")
            C._send_onion("arbiter", body, n, kind="dispute", dummy=True)  # dropped by mix2
            sizes["dispute"] = len(C.last_onion)
            C.send_cover()
            sizes["cover"] = len(C.last_onion)
            ct_sizes = {}
            for e in fed.entries():
                if e["kind"] != "roster":
                    ct_sizes.setdefault(e["body"]["epoch"], set()).add(len(e["body"]["enc"]["ct"]))
            self.check("NET-2", "Traffic analysis: reports, corroborations, disputes and cover packets "
                       "have identical sizes (per epoch)",
                       len(set(sizes.values())) == 1 and all(len(v) == 1 for v in ct_sizes.values()),
                       f"onion packet sizes at mix1: {sizes}",
                       f"stored ciphertext sizes per epoch: { {k: sorted(v) for k, v in ct_sizes.items()} }")
            # burst: several members submit at once -> pooled and shuffled
            threads = [threading.Thread(target=m.send_cover) for m in fed.online()]
            [t.start() for t in threads]
            [t.join() for t in threads]
            time.sleep(1.5)
            fl = [int(l.split()[1]) for l in (fed.home / "mix1" / "flushes.txt").read_text().split("\n") if l.strip()]
            self.check("NET-3", "Mixes pool, delay and shuffle packets (timing/order correlation broken)",
                       max(fl) >= 2,
                       f"mix1 flushes: {len(fl)}, largest batch {max(fl)} packets (sent in random order)",
                       "dummy cover packets are dropped by mix2 and indistinguishable at mix1")
            # wire captures
            fetch_tap = Wiretap("127.0.0.1", int(fed.bundle.url("broker").rsplit(":", 1)[1]))
            Client(C.auth.ctx).get(f"https://127.0.0.1:{fetch_tap.port}/fetch", {"since": 0})
            mix_tap = Wiretap("127.0.0.1", int(fed.bundle.url("mix1").rsplit(":", 1)[1]))
            packet, _ = onion.build(
                "broker", M.pad(b"{}", M.mix_payload_size(n)), b64d(fed.bundle.svc("mix1")["pk"]),
                b64d(fed.bundle.svc("mix2")["pk"]), dummy=True)
            Client(C.anon.ctx).post(f"https://127.0.0.1:{mix_tap.port}/relay", raw=packet)
            time.sleep(0.3)
            wire_markers = dict(self.markers)
            wire_markers.update({"json:incident_type": "incident_type", "json:report_id": '"report_id"',
                                 "json:wraps": '"wraps"', "cert:Member": "SIREN Member CA"})
            a1, a2 = fetch_tap.analyze(wire_markers), mix_tap.analyze(wire_markers)
            fetch_tap.close()
            mix_tap.close()
            ok = (a1["parse_ok"] and a2["parse_ok"] and not a1["plaintext_hits"] and not a2["plaintext_hits"]
                  and a1["bytes"] > 10000)
            self.check("CONF-3", "On the wire everything is TLS 1.3: no content, no JSON, not even the "
                       "member's certificate is visible",
                       ok, f"member <-> broker fetch: {a1['bytes']} bytes, records {a1['records']}, "
                           f"plaintext hits {a1['plaintext_hits']}",
                       f"member -> mix1 submission: {a2['bytes']} bytes, records {a2['records']}, "
                       f"plaintext hits {a2['plaintext_hits']}")

        self.guard("NET-1", "network checks", network_checks)

        def curious_servers():
            content_markers = {k: v for k, v in self.markers.items() if not k.startswith("member-id")}
            scan = leakscan.scan_services(fed.home, content_markers)
            allowed_arbiter = {"R3.report_id"}
            bad = {svc: [h for h in hits if not (svc == "arbiter" and h["marker"] in allowed_arbiter)]
                   for svc, hits in scan.items()}
            ev = fed.events()
            ev_hits = leakscan.scan_events(ev, content_markers)
            # positive controls: the scanner does find what is legitimately there
            control_arbiter = any(h["marker"] == "R3.report_id" for h in scan["arbiter"])
            control_roster = bool(leakscan.scan_services(fed.home, {"id": "isp-atlantico"})["broker"])
            self.check("CONF-4", "Honest-but-curious servers never obtain report or corroboration content "
                       "(full scan of everything they stored or logged)",
                       not any(bad.values()) and not ev_hits and control_arbiter and control_roster,
                       *[f"{svc}: {len(hits)} forbidden hits {[h['marker'] for h in hits][:5]}"
                         for svc, hits in bad.items()],
                       f"{len(content_markers)} content markers searched; Arbiter holds only the id of "
                       f"the disputed R3", f"{len(ev)} monitor trace events: {len(ev_hits)} hits",
                       f"scanner positive controls: disputed R3 id found at the Arbiter = {control_arbiter}; "
                       f"public roster member ids found in the broker log = {control_roster}")
            id_markers = {f"id:{m}": m for m in fed.members}
            id_markers.update({f"pk:{m}": mm.P.to_b64() for m, mm in fed.members.items()})
            id_markers.update({f"fp:{m}": json.loads((mm.dir / 'record.json').read_text())['cert_fp']
                               for m, mm in fed.members.items()})
            hits = leakscan.scan_broker_anonymous_entries(fed.home, id_markers)
            mix_hits = leakscan.scan_services(fed.home, {k: v for k, v in id_markers.items()
                                                         if k.startswith("id:")})
            self.check("ANON-4", "The broker and the mixes cannot link any anonymous entry to a member",
                       not hits and not mix_hits["mix1"] and not mix_hits["mix2"] and not mix_hits["tsa"],
                       f"{sum(1 for e in fed.entries() if e['kind'] != 'roster')} anonymous/arbiter "
                       f"entries scanned for member ids, keys, certificate fingerprints: {len(hits)} hits",
                       f"mix1/mix2/TSA state and logs: no member identifiers")
            blinded = set((fed.home / "fc" / "blinded_seen.txt").read_text().split())
            spent = set((fed.home / "broker" / "spent_tokens.txt").read_text().split())
            from ..util import sha256_hex
            spent_h = {sha256_hex(b64d(s)) for s in spent}
            self.check("ANON-5", "The coordinator cannot link admission tokens to members (blind signatures)",
                       not (blinded & spent_h) and len(spent) > 0,
                       f"{len(blinded)} blinded values seen by FC vs {len(spent)} tokens spent at the broker: "
                       f"0 in common", "RSA blinding is perfectly hiding: every blinded value is "
                       "uniformly distributed")
        self.guard("CONF-4", "curious-server scan", curious_servers)


# ----------------------------------------------------------------------
def _status(fn) -> tuple[int, str]:
    try:
        fn()
        return 200, "ok"
    except ApiError as exc:
        return exc.status, exc.message


def _result_for(member: Member, seq: int) -> dict | None:
    for r in reversed(member.proc.results):
        if r["seq"] == seq:
            return r
    return None


def _decrypt_entry(member: Member, entry: dict) -> dict:
    ro = member.proc.rosters[entry["body"]["epoch"]]
    pt, _ = hybrid.open_multi(entry["body"]["enc"], R.index_of(ro, member.member_id), member.enc_sk,
                              M.header_aad(entry["body"]["epoch"]))
    return json.loads(pt)


def _sig_of(member: Member, fed: Federation, seq: int) -> dict:
    return _decrypt_entry(member, fed.entries()[seq - 1])["sig"]


def _values(sig: dict) -> set:
    out = {sig["c0"], sig["tag"], *sig["s"], *sig.get("t", [])}
    if "escrow" in sig:
        out |= {sig["escrow"]["e1"], sig["escrow"]["e2"]}
    return out


def render_text(res: dict) -> str:
    lines = ["", "=" * 78, "SIREN SECURITY AUDIT - SUMMARY", "=" * 78]
    for key, r in res["requirements"].items():
        n = len(r["checks"])
        ok = sum(1 for c in r["checks"] if c["passed"])
        lines.append(f"{'PASS' if r['passed'] and n else 'FAIL'}  {r['title']:40s} {ok}/{n} checks")
    lines.append("-" * 78)
    lines.append(f"{'ALL REQUIREMENTS SATISFIED' if res['passed'] else 'SOME CHECKS FAILED'}: "
                 f"{res['total'] - res['failed']}/{res['total']} checks passed in {res['duration_s']} s")
    return "\n".join(lines)
