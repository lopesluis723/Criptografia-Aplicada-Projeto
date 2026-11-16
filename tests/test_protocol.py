"""Protocol-level tests: report schema, sizes, and the member verification
pipeline run fully in-process (no network)."""

import copy
import json
from types import SimpleNamespace

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from siren.config import DEFAULT_PARAMS
from siren.crypto import blindrsa, hybrid, ringsig, timestamp, zkp
from siren.crypto.ec import B, keypair
from siren.protocol import messages as M
from siren.protocol import records
from siren.protocol import roster as R
from siren.protocol.verify import FeedProcessor, TrustContext, verify_resolution, opening_context
from siren.util import b64e, canon, now_iso

STATEMENT_EXAMPLE = {
    "report_id": "3f1c2a9e-7b4d-4e8a-9c21-5d6f0a1b2c3d",
    "incident_type": "ddos",
    "indicators": {
        "source_prefixes": ["203.0.113.0/24", "2001:db8:abcd::/48"],
        "source_asns": [64500, 64501],
        "destination_ports": [53, 123],
        "protocols": ["udp"],
    },
    "observation_period": {"start": "2026-11-20T14:05:00Z", "end": "2026-11-20T14:47:00Z"},
    "severity": "high",
    "recommended_mitigation": "rate_limiting",
}


# ------------------------------------------------------------------ schema --

def test_statement_example_is_valid():
    M.validate_report(STATEMENT_EXAMPLE)


@pytest.mark.parametrize("mutate", [
    lambda r: r.update(reporter="isp-a"),                                  # extra field
    lambda r: r.update(severity="urgent"),                                 # bad enum
    lambda r: r.update(incident_type="spam"),
    lambda r: r.update(recommended_mitigation="nuke"),
    lambda r: r["indicators"].update(source_prefixes=["203.0.113.1/24"]),  # host bits set
    lambda r: r["indicators"].update(destination_ports=[70000]),
    lambda r: r["indicators"].update(source_asns=["AS1"]),
    lambda r: r["observation_period"].update(start="2026-11-20T15:00:00Z"),  # start > end
    lambda r: r["observation_period"].update(end="2026-11-20 14:47:00"),     # not ISO Z
    lambda r: r.update(report_id="not-a-uuid"),
    lambda r: r["indicators"].pop("protocols"),
])
def test_schema_rejections(mutate):
    r = copy.deepcopy(STATEMENT_EXAMPLE)
    mutate(r)
    with pytest.raises(M.SchemaError):
        M.validate_report(r)


def test_new_report_generates_v4_uuid():
    r = M.new_report("scanning", {"source_prefixes": ["198.51.100.0/24"]}, "2026-01-01T00:00:00Z",
                     "2026-01-01T00:10:00Z", "low", "monitoring")
    assert r["report_id"][14] == "4"
    M.validate_report(r)


@pytest.mark.parametrize("n", [1, 8, 40])
def test_padding_bucket_fits_worst_case_report(n):
    keys = [keypair() for _ in range(n)]
    ring = [p for _, p in keys]
    _, Y = keypair()
    big = copy.deepcopy(STATEMENT_EXAMPLE)
    big["indicators"]["source_prefixes"] = [f"10.{i}.0.0/16" for i in range(64)]
    big["indicators"]["destination_ports"] = list(range(64))
    big["indicators"]["source_asns"] = list(range(4200000000, 4200000064))
    sig = ringsig.sign(b"m", ring, 0, keys[0][0], b"s", escrow_pk=Y)
    beacon = {"v": 1, "tsa": "x" * 20, "policy": "x" * 20, "serial": 10 ** 9, "gen_time": now_iso(),
              "hash_alg": "sha256", "imprint": "a" * 64, "prev": "b" * 64, "kind": "beacon", "sig": "c" * 88}
    inner = {"type": "report", "epoch": 10 ** 6, "ring": "a" * 64, "beacon": beacon, "kc": "k" * 44,
             "content": big, "sig": sig.to_dict()}
    assert len(canon(big)) <= 4096
    assert len(canon(inner)) <= M.inner_bucket(n)


# ------------------------------------------------- in-process verification --

class MiniFed:
    """Federation without network: we play FC, broker and TSA ourselves."""

    def __init__(self, n=3):
        self.fc = Ed25519PrivateKey.generate()
        self.tsa = Ed25519PrivateKey.generate()
        self.arb = Ed25519PrivateKey.generate()
        self.y, self.Y = keypair()
        self.arb_enc_sk, self.arb_enc_pk = hybrid.x25519_keypair()
        raw = lambda k: b64e(k.public_key().public_bytes(serialization.Encoding.Raw,
                                                         serialization.PublicFormat.Raw))
        params = dict(DEFAULT_PARAMS)
        self.bundle = SimpleNamespace(params=params, data={"services": {
            "tsa": {"sign_pk": raw(self.tsa)}, "fc": {"roster_pk": raw(self.fc)},
            "arbiter": {"sign_pk": raw(self.arb), "escrow_pk": self.Y.to_b64(),
                        "enc_pk": b64e(self.arb_enc_pk)}}})
        self.ctx = TrustContext(self.bundle)
        self.fed = params["federation"]
        self.members = []
        for i in range(n):
            x, P = keypair()
            esk, epk = hybrid.x25519_keypair()
            mid = f"m{i}"
            core = records.core(self.fed, mid, mid, 64500 + i, P.to_b64(), b64e(epk))
            rec = records.countersign(core, records.member_sign(core, x), "fp" + mid, now_iso(), self.fc)
            self.members.append({"member_id": mid, "name": mid, "asn": 64500 + i, "sign_pk": P.to_b64(),
                                 "enc_pk": b64e(epk), "cert_fp": "fp" + mid, "x": x, "esk": esk,
                                 "record": rec})
        self.token_key = blindrsa.generate_key(1024)
        self.roster = R.sign(R.build(federation=self.fed, epoch=1, issued_at=now_iso(),
                                     members=self.members, token_key_pem=blindrsa.public_pem(self.token_key),
                                     prev_hash=R.GENESIS, reason="test", revoked=[]), self.fc)
        self.log, self.chain = [], []
        self.beacon = self._stamp(None, "beacon")
        self.append("roster", self.roster)

    def _stamp(self, imprint, kind):
        serial = len(self.chain) + 1
        prev = timestamp.token_hash(self.chain[-1]) if self.chain else timestamp.GENESIS
        t = now_iso()
        tok = timestamp.make_token(self.tsa, serial=serial, gen_time=t,
                                   imprint=imprint or timestamp.beacon_imprint(serial, t),
                                   prev=prev, kind=kind, tsa_id="tsa")
        self.chain.append(tok)
        return tok

    def append(self, kind, body):
        seq = len(self.log) + 1
        e = {"seq": seq, "kind": kind, "body": body,
             "tst": self._stamp(M.entry_imprint(seq, kind, body), "stamp")}
        self.log.append(e)
        return e

    def message(self, i, mtype, content, *, beacon=None, escrow_override=None):
        ro = self.roster
        n = len(ro["members"])
        k = hybrid.new_content_key()
        kc = b64e(hybrid.key_commitment(k))
        beacon = beacon or self.beacon
        msg = M.signing_message(mtype, 1, R.ring_hash(ro), beacon, kc, content)
        sig = ringsig.sign(msg, R.ring(ro), i, self.members[i]["x"],
                           M.corroboration_scope(self.fed, content["report_id"]),
                           escrow_pk=self.Y if mtype == "report" else None,
                           _escrow_override=escrow_override)
        inner = {"type": mtype, "epoch": 1, "ring": R.ring_hash(ro), "beacon": beacon, "kc": kc,
                 "content": content, "sig": sig.to_dict()}
        enc, _ = hybrid.seal_multi(M.pad(canon(inner), M.inner_bucket(n)), R.enc_keys(ro),
                                   M.header_aad(1), key=k)
        return self.append("anon", {"v": 1, "epoch": 1, "token": {"t": len(self.log)}, "enc": enc})

    def processor(self, i):
        return FeedProcessor(self.ctx, self.members[i]["member_id"], self.members[i]["esk"])


def _report():
    return M.new_report("ddos", {"source_prefixes": ["203.0.113.0/24"]}, "2026-01-01T00:00:00Z",
                        "2026-01-01T00:10:00Z", "high", "rate_limiting")


def test_pipeline_accepts_and_counts():
    f = MiniFed(3)
    rep = _report()
    f.message(0, "report", rep)
    f.message(1, "corroboration", {"report_id": rep["report_id"]})
    f.message(1, "corroboration", {"report_id": rep["report_id"]})   # double
    f.message(0, "corroboration", {"report_id": rep["report_id"]})   # self
    f.message(2, "corroboration", {"report_id": rep["report_id"], "comment": "seen"})
    views = []
    for i in range(3):
        p = f.processor(i)
        res = [p.process(e) for e in f.log]
        assert [r["status"] for r in res] == ["accepted", "accepted", "accepted", "rejected",
                                              "rejected", "accepted"]
        assert "double corroboration" in res[3]["reason"]
        assert "self-corroboration" in res[4]["reason"]
        views.append(len(p.reports[rep["report_id"]]["corroborations"]))
    assert views == [2, 2, 2]


def test_pipeline_rejects_framing_stale_and_outsider():
    f = MiniFed(3)
    from siren.crypto.ec import Point
    f.message(0, "report", _report(), escrow_override=Point.from_b64(f.members[1]["sign_pk"]))
    forged = dict(f.beacon, gen_time="2020-01-01T00:00:00.000000Z")  # altered -> bad TSA signature
    f.message(0, "report", _report(), beacon=forged)
    stale = timestamp.make_token(f.tsa, serial=999, gen_time="2020-01-01T00:00:00.000000Z",
                                 imprint="0" * 64, prev="0" * 64, kind="beacon", tsa_id="tsa")
    f.message(0, "report", _report(), beacon=stale)                   # genuine but old
    p = f.processor(2)
    res = [p.process(e) for e in f.log]
    assert res[1]["status"] == "rejected" and "ring signature" in res[1]["reason"]
    assert res[2]["status"] == "rejected" and "beacon signature" in res[2]["reason"]
    assert res[3]["status"] == "rejected" and "stale" in res[3]["reason"]
    # an outsider is not a recipient
    outsider = FeedProcessor(f.ctx, "nobody", hybrid.x25519_keypair()[0])
    res = [outsider.process(e) for e in f.log]
    assert res[1]["status"] == "not-recipient" and "not a recipient" in res[1]["reason"]


def test_pipeline_detects_log_tampering():
    f = MiniFed(2)
    f.message(0, "report", _report())
    f.message(1, "report", _report())
    p = f.processor(1)
    bad = copy.deepcopy(f.log)
    bad[1]["body"]["epoch"] = 2
    assert p.process(bad[0])["status"] == "accepted"
    assert p.process(bad[1])["status"] == "integrity-error"
    p = f.processor(1)
    p.process(f.log[0])
    assert p.process(f.log[2])["status"] == "integrity-error"  # gap


def test_resolution_verification():
    f = MiniFed(3)
    rep = _report()
    e = f.message(2, "report", rep)
    p = f.processor(0)
    for x in f.log:
        p.process(x)
    r = p.reports[rep["report_id"]]
    sig = ringsig.SLRSignature.from_dict(json.loads(hybrid.open_with_key(
        e["body"]["enc"], __import__("base64").b64decode(r["key"]), M.header_aad(1)))["sig"])
    P = ringsig.open_escrow(sig, f.y)
    assert P.to_b64() == f.members[2]["sign_pk"]
    proof = zkp.dleq_prove(f.y, B, f.Y, sig.e1, sig.e2 - P,
                           opening_context(rep["report_id"], r["seq"], r["envelope_hash"]))
    res = {"report_id": rep["report_id"], "report_seq": r["seq"], "report_envelope_hash": r["envelope_hash"],
           "reporter": {k: f.members[2][k] for k in ("member_id", "name", "asn", "sign_pk")},
           "proof": proof, "record": f.members[2]["record"]}
    assert verify_resolution(f.ctx, res, r, f.roster) is None
    framed = copy.deepcopy(res)
    framed["reporter"] = {k: f.members[1][k] for k in ("member_id", "name", "asn", "sign_pk")}
    framed["record"] = f.members[1]["record"]
    assert "DLEQ" in verify_resolution(f.ctx, framed, r, f.roster)
