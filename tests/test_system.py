"""System test: runs the complete security audit against real service
processes (TLS, mixes, TSA, ...) in a temporary directory.  ~40 s."""

from siren.audit.checks import Audit


def test_full_audit_all_requirements():
    res = Audit(log=lambda *_: None).run()
    failed = [(c["id"], c["title"], c["evidence"])
              for r in res["requirements"].values() for c in r["checks"] if not c["passed"]]
    assert not failed, failed
    assert all(r["passed"] and r["checks"] for r in res["requirements"].values())
