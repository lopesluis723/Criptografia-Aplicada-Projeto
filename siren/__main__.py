"""SIREN command line.

    python -m siren setup   [--force]          create PKI, keys and trust bundle
    python -m siren up | down | status         start / stop the services (background)
    python -m siren console [--fresh]          monitoring dashboard (http://127.0.0.1:8440)
    python -m siren audit   [--json F --html F] full scenario + attacks + checks
    python -m siren admin   invite|revoke|members ...
    python -m siren member  <id> enroll|sync|reports|report|corroborate|dispute|rejected ...

The runtime directory defaults to ./data (override with --home or SIREN_HOME).
"""

from __future__ import annotations

import argparse
import getpass
import json
import os
import sys
from pathlib import Path

from .config import home_dir


def _ago(minutes: int) -> str:
    import datetime as dt
    from .util import iso, utc_now
    return iso(utc_now() - dt.timedelta(minutes=minutes), micro=False)


def _passphrase(member_id: str) -> str:
    return os.environ.get("SIREN_PASSPHRASE") or getpass.getpass(f"passphrase for {member_id}: ")


def cmd_setup(a):
    from .setup import run_setup
    b = run_setup(home_dir(a.home), force=a.force)
    print(f"federation initialised in {b.home}")
    for name, s in b.data["services"].items():
        print(f"  {name:8s} {s['url']}  tls-fp {s['tls_fp'][:16]}...")


def cmd_up(a):
    from .runner import Cluster
    home = home_dir(a.home)
    from .config import load_bundle
    cl = Cluster(home, trace_url=os.environ.get("SIREN_TRACE_URL") or load_bundle(home).console_url)
    cl.start(detach=True)
    print("services running:", ", ".join(cl.procs))


def cmd_down(a):
    from .runner import stop_detached
    pids = stop_detached(home_dir(a.home))
    print(f"stopped {len(pids)} service process(es)" if pids else "nothing was running")


def cmd_status(a):
    from .config import load_bundle
    from .crypto import pki
    from .net.http import ApiError, Client
    b = load_bundle(home_dir(a.home))
    c = Client(pki.client_context(b.root_ca_file), timeout=3)
    for name in b.data["services"]:
        try:
            c.get(b.url(name) + "/health")
            st = "up"
        except ApiError as exc:
            st = f"down ({exc.message})"
        print(f"{name:8s} {b.url(name):28s} {st}")
    try:
        print(json.dumps(c.get(b.url("broker") + "/stats"), indent=1))
    except ApiError:
        pass


def cmd_audit(a):
    from .audit.checks import Audit, render_text
    from .audit.report import write_html
    os.environ.setdefault("SIREN_SCRYPT_N", str(2 ** 14))
    audit = Audit()
    res = audit.run()
    print(render_text(res))
    out_json = Path(a.json or "audit_results.json")
    out_json.write_text(json.dumps(res, indent=1))
    out_html = Path(a.html or "audit_report.html")
    write_html(res, out_html)
    print(f"\nresults: {out_json.resolve()}\nreport:  {out_html.resolve()}")
    sys.exit(0 if res["passed"] else 1)


def cmd_console(a):
    from .console.server import main as console_main
    console_main(home_dir(a.home), port=a.port, fresh=a.fresh, open_browser=not a.no_browser)


def cmd_admin(a):
    from .client.admin import Admin
    adm = Admin(home_dir(a.home))
    if a.action == "invite":
        code = adm.invite(a.member_id, a.name or a.member_id, a.asn)
        print(json.dumps({"member_id": a.member_id, "name": a.name or a.member_id, "asn": a.asn,
                          "code": code}, indent=1))
    elif a.action == "revoke":
        r = adm.revoke(a.member_id, a.reason)
        print(f"{a.member_id} revoked; new epoch {r['epoch']}")
    else:
        print(json.dumps(adm.members(), indent=1))


def cmd_member(a):
    from .client.member import Member
    from .protocol import messages as M
    home = home_dir(a.home)
    if a.action == "enroll":
        m = Member.enroll(home, a.member_id, a.name, a.asn, a.code, _passphrase(a.member_id))
        m.sync()
        print(f"enrolled {a.member_id}; epoch {m.proc.current_epoch}; "
              f"{len(m.tokens['list'])} admission tokens")
        return
    m = Member(home, a.member_id, _passphrase(a.member_id))
    if a.action == "sync":
        for r in m.sync():
            print(f"#{r['seq']:<4} {r['kind']:8s} {str(r['type']):14s} {r['status']:10s} {r['reason']}")
    elif a.action == "reports":
        m.sync()
        for r in m.reports():
            c = r["content"]
            flag = " (mine)" if r["mine"] else ""
            res = r["resolution"]
            print(f"#{r['seq']:<4} {r['time']}  {c['incident_type']:16s} {c['severity']:8s} "
                  f"corroborations={r['corroborations']}{flag}  {c['report_id']}"
                  + (f"  OPENED: {res['member_id']}" if res else ""))
    elif a.action == "report":
        if a.file:
            content = json.loads(Path(a.file).read_text())
        else:
            content = M.new_report(a.type, {"source_prefixes": a.prefix or [], "source_asns": a.asn_src or [],
                                            "destination_ports": a.port or [], "protocols": a.proto or []},
                                   a.start, a.end, a.severity, a.mitigation)
        r = m.publish_report(content)
        print(json.dumps(r, indent=1))
    elif a.action == "corroborate":
        m.sync()
        print(json.dumps(m.corroborate(a.report_id, a.comment or ""), indent=1))
    elif a.action == "dispute":
        m.sync()
        print(json.dumps(m.dispute(a.report_id, a.reason), indent=1))
    elif a.action == "rejected":
        m.sync()
        for r in m.rejected():
            print(f"#{r['seq']:<4} {str(r['type']):14s} {r['reason']}")


def main(argv=None):
    ap = argparse.ArgumentParser(prog="python -m siren", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--home", default=None, help="runtime directory (default ./data)")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("setup")
    p.add_argument("--force", action="store_true")
    p.set_defaults(fn=cmd_setup)
    sub.add_parser("up").set_defaults(fn=cmd_up)
    sub.add_parser("down").set_defaults(fn=cmd_down)
    sub.add_parser("status").set_defaults(fn=cmd_status)
    p = sub.add_parser("audit")
    p.add_argument("--json")
    p.add_argument("--html")
    p.set_defaults(fn=cmd_audit)
    p = sub.add_parser("console")
    p.add_argument("--port", type=int, default=8440)
    p.add_argument("--fresh", action="store_true", help="wipe ./data and bootstrap the demo federation")
    p.add_argument("--no-browser", action="store_true")
    p.set_defaults(fn=cmd_console)

    p = sub.add_parser("admin")
    p.add_argument("action", choices=["invite", "revoke", "members"])
    p.add_argument("member_id", nargs="?")
    p.add_argument("--name")
    p.add_argument("--asn", type=int, default=0)
    p.add_argument("--reason", default="revoked by the coordinator")
    p.set_defaults(fn=cmd_admin)

    p = sub.add_parser("member")
    p.add_argument("member_id")
    p.add_argument("action", choices=["enroll", "sync", "reports", "report", "corroborate", "dispute",
                                      "rejected"])
    p.add_argument("report_id", nargs="?")
    p.add_argument("--name")
    p.add_argument("--asn", type=int)
    p.add_argument("--code")
    p.add_argument("--file", help="report JSON file")
    p.add_argument("--type", default="ddos")
    p.add_argument("--prefix", action="append")
    p.add_argument("--asn-src", type=int, action="append")
    p.add_argument("--port", type=int, action="append")
    p.add_argument("--proto", action="append")
    p.add_argument("--start", default=_ago(45), help="ISO 8601 UTC (default: 45 min ago)")
    p.add_argument("--end", default=_ago(5), help="ISO 8601 UTC (default: 5 min ago)")
    p.add_argument("--severity", default="high")
    p.add_argument("--mitigation", default="rate_limiting")
    p.add_argument("--comment")
    p.add_argument("--reason", default="false report")
    p.set_defaults(fn=cmd_member)

    a = ap.parse_args(argv)
    a.fn(a)


if __name__ == "__main__":
    main()
