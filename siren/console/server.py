"""SIREN monitoring console.

A local web dashboard (http://127.0.0.1:8440) that

* collects the trace events of every component and shows each message's
  real path (member -> mix1 -> mix2 -> broker -> members) next to *what each
  party could see* at every hop;
* hosts the demo members (their clients run here, talking to the services
  over TLS exactly like separate machines would) so that reports,
  corroborations, disputes, offline periods and revocations can be
  triggered from the browser;
* shows the broker log exactly as the broker stores it;
* runs the full security audit and a live leak scan of the servers.

The console is a testing / demonstration instrument: it has a "god view"
(it knows which demo member sent what) that no party of the real system
has.  It listens on 127.0.0.1 only.
"""

from __future__ import annotations

import json
import mimetypes
import os
import signal
import threading
import time
import traceback
import urllib.parse
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from ..audit import leakscan
from ..audit.harness import DEMO_MEMBERS
from ..client.admin import Admin
from ..client.member import Member, MemberError
from ..config import load_bundle
from ..crypto import pki
from ..net import trace
from ..net.http import ApiError, Client
from ..protocol import messages as M
from ..runner import Cluster
from ..setup import run_setup
from ..util import canon, now_iso

STATIC = Path(__file__).parent / "static"


class Console:
    def __init__(self, home: Path, port: int):
        self.home = Path(home).resolve()
        self.port = port
        self.url = f"http://127.0.0.1:{port}"
        self.events: list[dict] = []
        self.ev_lock = threading.Lock()
        self.members: dict[str, Member] = {}
        self.cluster: Cluster | None = None
        self.bundle = None
        self.status = {"phase": "starting", "message": "", "ready": False}
        self.audit = {"running": False, "log": [], "result": None}
        self.leak = None
        self.op_lock = threading.Lock()
        self.activity: list[dict] = []
        self.dir = self.home / "console"

    # ------------------------------------------------------------------
    # lifecycle
    # ------------------------------------------------------------------
    def bootstrap(self, fresh: bool):
        try:
            os.environ.setdefault("SIREN_SCRYPT_N", str(2 ** 14))
            trace.set_url(self.url)
            if fresh or not (self.home / "trust" / "bundle.json").exists():
                self._status("setup", "a criar PKI, chaves dos serviços e trust bundle")
                run_setup(self.home, force=True,
                          ports={"console": self.port})
            self.bundle = load_bundle(self.home)
            self.dir.mkdir(exist_ok=True)
            self._status("services", "a arrancar os serviços (FC, broker, TSA, árbitro, mix1, mix2)")
            self.cluster = Cluster(self.home, trace_url=self.url)
            self.cluster.start()
            self.admin = Admin(self.home)
            pw_file = self.dir / "demo_passphrases.json"
            pws = json.loads(pw_file.read_text()) if pw_file.exists() else {}
            for mid in pws:
                try:
                    self.members[mid] = Member(self.home, mid, pws[mid])
                except Exception:
                    pass
            if not self.members:
                for mid, name, asn in DEMO_MEMBERS:
                    self._status("enroll", f"a inscrever {mid} (AS{asn})")
                    self._enroll(mid, name, asn, pws)
            self._status("sync", "sincronização inicial dos membros")
            self.sync_all()
            self._status("ready", "federação pronta")
            self.status["ready"] = True
            threading.Thread(target=self._autosync, daemon=True).start()
        except Exception as exc:
            traceback.print_exc()
            self._status("error", f"{type(exc).__name__}: {exc}")

    def _enroll(self, mid, name, asn, pws=None):
        pw_file = self.dir / "demo_passphrases.json"
        pws = pws if pws is not None else (json.loads(pw_file.read_text()) if pw_file.exists() else {})
        code = self.admin.invite(mid, name, asn)
        pw = f"demo-{mid}-{os.urandom(6).hex()}"
        self.members[mid] = Member.enroll(self.home, mid, name, asn, code, pw)
        pws[mid] = pw
        pw_file.write_text(json.dumps(pws, indent=1))
        os.chmod(pw_file, 0o600)

    def _status(self, phase, msg):
        self.status.update(phase=phase, message=msg)
        print(f"[console] {msg}", flush=True)

    def _autosync(self):
        while True:
            time.sleep(2.0)
            if self.op_lock.locked():
                continue
            self.sync_all()

    def sync_all(self):
        for m in list(self.members.values()):
            if m.online and m.status == "active":
                try:
                    m.sync()
                except (ApiError, MemberError):
                    pass

    def shutdown(self):
        if self.cluster:
            self.cluster.stop()

    def act(self, text, ok=True):
        self.activity.append({"ts": time.time(), "text": text, "ok": ok})
        self.activity = self.activity[-200:]

    # ------------------------------------------------------------------
    # state for the UI
    # ------------------------------------------------------------------
    def _client(self):
        return Client(pki.client_context(self.bundle.root_ca_file), timeout=3)

    def services(self):
        out = {}
        c = self._client()
        for name, s in self.bundle.data["services"].items():
            try:
                c.get(s["url"] + "/health")
                out[name] = {"up": True, "url": s["url"], "title": s["title"]}
            except ApiError:
                out[name] = {"up": False, "url": s["url"], "title": s["title"]}
        try:
            out["broker"]["stats"] = c.get(self.bundle.url("broker") + "/stats")
        except ApiError:
            pass
        return out

    def state(self):
        if not self.status["ready"]:
            return {"status": self.status}
        members = []
        for mid, m in self.members.items():
            ro = m.proc.roster
            members.append({
                "id": mid, "online": m.online, "status": m.status,
                "name": next((x["name"] for x in (ro or {}).get("members", []) if x["member_id"] == mid),
                             json.loads((m.dir / "record.json").read_text())["core"]["name"]),
                "asn": json.loads((m.dir / "record.json").read_text())["core"]["asn"],
                "epoch": m.proc.current_epoch, "last_seq": m.proc.last_seq,
                "tokens": len(m.tokens.get("list", [])),
                "reports": m.reports() if m.status == "active" or m.proc.reports else [],
                "rejected": m.rejected()[-30:],
                "sent": m.sent[-50:],
            })
        return {"status": self.status, "services": self.services(), "members": members,
                "activity": self.activity[-60:], "audit": {"running": self.audit["running"],
                                                           "has_result": self.audit["result"] is not None}}

    def broker_log(self):
        p = self.home / "broker" / "log.jsonl"
        out = []
        for line in p.read_text().splitlines() if p.exists() else []:
            e = json.loads(line)
            body = e["body"]
            item = {"seq": e["seq"], "kind": e["kind"], "tst": e["tst"],
                    "size": len(line), "epoch": body.get("epoch")}
            if e["kind"] == "roster":
                item["roster"] = {"epoch": body["epoch"], "reason": body["reason"],
                                  "members": [m["member_id"] for m in body["members"]],
                                  "revoked": body["revoked"]}
            else:
                enc = body["enc"]
                item["opaque"] = {"wraps": len(enc["wraps"]), "ct_b64_chars": len(enc["ct"]),
                                  "ct_head": enc["ct"][:64], "kc": enc["kc"], "eph": enc["eph"],
                                  "token_nonce": (body.get("token") or {}).get("nonce")}
            out.append(item)
        return out

    def view(self, report_id: str):
        """Everything each party knows about one report (from real data)."""
        ref = next((m for m in self.members.values() if report_id in m.proc.reports), None)
        if ref is None:
            return {"error": "unknown report"}
        rep = ref.proc.reports[report_id]
        author = None
        for mid, m in self.members.items():
            if any(s.get("report_id") == report_id and s["type"] == "report" for s in m.sent):
                author = mid
        entries = (self.home / "broker" / "log.jsonl").read_text().splitlines()
        entry = json.loads(entries[rep["seq"] - 1])
        disputes = json.loads((self.home / "arbiter" / "disputes.json").read_text())["disputes"] \
            if (self.home / "arbiter" / "disputes.json").exists() else {}
        d = disputes.get(report_id)
        mviews = {}
        for mid, m in self.members.items():
            r = m.proc.reports.get(report_id)
            mviews[mid] = {"can_read": r is not None,
                           "knows_author": (r is not None and (m.my_tag(report_id) == r["tag"]
                                                               or r["resolution"] is not None)),
                           "status": m.status,
                           "is_author": mid == author}
        opened = rep["resolution"]
        env_short = json.loads(json.dumps(entry))
        enc = env_short["body"]["enc"]
        enc["ct"] = enc["ct"][:96] + f"... ({len(enc['ct'])} chars base64)"
        enc["wraps"] = [w[:24] + "..." for w in enc["wraps"]]
        if env_short["body"].get("token"):
            env_short["body"]["token"]["sig"] = env_short["body"]["token"]["sig"][:32] + "..."
        return {
            "report_id": report_id, "content": rep["content"], "seq": rep["seq"], "time": rep["time"],
            "epoch": rep["epoch"], "corroborations": len(rep["corroborations"]),
            "ground_truth_author": author,
            "members": mviews,
            "broker_entry": env_short,
            "tsa_token": entry["tst"],
            "arbiter": ({"disputed": True, "disputes": len(d["tags"]), "status": d["status"],
                         "opened_member": d.get("opened_member")} if d else {"disputed": False}),
            "opened": opened,
        }

    # ------------------------------------------------------------------
    # actions
    # ------------------------------------------------------------------
    def action(self, a: dict):
        kind = a.get("action")
        mid = a.get("member")
        m = self.members.get(mid) if mid else None
        with self.op_lock:
            if kind == "report":
                c = a["content"]
                content = M.new_report(c["incident_type"], c["indicators"], c["start"], c["end"],
                                       c["severity"], c["recommended_mitigation"])
                r = m.publish_report(content)
                self.act(f"{mid} publicou relatório {content['incident_type']} ({content['report_id'][:8]})")
                return {"ok": True, "result": r}
            if kind in ("corroborate", "dispute"):
                self._wait_known(m, a["report_id"])
            if kind == "corroborate":
                r = m.corroborate(a["report_id"], a.get("comment", ""), force=bool(a.get("force")))
                self.act(f"{mid} corroborou {a['report_id'][:8]}" + (" (forçado)" if a.get("force") else ""))
                return {"ok": True, "result": r}
            if kind == "dispute":
                r = m.dispute(a["report_id"], a.get("reason", "false report"))
                self.act(f"{mid} abriu disputa sobre {a['report_id'][:8]}")
                return {"ok": True, "result": r}
            if kind in ("offline", "online"):
                m.online = kind == "online"
                m.save()
                n = len(m.sync()) if m.online else 0
                self.act(f"{mid} ficou {kind}" + (f" e recuperou {n} entradas" if n else ""))
                return {"ok": True}
            if kind == "cover":
                m.send_cover()
                self.act(f"{mid} enviou tráfego de cobertura (dummy)")
                return {"ok": True}
            if kind == "revoke":
                r = self.admin.revoke(mid, a.get("reason", "revoked by the coordinator"))
                time.sleep(0.5)
                self.act(f"Coordenador revogou {mid} (nova época {r['epoch']})")
                return {"ok": True, "epoch": r["epoch"]}
            if kind == "enroll":
                self._enroll(a["member_id"], a.get("name") or a["member_id"], int(a.get("asn") or 64510))
                self.act(f"{a['member_id']} inscrito na federação")
                return {"ok": True}
            if kind == "sync":
                self.sync_all()
                return {"ok": True}
        raise ValueError(f"unknown action {kind}")

    @staticmethod
    def _wait_known(m: Member, report_id: str, timeout: float = 25.0) -> None:
        """Messages cross two mixes with random delays: wait until this member
        has actually received the report before acting on it."""
        end = time.time() + timeout
        while report_id not in m.proc.reports and time.time() < end:
            try:
                m.sync(force=True)
            except (ApiError, MemberError):
                pass
            if report_id not in m.proc.reports:
                time.sleep(0.4)
        if report_id not in m.proc.reports:
            why = next((r["reason"] for r in reversed(m.proc.results)
                        if r.get("report_id") == report_id and r["status"] != "accepted"), None)
            if why:
                raise MemberError(f"{m.member_id} rejected that report: {why}")

    def run_audit(self):
        if self.audit["running"]:
            return
        from ..audit.checks import Audit

        def worker():
            self.audit.update(running=True, log=[], result=None)
            try:
                res = Audit(log=lambda line: self.audit["log"].append(line)).run()
                self.audit["result"] = res
                (self.dir / "last_audit.json").write_text(json.dumps(res, indent=1))
            except Exception as exc:
                self.audit["log"].append(f"ERROR: {exc}")
            finally:
                self.audit["running"] = False
                trace.set_url(self.url)  # the audit used its own collector
        threading.Thread(target=worker, daemon=True).start()

    def leak_scan(self):
        """Scan the LIVE federation's servers with markers taken from the
        plaintext that the members decrypted."""
        markers, ids = {}, {}
        for mid, m in self.members.items():
            ids[f"id:{mid}"] = mid
            for rid, r in m.proc.reports.items():
                markers[f"report_id:{rid[:8]}"] = rid
                for p in r["content"]["indicators"]["source_prefixes"]:
                    markers[f"prefix:{p}"] = p
                for c in r["corroborations"]:
                    if c.get("comment") and len(c["comment"]) > 8:
                        markers[f"comment:{c['comment'][:20]}"] = c["comment"]
        disputed = set()
        dpath = self.home / "arbiter" / "disputes.json"
        if dpath.exists():
            disputed = set(json.loads(dpath.read_text())["disputes"])
        scan = leakscan.scan_services(self.home, markers)
        for svc in scan:
            scan[svc] = [dict(h, allowed=(svc == "arbiter" and h["value"] in disputed)) for h in scan[svc]]
        anon = leakscan.scan_broker_anonymous_entries(self.home, ids)
        with self.ev_lock:
            ev_hits = leakscan.scan_events(self.events, markers)
        self.leak = {"time": now_iso(False), "markers": len(markers), "services": scan,
                     "anon_identity_hits": anon, "trace_hits": ev_hits,
                     "clean": not any(h for v in scan.values() for h in v if not h["allowed"])
                     and not anon and not ev_hits}
        return self.leak


# ----------------------------------------------------------------------
def make_handler(con: Console):
    class H(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *a):
            pass

        def _send(self, status, obj, ctype="application/json"):
            data = obj if isinstance(obj, bytes) else json.dumps(obj).encode()
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            u = urllib.parse.urlsplit(self.path)
            q = urllib.parse.parse_qs(u.query)
            try:
                if u.path in ("/", "/index.html"):
                    return self._send(200, (STATIC / "index.html").read_bytes(), "text/html; charset=utf-8")
                if u.path.startswith("/static/"):
                    f = (STATIC / u.path[len("/static/"):]).resolve()
                    if STATIC.resolve() not in f.parents or not f.exists():
                        return self._send(404, {"error": "not found"})
                    return self._send(200, f.read_bytes(), mimetypes.guess_type(str(f))[0] or "text/plain")
                if u.path == "/api/state":
                    return self._send(200, con.state())
                if u.path == "/api/events":
                    since = int(q.get("since", ["0"])[0])
                    with con.ev_lock:
                        return self._send(200, {"events": con.events[since:since + 2000],
                                                "total": len(con.events)})
                if u.path == "/api/log":
                    return self._send(200, {"entries": con.broker_log()})
                if u.path == "/api/view":
                    return self._send(200, con.view(q["report_id"][0]))
                if u.path == "/api/audit":
                    return self._send(200, con.audit)
                if u.path == "/api/leak":
                    return self._send(200, con.leak or {})
                self._send(404, {"error": "not found"})
            except Exception as exc:
                traceback.print_exc()
                self._send(500, {"error": str(exc)})

        def do_POST(self):
            u = urllib.parse.urlsplit(self.path)
            n = int(self.headers.get("Content-Length") or 0)
            body = self.rfile.read(n) if n else b""
            try:
                if u.path == "/api/trace":
                    evs = json.loads(body)
                    with con.ev_lock:
                        for ev in evs:
                            ev["i"] = len(con.events)
                            con.events.append(ev)
                        if len(con.events) > 50000:
                            del con.events[:10000]
                    return self._send(200, {"ok": True})
                if u.path == "/api/action":
                    try:
                        return self._send(200, con.action(json.loads(body)))
                    except (ApiError, MemberError, ValueError, KeyError, M.SchemaError) as exc:
                        con.act(f"falhou: {exc}", ok=False)
                        return self._send(400, {"ok": False, "error": str(exc)})
                if u.path == "/api/audit":
                    con.run_audit()
                    return self._send(200, {"ok": True})
                if u.path == "/api/leak":
                    return self._send(200, con.leak_scan())
                self._send(404, {"error": "not found"})
            except Exception as exc:
                traceback.print_exc()
                self._send(500, {"error": str(exc)})
    return H


def main(home: Path, port: int = 8440, fresh: bool = False, open_browser: bool = True):
    con = Console(home, port)
    try:
        httpd = ThreadingHTTPServer(("127.0.0.1", port), make_handler(con))
    except OSError:
        raise SystemExit(f"port {port} is already in use: is another SIREN console still running? "
                         f"Close it (Ctrl+C) or use --port.") from None
    httpd.daemon_threads = True

    def _stop(signum, frame):  # SIGTERM / SIGHUP: shut down cleanly (stops the services too)
        threading.Thread(target=httpd.shutdown, daemon=True).start()
    for sig in (signal.SIGTERM, signal.SIGHUP):
        signal.signal(sig, _stop)
    threading.Thread(target=con.bootstrap, args=(fresh,), daemon=True).start()
    print(f"SIREN console: {con.url}  (Ctrl+C to stop; stops the services too)", flush=True)
    if open_browser:
        threading.Timer(1.0, lambda: webbrowser.open(con.url)).start()
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        print("[console] a parar os serviços…", flush=True)
        con.shutdown()
        httpd.server_close()
