"""Federation harness used by the audit, the tests and the console."""

from __future__ import annotations

import json
import os
import shutil
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from ..client.admin import Admin
from ..client.member import Member
from ..config import load_bundle
from ..crypto import pki
from ..net import trace
from ..net.http import ApiError, Client
from ..runner import Cluster, free_ports
from ..setup import run_setup

DEMO_MEMBERS = [
    # member_id,          display name,                         ASN (RFC 5398 documentation range)
    ("isp-atlantico",     "Atlantico Telecom (ISP)",              64500),
    ("campus-braga",      "Braga Campus Network",                 64501),
    ("enterprise-norte",  "Norte Enterprise Network",             64502),
    ("isp-litoral",       "Litoral Fibra (ISP)",                  64503),
    ("datacenter-sul",    "Sul Datacenter",                       64504),
    ("isp-mallory",       "Mallory Networks (malicious in demo)", 64505),
]


class TraceSink:
    """Tiny in-process collector for trace events (used when the audit runs
    without the console)."""

    def __init__(self):
        self.events: list[dict] = []
        sink = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_POST(self):
                n = int(self.headers.get("Content-Length") or 0)
                try:
                    sink.events.extend(json.loads(self.rfile.read(n)))
                except ValueError:
                    pass
                self.send_response(200)
                self.send_header("Content-Length", "0")
                self.end_headers()

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.url = f"http://127.0.0.1:{self.httpd.server_address[1]}"
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()


class Federation:
    """A running federation (services + member clients)."""

    def __init__(self, home: Path | None = None, params: dict | None = None,
                 trace_url: str | None = None, fresh: bool = True, ports: dict | None = None,
                 log=print):
        self.tmp = home is None
        self.home = Path(home or tempfile.mkdtemp(prefix="siren-audit-")).resolve()
        self.log = log
        self.sink = None
        if trace_url is None:
            self.sink = TraceSink()
            trace_url = self.sink.url
        self.trace_url = trace_url
        trace.set_url(trace_url)
        if fresh:
            if ports is None:
                ports = dict(zip(["fc", "broker", "tsa", "arbiter", "mix1", "mix2"], free_ports(6)))
            run_setup(self.home, ports=ports, params=params, force=True)
        self.bundle = load_bundle(self.home)
        self.cluster = Cluster(self.home, trace_url)
        self.members: dict[str, Member] = {}
        self.passwords: dict[str, str] = {}
        self.admin: Admin | None = None
        self.public = Client(pki.client_context(self.bundle.root_ca_file), timeout=10)

    # -- lifecycle ----------------------------------------------------------
    def start(self):
        self.cluster.start()
        self.admin = Admin(self.home)

    def stop(self, cleanup: bool = None):
        self.cluster.stop()
        if self.sink:
            trace.flush()
            time.sleep(0.3)
            self.sink.close()
        if cleanup if cleanup is not None else self.tmp:
            shutil.rmtree(self.home, ignore_errors=True)

    # -- members --------------------------------------------------------------
    def enroll(self, member_id: str, name: str, asn: int) -> Member:
        code = self.admin.invite(member_id, name, asn)
        pw = f"passphrase-{member_id}-{os.urandom(4).hex()}"
        m = Member.enroll(self.home, member_id, name, asn, code, pw)
        self.members[member_id] = m
        self.passwords[member_id] = pw
        return m

    def enroll_demo(self, members=DEMO_MEMBERS):
        for mid, name, asn in members:
            self.enroll(mid, name, asn)
            self.log(f"  enrolled {mid} (AS{asn})")
        self.sync_all()

    def online(self):
        return [m for m in self.members.values() if m.online and m.status == "active"]

    def sync_all(self):
        out = {}
        for m in self.online():
            try:
                out[m.member_id] = m.sync()
            except ApiError as exc:
                out[m.member_id] = [{"status": "error", "reason": exc.message}]
        return out

    # -- broker helpers -------------------------------------------------------
    def stats(self) -> dict:
        return self.public.get(self.bundle.url("broker") + "/stats")

    def head(self) -> int:
        return self.stats()["entries"]

    def wait_head(self, target: int, timeout: float = 20.0) -> bool:
        end = time.time() + timeout
        while time.time() < end:
            if self.head() >= target:
                return True
            time.sleep(0.15)
        return False

    def settle(self, expected_new: int = 1, timeout: float = 20.0, before: int | None = None) -> bool:
        """Wait until ``expected_new`` entries were appended, then sync."""
        base = self.head() if before is None else before
        ok = self.wait_head(base + expected_new, timeout)
        self.sync_all()
        return ok

    def entries(self) -> list[dict]:
        p = self.home / "broker" / "log.jsonl"
        return [json.loads(l) for l in p.read_text().splitlines() if l.strip()]

    def events(self) -> list[dict]:
        trace.flush()
        time.sleep(0.4)
        return list(self.sink.events) if self.sink else []
