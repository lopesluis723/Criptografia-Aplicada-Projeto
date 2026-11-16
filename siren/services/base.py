"""Common plumbing for the services."""

from __future__ import annotations

import json
import threading
import time
import urllib.parse
from pathlib import Path

from ..config import home_dir, load_bundle
from ..crypto import pki
from ..net import trace
from ..net.http import ApiError, Client, Service


class JsonState:
    """Small JSON document persisted atomically."""

    def __init__(self, path: Path, default: dict):
        self.path = Path(path)
        self.lock = threading.RLock()
        if self.path.exists():
            self.data = json.loads(self.path.read_text())
        else:
            self.data = default
            self.save()

    def save(self) -> None:
        with self.lock:
            tmp = self.path.with_suffix(".tmp")
            tmp.write_text(json.dumps(self.data, indent=1))
            tmp.replace(self.path)


class BaseService(Service):
    def __init__(self, name: str, home=None):
        super().__init__()
        self.name = name
        self.home = home_dir(home)
        self.bundle = load_bundle(self.home)
        self.params = self.bundle.params
        self.dir = self.home / name
        self.dir.mkdir(parents=True, exist_ok=True)
        (self.home / "logs").mkdir(exist_ok=True)
        self.ca_file = self.bundle.root_ca_file
        self.tls_cert = self.dir / "tls.pem"
        self.tls_key = self.dir / "tls.key"
        # outgoing calls authenticate with the service certificate
        self.client = Client(pki.client_context(self.ca_file, self.tls_cert, self.tls_key))
        self.fps = self.bundle.service_fps()
        self._log_lock = threading.Lock()
        self.route("GET", "/health", lambda req: {"service": self.name, "ok": True,
                                                  "time": time.time()})

    # -- helpers ------------------------------------------------------------
    def log(self, msg: str) -> None:
        """Operational log - metadata only (scanned by the leak auditor)."""
        line = f"{time.strftime('%Y-%m-%dT%H:%M:%S')} [{self.name}] {msg}\n"
        with self._log_lock:
            with open(self.home / "logs" / f"{self.name}.log", "a") as fh:
                fh.write(line)

    def peer_service(self, req) -> str | None:
        for name, fp in self.fps.items():
            if req.peer_fp and fp == req.peer_fp:
                return name
        return None

    def require_service(self, req, *names: str) -> str:
        who = self.peer_service(req)
        if who not in names:
            raise ApiError(403, f"endpoint reserved to {', '.join(names)}")
        return who

    def trace(self, event: str, **kw) -> None:
        trace.emit(self.name, event, **kw)

    def start_background_tasks(self) -> None:
        """Overridden by services with periodic work."""

    def run(self, background: bool = False):
        u = urllib.parse.urlsplit(self.bundle.url(self.name))
        ctx = pki.server_context(self.tls_cert, self.tls_key, self.ca_file)
        self.log(f"listening on {u.hostname}:{u.port}")
        return self.serve(u.hostname, u.port, ctx, background=background)


def start_parent_watchdog() -> None:
    """When started by the console / audit, exit as soon as the parent
    process disappears, so that no orphan keeps the ports busy."""
    import os
    expected = os.environ.get("SIREN_PARENT_PID")
    if not expected:
        return
    expected = int(expected)

    def loop():
        while True:
            time.sleep(1.0)
            if os.getppid() != expected:
                os._exit(0)
    threading.Thread(target=loop, daemon=True, name="parent-watchdog").start()


def main_for(cls):
    """Entry point helper: python -m siren.services.<name> [--home DIR]."""
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument("--home", default=None)
    args = ap.parse_args()
    start_parent_watchdog()
    svc = cls(home=args.home)
    svc.start_background_tasks()
    svc.run()
