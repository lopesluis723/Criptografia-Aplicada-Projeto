"""Start / stop the infrastructure services as separate OS processes.

Robustness against left-over processes:

* services started by the console / audit (attached mode) receive the PID
  of their parent in SIREN_PARENT_PID and exit by themselves as soon as the
  parent disappears (console killed, terminal closed, crash...);
* before starting, any SIREN service still running for the same runtime
  directory (found through the pid files *and* through the process list, in
  case the pid files were deleted) is stopped;
* if a port is still taken by something else, start() fails immediately
  with a clear message instead of a traceback from a child process.
"""

from __future__ import annotations

import os
import signal
import socket
import subprocess
import sys
import time
import urllib.parse
from pathlib import Path

from .config import load_bundle
from .crypto import pki
from .net.http import ApiError, Client

MODULES = {
    "tsa": ("siren.services.tsa", []),
    "broker": ("siren.services.broker", []),
    "fc": ("siren.services.coordinator", []),
    "arbiter": ("siren.services.arbiter", []),
    "mix2": ("siren.services.mix", ["--name", "mix2"]),
    "mix1": ("siren.services.mix", ["--name", "mix1"]),
}
ORDER = ["tsa", "broker", "fc", "arbiter", "mix2", "mix1"]

PROJECT_ROOT = Path(__file__).resolve().parent.parent


def free_ports(n: int) -> list[int]:
    socks, ports = [], []
    for _ in range(n):
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        socks.append(s)
        ports.append(s.getsockname()[1])
    for s in socks:
        s.close()
    return ports


def port_free(host: str, port: int) -> bool:
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        s.bind((host, port))
        return True
    except OSError:
        return False
    finally:
        s.close()


# ----------------------------------------------------------------------
# finding and stopping left-over service processes
# ----------------------------------------------------------------------

def siren_processes(home: Path | None = None) -> list[tuple[int, str]]:
    """SIREN service processes currently running (optionally only those of
    one runtime directory)."""
    try:
        out = subprocess.run(["ps", "-axww", "-o", "pid=,command="], capture_output=True,
                             text=True, timeout=5).stdout
    except (OSError, subprocess.SubprocessError):
        return []
    found = []
    for line in out.splitlines():
        line = line.strip()
        if "siren.services." not in line:
            continue
        pid_s, _, cmd = line.partition(" ")
        if home is not None and f"--home {Path(home).resolve()}" not in cmd:
            continue
        try:
            pid = int(pid_s)
        except ValueError:
            continue
        if pid != os.getpid():
            found.append((pid, cmd))
    return found


def _is_siren_pid(pid: int) -> bool:
    return any(p == pid for p, _ in siren_processes())


def _terminate(pids: list[int], timeout: float = 5.0) -> None:
    for pid in pids:
        try:
            os.kill(pid, signal.SIGTERM)
        except (ProcessLookupError, PermissionError):
            pass
    end = time.time() + timeout
    alive = list(pids)
    while alive and time.time() < end:
        time.sleep(0.1)
        alive = [p for p in alive if _alive(p)]
    for pid in alive:
        try:
            os.kill(pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass


def _alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    # a zombie child still answers kill(0): reap it if it is ours
    try:
        done, _ = os.waitpid(pid, os.WNOHANG)
        return done == 0
    except ChildProcessError:
        return True


def stop_stale(home: Path) -> list[int]:
    """Stop every SIREN service of this runtime directory still running."""
    home = Path(home).resolve()
    pids = set()
    run = home / "run"
    for name in ORDER:
        pid_file = run / f"{name}.pid"
        if pid_file.exists():
            try:
                pid = int(pid_file.read_text())
                if _is_siren_pid(pid):
                    pids.add(pid)
            except ValueError:
                pass
            pid_file.unlink(missing_ok=True)
    pids |= {pid for pid, _ in siren_processes(home)}
    if pids:
        _terminate(sorted(pids))
    return sorted(pids)


def stop_detached(home: Path) -> list[int]:
    """Used by `python -m siren down`."""
    return stop_stale(home)


# ----------------------------------------------------------------------
class Cluster:
    def __init__(self, home: Path, trace_url: str | None = None):
        self.home = Path(home).resolve()
        self.trace_url = trace_url
        self.procs: dict[str, subprocess.Popen] = {}

    def _check_ports(self) -> None:
        bundle = load_bundle(self.home)
        busy = []
        for name in ORDER:
            u = urllib.parse.urlsplit(bundle.url(name))
            if not port_free(u.hostname, u.port):
                busy.append(f"{name} ({u.hostname}:{u.port})")
        if busy:
            others = siren_processes()
            hint = ""
            if others:
                hint = ("\nSIREN services from another runtime directory are still running "
                        f"(pids {', '.join(str(p) for p, _ in others)}): stop them with "
                        "`python -m siren --home <that directory> down` or `kill <pid>`.")
            raise RuntimeError("ports already in use by another program: " + ", ".join(busy) + hint)

    def start(self, detach: bool = False, timeout: float = 30.0) -> None:
        stopped = stop_stale(self.home)
        if stopped:
            print(f"[siren] stopped {len(stopped)} left-over service process(es) "
                  f"from a previous run: {stopped}", flush=True)
        self._check_ports()
        env = dict(os.environ)
        env["PYTHONPATH"] = str(PROJECT_ROOT) + os.pathsep + env.get("PYTHONPATH", "")
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        if self.trace_url:
            env["SIREN_TRACE_URL"] = self.trace_url
        else:
            env.pop("SIREN_TRACE_URL", None)
        if detach:
            env.pop("SIREN_PARENT_PID", None)
        else:
            env["SIREN_PARENT_PID"] = str(os.getpid())   # children die with us
        (self.home / "logs").mkdir(exist_ok=True)
        (self.home / "run").mkdir(exist_ok=True)
        try:
            for name in ORDER:
                mod, args = MODULES[name]
                out = open(self.home / "logs" / f"{name}.out", "a")
                p = subprocess.Popen([sys.executable, "-m", mod, "--home", str(self.home), *args],
                                     env=env, stdout=out, stderr=subprocess.STDOUT,
                                     cwd=str(PROJECT_ROOT), start_new_session=detach)
                self.procs[name] = p
                (self.home / "run" / f"{name}.pid").write_text(str(p.pid))
            self.wait_ready(timeout)
        except BaseException:
            self.stop()
            raise

    def wait_ready(self, timeout: float = 30.0) -> None:
        bundle = load_bundle(self.home)
        client = Client(pki.client_context(bundle.root_ca_file), timeout=3)
        deadline = time.time() + timeout
        pending = list(ORDER)
        while pending and time.time() < deadline:
            for name in list(pending):
                p = self.procs.get(name)
                if p is not None and p.poll() is not None:
                    log = (self.home / "logs" / f"{name}.out").read_text()[-2000:]
                    raise RuntimeError(f"service {name} exited:\n{log}")
                try:
                    client.get(bundle.url(name) + "/health")
                    pending.remove(name)
                except ApiError:
                    pass
            time.sleep(0.2)
        if pending:
            raise RuntimeError(f"services not ready: {pending}")
        # wait until the genesis roster reached the broker log
        while time.time() < deadline:
            try:
                if client.get(bundle.url("broker") + "/stats")["epoch"] >= 1:
                    return
            except ApiError:
                pass
            time.sleep(0.2)
        raise RuntimeError("broker did not receive the genesis roster")

    def stop(self) -> None:
        for name in reversed(ORDER):
            p = self.procs.get(name)
            if p and p.poll() is None:
                p.terminate()
        for p in self.procs.values():
            try:
                p.wait(timeout=5)
            except subprocess.TimeoutExpired:
                p.kill()
        for name in ORDER:
            (self.home / "run" / f"{name}.pid").unlink(missing_ok=True)
        self.procs.clear()
