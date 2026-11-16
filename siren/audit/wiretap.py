"""Passive wiretap: a TCP proxy that records every byte exchanged between a
client and a service, then checks that the capture only contains TLS 1.3
records (no plaintext JSON, no report content, no member identity - in TLS
1.3 even the client certificate travels encrypted)."""

from __future__ import annotations

import socket
import threading


class Wiretap:
    def __init__(self, target_host: str, target_port: int):
        self.target = (target_host, target_port)
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(8)
        self.port = self.sock.getsockname()[1]
        self.captured: list[tuple[str, bytes]] = []
        self._lock = threading.Lock()
        self._stop = False
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self):
        while not self._stop:
            try:
                c, _ = self.sock.accept()
            except OSError:
                return
            s = socket.create_connection(self.target)
            threading.Thread(target=self._pump, args=(c, s, "c2s"), daemon=True).start()
            threading.Thread(target=self._pump, args=(s, c, "s2c"), daemon=True).start()

    def _pump(self, src, dst, direction):
        try:
            while True:
                data = src.recv(65536)
                if not data:
                    break
                with self._lock:
                    self.captured.append((direction, data))
                dst.sendall(data)
        except OSError:
            pass
        finally:
            for s in (src, dst):
                try:
                    s.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass

    def close(self):
        self._stop = True
        self.sock.close()

    # ------------------------------------------------------------------
    def stream(self, direction: str) -> bytes:
        return b"".join(d for dr, d in self.captured if dr == direction)

    def analyze(self, markers: dict[str, str]) -> dict:
        res = {"bytes": 0, "records": {}, "versions": set(), "plaintext_hits": [], "parse_ok": True}
        names = {20: "change_cipher_spec", 21: "alert", 22: "handshake", 23: "application_data"}
        for direction in ("c2s", "s2c"):
            data = self.stream(direction)
            res["bytes"] += len(data)
            i = 0
            while i + 5 <= len(data):
                typ, ver, ln = data[i], data[i + 1:i + 3], int.from_bytes(data[i + 3:i + 5], "big")
                if typ not in names:
                    res["parse_ok"] = False
                    break
                key = f"{direction}:{names[typ]}"
                res["records"][key] = res["records"].get(key, 0) + 1
                res["versions"].add(ver.hex())
                i += 5 + ln
            for label, m in markers.items():
                if m.encode() in data:
                    res["plaintext_hits"].append((direction, label))
        res["versions"] = sorted(res["versions"])
        return res
