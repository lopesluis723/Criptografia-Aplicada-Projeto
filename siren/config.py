"""Paths, default ports, protocol parameters and the signed trust bundle.

The *trust bundle* is created once by ``python -m siren setup`` and
distributed to every party.  It lists the URL, TLS certificate fingerprint
and public keys of every service and is signed by the Root CA, so clients
pin the exact keys of the coordinator, TSA, arbiter and mixes.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from .crypto import pki
from .util import b64d, canon

SERVICES = ("fc", "broker", "tsa", "arbiter", "mix1", "mix2")

DEFAULT_PORTS = {
    "console": 8440,
    "fc": 8441,
    "broker": 8442,
    "tsa": 8443,
    "arbiter": 8444,
    "mix1": 8445,
    "mix2": 8446,
}

SERVICE_TITLES = {
    "fc": "Federation Coordinator",
    "broker": "Distribution Broker",
    "tsa": "Time-Stamp Authority",
    "arbiter": "Federation Arbiter",
    "mix1": "Mix node 1",
    "mix2": "Mix node 2",
}

DEFAULT_PARAMS = {
    "federation": "SIREN-IXP-Federation",
    # trusted time-stamping / anti-replay
    "beacon_interval_s": 5.0,       # TSA beacon period
    "freshness_window_s": 120.0,    # max age of the beacon embedded in a message
    "clock_skew_s": 5.0,
    # mix network
    "mix_interval_s": 1.0,          # pool flush period (randomised +-50%)
    "mix_batch": 3,                 # flush early when this many messages are pooled
    "mix_max_delay_s": 0.4,         # extra random per-message delay
    # admission tokens
    "token_quota": 40,              # blind tokens per member per epoch
    # disputes
    "dispute_threshold": 1,         # distinct members needed to open a report
    # report size limit (bytes of canonical JSON)
    "max_content_bytes": 4096,
}


def home_dir(path: str | os.PathLike | None = None) -> Path:
    p = Path(path or os.environ.get("SIREN_HOME") or (Path.cwd() / "data"))
    return p.resolve()


@dataclass
class Bundle:
    """Verified trust bundle."""
    data: dict
    home: Path

    @property
    def params(self) -> dict:
        return self.data["params"]

    def svc(self, name: str) -> dict:
        return self.data["services"][name]

    def url(self, name: str) -> str:
        return self.data["services"][name]["url"]

    @property
    def root_ca_file(self) -> Path:
        return self.home / "trust" / "root_ca.pem"

    @property
    def console_url(self) -> str | None:
        return self.data.get("console", {}).get("url")

    def service_fps(self) -> dict:
        return {name: s["tls_fp"] for name, s in self.data["services"].items()}


def write_bundle(home: Path, data: dict, root_key) -> None:
    trust = home / "trust"
    trust.mkdir(parents=True, exist_ok=True)
    sig = root_key.sign(canon(data), ec.ECDSA(hashes.SHA256()))
    (trust / "bundle.json").write_text(json.dumps({"bundle": data, "sig": sig.hex()}, indent=1))


def load_bundle(home: str | os.PathLike | None = None) -> Bundle:
    """Load the bundle and verify the Root CA signature over it."""
    h = home_dir(home)
    raw = json.loads((h / "trust" / "bundle.json").read_text())
    root = pki.load_cert_pem((h / "trust" / "root_ca.pem").read_text())
    root.public_key().verify(bytes.fromhex(raw["sig"]), canon(raw["bundle"]),
                             ec.ECDSA(hashes.SHA256()))
    return Bundle(raw["bundle"], h)


def b64key(text: str) -> bytes:
    return b64d(text)
