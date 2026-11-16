"""One-time federation setup: Root CA, service certificates and keys, and the
signed trust bundle.

Run with ``python -m siren setup``.  In a real deployment each service would
generate its own key pair and only send a CSR / public key to the CA; here
everything is generated in one place for convenience, but every private
key ends up only in the directory of the service that owns it.
"""

from __future__ import annotations

import json
import os
import secrets
import shutil
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from . import config
from .crypto import hybrid, pki
from .crypto.ec import keypair, scalar_to_b64
from .util import b64e, now_iso


def _write(path: Path, data: str | bytes, private: bool = False) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(data, str):
        data = data.encode()
    path.write_bytes(data)
    if private:
        os.chmod(path, 0o600)


def _ed25519_pem(sk) -> bytes:
    return sk.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                            serialization.NoEncryption())


def _raw_pub(sk) -> str:
    return b64e(sk.public_key().public_bytes(serialization.Encoding.Raw,
                                             serialization.PublicFormat.Raw))


def run_setup(home: Path, ports: dict | None = None, params: dict | None = None,
              host: str = "127.0.0.1", force: bool = False) -> config.Bundle:
    home = Path(home).resolve()
    if (home / "trust" / "bundle.json").exists():
        if not force:
            raise SystemExit(f"{home} already initialised (use --force to wipe it)")
        from .runner import stop_stale
        stop_stale(home)  # never wipe the pid files of services that are still running
        shutil.rmtree(home)
    home.mkdir(parents=True, exist_ok=True)
    ports = {**config.DEFAULT_PORTS, **(ports or {})}
    prm = {**config.DEFAULT_PARAMS, **(params or {})}

    # Root CA (its private key would be kept offline)
    root_key, root_cert = pki.make_root_ca()
    _write(home / "ca" / "root_ca.key", pki.key_pem(root_key), private=True)
    _write(home / "trust" / "root_ca.pem", pki.cert_pem(root_cert))

    services: dict[str, dict] = {}
    for name in config.SERVICES:
        key = pki.new_key()
        cert = pki.issue_cert(root_key, root_cert, key.public_key(), f"siren-{name}",
                              server=True, client=True, hosts=(host, "localhost"))
        _write(home / name / "tls.key", pki.key_pem(key), private=True)
        _write(home / name / "tls.pem", pki.cert_pem(cert))
        services[name] = {"url": f"https://{host}:{ports[name]}", "tls_fp": pki.fingerprint(cert),
                          "title": config.SERVICE_TITLES[name]}

    # Federation Coordinator: Member CA + roster signing key + admin secret
    ca_key, ca_cert = pki.make_intermediate_ca(root_key, root_cert, "SIREN Member CA")
    _write(home / "fc" / "member_ca.key", pki.key_pem(ca_key), private=True)
    _write(home / "fc" / "member_ca.pem", pki.cert_pem(ca_cert))
    fc_sk = Ed25519PrivateKey.generate()
    _write(home / "fc" / "roster_sign.key", _ed25519_pem(fc_sk), private=True)
    services["fc"]["roster_pk"] = _raw_pub(fc_sk)
    _write(home / "admin" / "admin.secret", secrets.token_hex(32), private=True)

    # TSA signing key
    tsa_sk = Ed25519PrivateKey.generate()
    _write(home / "tsa" / "sign.key", _ed25519_pem(tsa_sk), private=True)
    services["tsa"]["sign_pk"] = _raw_pub(tsa_sk)
    services["tsa"]["id"] = "siren-tsa-1"

    # Arbiter: signing key, escrow (opening) key, dispute decryption key
    arb_sk = Ed25519PrivateKey.generate()
    _write(home / "arbiter" / "sign.key", _ed25519_pem(arb_sk), private=True)
    y, Y = keypair()
    _write(home / "arbiter" / "escrow.key", scalar_to_b64(y), private=True)
    enc_sk, enc_pk = hybrid.x25519_keypair()
    _write(home / "arbiter" / "enc.key", b64e(enc_sk), private=True)
    services["arbiter"].update(sign_pk=_raw_pub(arb_sk), escrow_pk=Y.to_b64(), enc_pk=b64e(enc_pk))

    # Mix nodes
    for name in ("mix1", "mix2"):
        sk, pk = hybrid.x25519_keypair()
        _write(home / name / "mix.key", b64e(sk), private=True)
        services[name]["pk"] = b64e(pk)

    bundle = {"version": 1, "created_at": now_iso(), "params": prm, "services": services,
              "console": {"url": f"http://127.0.0.1:{ports['console']}"}}
    config.write_bundle(home, bundle, root_key)
    (home / "members").mkdir(exist_ok=True)
    (home / "logs").mkdir(exist_ok=True)
    (home / "README.txt").write_text(
        "SIREN runtime directory (generated). Each sub-directory holds the private state\n"
        "of one party. trust/ is public (Root CA + signed trust bundle).\n")
    return config.load_bundle(home)


if __name__ == "__main__":  # pragma: no cover
    import sys
    run_setup(Path(sys.argv[1] if len(sys.argv) > 1 else "data"), force=True)
    print(json.dumps({"ok": True}))
