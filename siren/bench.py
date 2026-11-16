"""Micro-benchmarks used in the report (costs of the chosen mechanisms).

    python -m siren.bench [--sizes 5,10,25,50,100]
"""

from __future__ import annotations

import argparse
import json
import statistics
import time

from .crypto import blindrsa, hybrid, ringsig
from .crypto.ec import keypair
from .protocol import messages as M
from .util import canon


def _t(fn, reps=3):
    xs = []
    for _ in range(reps):
        t = time.perf_counter()
        out = fn()
        xs.append(time.perf_counter() - t)
    return statistics.median(xs) * 1000, out


def run(sizes):
    rows = []
    for n in sizes:
        keys = [keypair() for _ in range(n)]
        ring = [p for _, p in keys]
        _, Y = keypair()
        reps = 3 if n <= 50 else 1
        t_sign_r, sig_r = _t(lambda: ringsig.sign(b"m", ring, n // 2, keys[n // 2][0], b"s", escrow_pk=Y), reps)
        t_ver_r, ok_r = _t(lambda: ringsig.verify(b"m", ring, b"s", sig_r, escrow_pk=Y), reps)
        t_sign_c, sig_c = _t(lambda: ringsig.sign(b"m", ring, 0, keys[0][0], b"s"), reps)
        t_ver_c, ok_c = _t(lambda: ringsig.verify(b"m", ring, b"s", sig_c), reps)
        assert ok_r and ok_c
        encs = [hybrid.x25519_keypair() for _ in range(n)]
        pt = b"x" * M.inner_bucket(n)
        t_enc, (env, _) = _t(lambda: hybrid.seal_multi(pt, [pk for _, pk in encs], b"h"), reps)
        t_dec, _ = _t(lambda: hybrid.open_multi(env, n - 1, encs[-1][0], b"h"), reps)
        rows.append({
            "n": n,
            "report_sig_bytes": len(canon(sig_r.to_dict())),
            "corroboration_sig_bytes": len(canon(sig_c.to_dict())),
            "sign_report_ms": round(t_sign_r, 1), "verify_report_ms": round(t_ver_r, 1),
            "sign_corr_ms": round(t_sign_c, 1), "verify_corr_ms": round(t_ver_c, 1),
            "padded_inner_bytes": M.inner_bucket(n),
            "envelope_bytes": len(canon(env)),
            "onion_packet_bytes": M.mix_payload_size(n) + 2 * (32 + 16 + 17),
            "encrypt_ms": round(t_enc, 2), "decrypt_ms": round(t_dec, 2),
        })
    key = blindrsa.generate_key(2048)
    msg = blindrsa.prepare(b"token")
    t_blind, (blinded, inv) = _t(lambda: blindrsa.blind(key.public_key(), msg), 5)
    t_bsign, bs = _t(lambda: blindrsa.blind_sign(key, blinded), 5)
    t_fin, sig = _t(lambda: blindrsa.finalize(key.public_key(), msg, bs, inv), 5)
    t_v, _ = _t(lambda: blindrsa.verify(key.public_key(), msg, sig), 5)
    return {"ring": rows, "blind_rsa_2048_ms": {"blind": round(t_blind, 2), "sign": round(t_bsign, 2),
                                                "finalize": round(t_fin, 2), "verify": round(t_v, 2)}}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--sizes", default="5,10,25,50,100")
    ap.add_argument("--json")
    a = ap.parse_args()
    res = run([int(x) for x in a.sizes.split(",")])
    hdr = ("n", "report_sig_bytes", "corroboration_sig_bytes", "sign_report_ms", "verify_report_ms",
           "sign_corr_ms", "verify_corr_ms", "envelope_bytes", "onion_packet_bytes")
    print(" | ".join(hdr))
    for r in res["ring"]:
        print(" | ".join(str(r[k]) for k in hdr))
    print("blind RSA-2048 (ms):", res["blind_rsa_2048_ms"])
    if a.json:
        open(a.json, "w").write(json.dumps(res, indent=1))


if __name__ == "__main__":
    main()
