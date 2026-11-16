"""Federation Coordinator (FC).

Responsibilities
* enrollment: verifies a one-time invitation code (out-of-band vetting of
  the operator), a Schnorr proof of possession of the member's ring key and
  a CSR; issues the member's mTLS certificate (Member CA) and a countersigned
  enrollment record;
* revocation: removes a member and immediately starts a new epoch;
* rosters: signs one roster per epoch (hash chained) and publishes it in the
  broker log, where it gets time-stamped;
* blind admission tokens (RFC 9474): every active member may obtain
  ``token_quota`` blindly signed tokens per epoch.

What the FC knows: who the members are and their public keys (it must, to
build the roster).  What it never learns: any report or corroboration
content (it is never a recipient), or who authored a message (ring
signatures do not involve the FC, and tokens are blind).
"""

from __future__ import annotations

import hmac
import os
import threading
import time

from cryptography.hazmat.primitives import serialization

from ..crypto import blindrsa, pki
from ..crypto.ec import GroupError, Point
from ..net.http import ApiError
from ..protocol import records
from ..protocol import roster as R
from ..util import b64d, b64e, now_iso, sha256_hex
from .base import BaseService, JsonState, main_for


class Coordinator(BaseService):
    def __init__(self, home=None):
        super().__init__("fc", home)
        self.fed = self.params["federation"]
        self.sk = serialization.load_pem_private_key((self.dir / "roster_sign.key").read_bytes(), None)
        self.ca_key = serialization.load_pem_private_key((self.dir / "member_ca.key").read_bytes(), None)
        self.ca_cert = pki.load_cert_pem((self.dir / "member_ca.pem").read_text())
        self.admin_secret = (self.home / "admin" / "admin.secret").read_text().strip()
        self.state = JsonState(self.dir / "state.json", {
            "members": {}, "invites": {}, "epoch": 0, "rosters": [], "issued": {}})
        self.lock = threading.RLock()
        self.token_keys: dict[int, object] = {}
        self.published = 0
        self._wake = threading.Event()
        if not self.state.data["rosters"]:
            self._new_epoch("genesis")
        for path, fn, method in [
            ("/admin/invite", self.h_invite, "POST"), ("/admin/revoke", self.h_revoke, "POST"),
            ("/admin/members", self.h_members, "GET"), ("/enroll", self.h_enroll, "POST"),
            ("/tokens", self.h_tokens, "POST"), ("/rosters", self.h_rosters, "GET"),
            ("/roster/latest", self.h_latest, "GET"), ("/registry", self.h_registry, "GET")]:
            self.route(method, path, fn)

    # ------------------------------------------------------------------
    # epochs and rosters
    # ------------------------------------------------------------------
    def _token_key(self, epoch: int):
        if epoch not in self.token_keys:
            path = self.dir / "token_keys" / f"epoch_{epoch}.pem"
            self.token_keys[epoch] = serialization.load_pem_private_key(path.read_bytes(), None)
        return self.token_keys[epoch]

    def _new_epoch(self, reason: str) -> dict:
        with self.lock:
            st = self.state.data
            epoch = st["epoch"] + 1
            key = blindrsa.generate_key(2048)
            kdir = self.dir / "token_keys"
            kdir.mkdir(exist_ok=True)
            (kdir / f"epoch_{epoch}.pem").write_bytes(key.private_bytes(
                serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption()))
            self.token_keys[epoch] = key
            active = [m for m in st["members"].values() if m["status"] == "active"]
            revoked = [m["member_id"] for m in st["members"].values() if m["status"] == "revoked"]
            prev = R.roster_hash(st["rosters"][-1]) if st["rosters"] else R.GENESIS
            ro = R.sign(R.build(federation=self.fed, epoch=epoch, issued_at=now_iso(),
                                members=active, token_key_pem=blindrsa.public_pem(key),
                                prev_hash=prev, reason=reason, revoked=revoked), self.sk)
            st["rosters"].append(ro)
            st["epoch"] = epoch
            self.state.save()
            self.log(f"new epoch {epoch} ({reason}); {len(active)} active members")
            self._wake.set()
            return ro

    def current_roster(self) -> dict:
        return self.state.data["rosters"][-1]

    def _publisher(self):
        """Push every roster to the broker log (retrying until accepted)."""
        while True:
            self._wake.wait(1.0)
            self._wake.clear()
            rosters = self.state.data["rosters"]
            while self.published < len(rosters):
                ro = rosters[self.published]
                try:
                    r = self.client.post(self.bundle.url("broker") + "/roster", ro)
                    self.published = max(self.published + 1, r.get("epoch", 0))
                    self.trace("send", peer="broker", kind="roster", size=len(str(ro)),
                               identity="FC (service certificate)",
                               content="public roster: member ids, public keys, token key",
                               note=f"epoch {ro['epoch']}", channel="mTLS 1.3")
                except ApiError as exc:
                    if exc.status == 409 and "already" in exc.message:
                        self.published += 1
                        continue
                    break

    def start_background_tasks(self):
        threading.Thread(target=self._publisher, daemon=True, name="roster-publisher").start()

    # ------------------------------------------------------------------
    # admin endpoints (protected by the admin secret over TLS)
    # ------------------------------------------------------------------
    def _admin(self, req):
        tok = req.headers.get("X-Admin-Token", "")
        if not hmac.compare_digest(tok.encode(), self.admin_secret.encode()):
            raise ApiError(403, "admin credential required")

    def h_invite(self, req):
        self._admin(req)
        b = req.json
        mid = str(b.get("member_id", ""))
        if not mid or not mid.replace("-", "").isalnum() or len(mid) > 40:
            raise ApiError(400, "member_id must be alphanumeric (dashes allowed)")
        with self.lock:
            if mid in self.state.data["members"]:
                raise ApiError(409, "member_id already used")
            code = b64e(os.urandom(16))
            self.state.data["invites"][sha256_hex(code.encode())] = {
                "member_id": mid, "name": str(b.get("name", mid))[:80],
                "asn": int(b.get("asn", 0)), "expires": time.time() + 7 * 86400, "used": False}
            self.state.save()
        self.log(f"invitation created for {mid}")
        return {"member_id": mid, "code": code}

    def h_revoke(self, req):
        self._admin(req)
        mid = req.json.get("member_id")
        reason = str(req.json.get("reason", "revoked by coordinator"))[:200]
        with self.lock:
            m = self.state.data["members"].get(mid)
            if not m or m["status"] != "active":
                raise ApiError(404, "no such active member")
            m["status"] = "revoked"
            m["revoked_at"] = now_iso()
            m["revocation_reason"] = reason
            self.state.save()
            ro = self._new_epoch(f"revoke {mid}")
        self.trace("store", peer="admin", kind="revocation", identity=f"member {mid} revoked",
                   content="roster without the member; new token key", note=f"epoch {ro['epoch']}")
        return {"epoch": ro["epoch"], "roster": ro}

    def h_members(self, req):
        self._admin(req)
        return {"members": list(self.state.data["members"].values()),
                "epoch": self.state.data["epoch"]}

    # ------------------------------------------------------------------
    # enrollment
    # ------------------------------------------------------------------
    def h_enroll(self, req):
        b = req.json
        try:
            mid, code = b["member_id"], b["code"]
            sign_pk, enc_pk, csr_pem, msig = b["sign_pk"], b["enc_pk"], b["csr"], b["member_sig"]
        except (KeyError, TypeError):
            raise ApiError(400, "missing enrollment fields") from None
        with self.lock:
            st = self.state.data
            inv = st["invites"].get(sha256_hex(str(code).encode()))
            if not inv or inv["used"] or inv["member_id"] != mid or inv["expires"] < time.time():
                raise ApiError(403, "invalid or expired invitation code")
            if b.get("name") != inv["name"] or b.get("asn") != inv["asn"]:
                raise ApiError(400, "name/ASN do not match the invitation")
            try:
                Point.from_b64(sign_pk)
                if len(b64d(enc_pk)) != 32:
                    raise ValueError
            except (GroupError, ValueError):
                raise ApiError(400, "invalid public keys") from None
            for m in st["members"].values():
                if m["sign_pk"] == sign_pk or m["enc_pk"] == enc_pk:
                    raise ApiError(409, "public key already registered")
            core = records.core(self.fed, mid, inv["name"], inv["asn"], sign_pk, enc_pk)
            if not records.member_verify(core, msig):
                raise ApiError(403, "proof of possession of the signing key failed")
            try:
                csr = pki.load_csr(csr_pem)
            except ValueError:
                raise ApiError(400, "invalid CSR") from None
            if pki.common_name(csr) != mid:
                raise ApiError(400, "CSR common name must be the member id")
            cert = pki.issue_cert(self.ca_key, self.ca_cert, csr.public_key(), mid,
                                  server=False, client=True, ou="Member", days=365)
            fp = pki.fingerprint(cert)
            rec = records.countersign(core, msig, fp, now_iso(), self.sk)
            st["members"][mid] = {"member_id": mid, "name": inv["name"], "asn": inv["asn"],
                                  "sign_pk": sign_pk, "enc_pk": enc_pk, "cert_fp": fp,
                                  "status": "active", "enrolled_at": rec["enrolled_at"],
                                  "record": rec}
            inv["used"] = True
            self.state.save()
            ro = self._new_epoch(f"enroll {mid}")
        self.trace("recv", peer=f"operator {mid} (invitation code)", kind="enrollment",
                   size=len(req.body), identity=f"{mid} (identity verified out-of-band)",
                   content="public keys + CSR + proof of possession (no secrets)",
                   fields=["member_id", "sign_pk", "enc_pk", "csr", "member_sig"])
        self.log(f"enrolled {mid} (cert {fp[:16]})")
        return {"cert": pki.cert_pem(cert), "chain": pki.cert_pem(self.ca_cert),
                "record": rec, "roster": ro}

    # ------------------------------------------------------------------
    # blind tokens (mTLS member authentication)
    # ------------------------------------------------------------------
    def h_tokens(self, req):
        ro = self.current_roster()
        m = R.is_active_fp(ro, req.peer_fp) if req.peer_fp else None
        if m is None:
            raise ApiError(403, "active member certificate required")
        b = req.json
        epoch = b.get("epoch")
        if epoch != ro["epoch"]:
            raise ApiError(409, f"epoch {ro['epoch']} is active")
        blinded = b.get("blinded") or []
        with self.lock:
            used = self.state.data["issued"].setdefault(str(epoch), {}).get(m["member_id"], 0)
            quota = int(self.params["token_quota"])
            if used + len(blinded) > quota:
                raise ApiError(429, f"token quota exceeded ({used}/{quota})")
            key = self._token_key(epoch)
            sigs = [b64e(blindrsa.blind_sign(key, b64d(x))) for x in blinded]
            self.state.data["issued"][str(epoch)][m["member_id"]] = used + len(blinded)
            self.state.save()
        # Blinded values are recorded so that the audit can show they are
        # unlinkable to the tokens later spent at the broker.
        with open(self.dir / "blinded_seen.txt", "a") as fh:
            for x in blinded:
                fh.write(sha256_hex(b64d(x)) + "\n")
        self.trace("recv", peer=f"{m['member_id']} (mTLS client certificate)", kind="token-issuance",
                   size=len(req.body), identity=f"{m['member_id']} (authenticated)",
                   content=f"{len(blinded)} blinded values (cannot be linked to the final tokens)",
                   fields=["epoch", "blinded[]"], channel="mTLS 1.3")
        return {"epoch": epoch, "sigs": sigs}

    # ------------------------------------------------------------------
    def h_rosters(self, req):
        return {"rosters": self.state.data["rosters"]}

    def h_latest(self, req):
        return self.current_roster()

    def h_registry(self, req):
        return {"records": [{"member_id": m["member_id"], "status": m["status"],
                             "record": m["record"], "revoked_at": m.get("revoked_at")}
                            for m in self.state.data["members"].values()]}


if __name__ == "__main__":
    main_for(Coordinator)
