"""Coordinator administration (invitations and revocation)."""

from __future__ import annotations

from ..config import home_dir, load_bundle
from ..crypto import pki
from ..net.http import Client


class Admin:
    def __init__(self, home=None):
        self.home = home_dir(home)
        self.bundle = load_bundle(self.home)
        self.secret = (self.home / "admin" / "admin.secret").read_text().strip()
        self.client = Client(pki.client_context(self.bundle.root_ca_file))
        self.url = self.bundle.url("fc")

    def _h(self):
        return {"X-Admin-Token": self.secret}

    def invite(self, member_id: str, name: str, asn: int) -> str:
        r = self.client.post(self.url + "/admin/invite",
                             {"member_id": member_id, "name": name, "asn": asn}, headers=self._h())
        return r["code"]

    def revoke(self, member_id: str, reason: str = "revoked") -> dict:
        return self.client.post(self.url + "/admin/revoke",
                                {"member_id": member_id, "reason": reason}, headers=self._h())

    def members(self) -> dict:
        return self.client.get(self.url + "/admin/members", headers=self._h())
