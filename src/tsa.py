"""Time-Stamping Authority (TSA).

Recebe apenas um HASH (não vê o conteúdo nem quem pede) e devolve um token
assinado com (hash, hora, número de série). O número de série é sempre
crescente: prova a ORDEM dos relatórios (quem reportou primeiro).
"""

from datetime import datetime, timezone

from src import crypto_utils as cu


class TSA:
    def __init__(self):
        self.sk, self.pk = cu.new_signing_keypair()
        self.serial = 0

    @staticmethod
    def now() -> str:
        return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    def timestamp(self, data_hash: bytes) -> dict:
        """Devolve {"hash": hex, "time": ISO 8601 UTC, "serial": n, "signature": bytes}.

        A assinatura é sobre hash + time + serial juntos.
        """
        # TODO: self.serial += 1 ; montar os bytes ; cu.sign(self.sk, ...)
        raise NotImplementedError

    def verify_token(self, token: dict, data_hash: bytes) -> bool:
        """Verifica a assinatura do token e que o hash corresponde aos dados."""
        raise NotImplementedError
