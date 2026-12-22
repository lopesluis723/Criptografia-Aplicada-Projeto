"""Time-Stamping Authority (TSA).

Recebe apenas um HASH (não vê o conteúdo nem quem pede) e devolve um token
assinado com (hash, hora, número de série). O número de série é sempre
crescente: prova a ORDEM dos relatórios (quem reportou primeiro).
"""

from datetime import datetime, timezone

from src import crypto_utils as cu


class TSA:
    def __init__(self):
        self.sk, self.pk = cu.new_signing_keypair()  # par de chaves Ed25519 da TSA
        self.serial = 0                               # n.º de ordem, sempre a subir

    @staticmethod
    def now() -> str:
        return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    @staticmethod
    def _token_bytes(hash_hex: str, time: str, serial: int) -> bytes:
        """Junta os três campos num só bloco de bytes, que é o que se assina."""
        return f"{hash_hex}|{time}|{serial}".encode()

    def timestamp(self, data_hash: bytes) -> dict:
        """Devolve {"hash": hex, "time": ISO 8601 UTC, "serial": n, "signature": bytes}.

        A assinatura é sobre hash + time + serial juntos.
        """
        self.serial += 1
        hash_hex = data_hash.hex()
        time = self.now()
        signature = cu.sign(self.sk, self._token_bytes(hash_hex, time, self.serial))
        return {"hash": hash_hex, "time": time, "serial": self.serial, "signature": signature}

    def verify_token(self, token: dict, data_hash: bytes) -> bool:
        """Verifica a assinatura do token e que o hash corresponde aos dados."""
        return verify_token_with_pk(self.pk, token, data_hash)


def verify_token_with_pk(tsa_pk, token: dict, data_hash: bytes) -> bool:
    """O mesmo, mas só com a chave PÚBLICA da TSA.

    É o que os membros usam quando a TSA é outro programa: verificam os
    carimbos sozinhos, sem perguntar à TSA.
    """
    # 1. o carimbo é DESTES dados? (senão alguém reaproveitou um carimbo)
    if token["hash"] != data_hash.hex():
        return False
    # 2. o carimbo foi mesmo feito pela TSA e ninguém o alterou?
    data = TSA._token_bytes(token["hash"], token["time"], token["serial"])
    return cu.verify(tsa_pk, token["signature"], data)