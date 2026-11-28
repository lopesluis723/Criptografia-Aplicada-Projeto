"""Federation Arbiter: resolve disputas sobre relatórios falsos.

É o único que consegue decifrar o campo `identity_escrow` dos relatórios
(cifrado com a sua chave pública). Só o faz quando há uma disputa.
Não consegue identificar corroboradores (as corroborações não têm esse campo).
"""

import json

from src import crypto_utils as cu
from src.envelope import envelope_bytes, report_hash


class Arbiter:
    def __init__(self):
        self.sk, self.pk = cu.new_rsa_keypair()
        self.disputes = []  # histórico: (report_id, motivo, resultado)

    def resolve_dispute(self, seq: int, report_key: bytes, broker, coordinator, reason: str) -> dict:
        """Revela o autor de UM relatório.

        seq       -> número do envelope em disputa no Broker
        report_key -> chave DESTE relatório, entregue por quem abre a disputa
                      (o Arbiter não é membro, não tem cópia; e com ela só
                       consegue abrir este relatório, não os outros)

        1. ir buscar o envelope ao Broker (broker.get(seq)), em vez de confiar no
           conteúdo que o queixoso diz que lá está
        2. decifrar o envelope com report_key -> relatório + identity_escrow
        3. decifrar identity_escrow com self.sk (cu.hybrid_decrypt)
           -> member_id + assinatura feita com a chave de IDENTIDADE do autor
        4. verificar essa assinatura sobre sha256(relatório) com
           coordinator.get_sign_pk(member_id)
           -> válida: o autor não pode negar (não-repúdio)
           -> inválida ou escrow ilegível: relatório declarado inválido
        5. guardar em self.disputes e devolver
           {"report_id", "member_id" (ou None), "valid": True/False}
        """
        # 1. o envelope vem do Broker, não do queixoso
        envelope = broker.get(seq)
        if envelope["type"] != "report":
            raise ValueError(f"o envelope n.º {seq} não é um relatório")

        # 2. decifrar com a chave do relatório (o cabeçalho é o AAD, como no membro)
        header = {"type": envelope["type"], "epoch": envelope["epoch"]}
        plaintext = cu.aes_decrypt(report_key, envelope["nonce"], envelope["ciphertext"],
                                   aad=envelope_bytes(header))
        if plaintext is None:
            # a culpa é de quem abriu a disputa (chave errada), não do autor
            raise ValueError("a chave dada não abre este envelope")
        content = json.loads(plaintext)
        report = content["report"]

        # 3 e 4. abrir o escrow e verificar a assinatura de identidade
        member_id = self._open_escrow(content.get("identity_escrow"), report, coordinator)

        # 5. registar e devolver
        result = {"report_id": report["report_id"], "member_id": member_id,
                  "valid": member_id is not None}
        self.disputes.append((report["report_id"], reason, result))
        return result

    def _open_escrow(self, escrow, report: dict, coordinator):
        """Devolve o member_id do autor, ou None se o escrow for lixo ou a assinatura falhar."""
        try:
            # 3. só a chave privada do Arbiter abre isto
            blob = {campo: bytes.fromhex(valor) for campo, valor in escrow.items()}
            identity = json.loads(cu.hybrid_decrypt(self.sk, blob))
            member_id = identity["member_id"]
            signature = bytes.fromhex(identity["signature"])
            # 4. a chave de identidade vem do Coordinator, não do escrow:
            #    não dá para pôr o nome de outro membro (não temos a chave dele)
            sign_pk = coordinator.get_sign_pk(member_id)
        except Exception:
            # escrow em falta, cifrado para outro, mal formado, membro desconhecido...
            return None
        if not cu.verify(sign_pk, signature, report_hash(report)):
            return None
        return member_id
