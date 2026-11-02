"""Federation Arbiter: resolve disputas sobre relatórios falsos.

É o único que consegue decifrar o campo `identity_escrow` dos relatórios
(cifrado com a sua chave pública). Só o faz quando há uma disputa.
Não consegue identificar corroboradores (as corroborações não têm esse campo).
"""

from src import crypto_utils as cu


class Arbiter:
    def __init__(self):
        self.sk, self.pk = cu.new_rsa_keypair()
        self.disputes = []  # histórico: (report_id, motivo, resultado)

    def resolve_dispute(self, seq: int, epoch_key: bytes, broker, coordinator, reason: str) -> dict:
        """Revela o autor de UM relatório.

        seq       -> número do envelope em disputa no Broker
        epoch_key -> chave do grupo da época do envelope, entregue por quem abre a
                     disputa (o Arbiter não é membro, não tem as chaves do grupo)

        1. ir buscar o envelope ao Broker (broker.get(seq)), em vez de confiar no
           conteúdo que o queixoso diz que lá está
        2. decifrar o envelope com epoch_key -> relatório + identity_escrow
        3. decifrar identity_escrow com self.sk (cu.hybrid_decrypt)
           -> member_id + assinatura feita com a chave de IDENTIDADE do autor
        4. verificar essa assinatura sobre sha256(relatório) com
           coordinator.get_sign_pk(member_id)
           -> válida: o autor não pode negar (não-repúdio)
           -> inválida ou escrow ilegível: relatório declarado inválido
        5. guardar em self.disputes e devolver
           {"report_id", "member_id" (ou None), "valid": True/False}
        """
        raise NotImplementedError
