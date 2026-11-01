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

    def resolve_dispute(self, envelope: dict, report_plaintext: dict, coordinator, reason: str) -> dict:
        """Revela o autor de UM relatório.

        1. decifrar identity_escrow com self.sk (cu.hybrid_decrypt)
        2. obter member_id e a assinatura de longo prazo
        3. verificar essa assinatura com a sign_pk do membro (está no Coordinator)
           -> se for válida, o membro não pode negar a autoria (não-repúdio)
        4. guardar em self.disputes e devolver {"report_id", "member_id", "valid": True/False}
        """
        raise NotImplementedError
