"""Membro da federação (um operador de rede).

Publica relatórios, corrobora relatórios de outros, lê tudo o que está no
Broker e pode abrir disputas.
"""

import json

from src import crypto_utils as cu
from src.report import new_report_id, validate_report


class Member:
    def __init__(self, member_id: str):
        self.member_id = member_id

        # chave RSA: para receber a chave de grupo cifrada
        self.rsa_sk, self.rsa_pk = cu.new_rsa_keypair()
        # chave Ed25519 de longo prazo: a "identidade" (usada no campo para o Arbiter)
        self.sign_sk, self.sign_pk = cu.new_signing_keypair()

        self.epoch_keys = {}   # epoch -> chave AES
        self.pseudonyms = {}   # epoch -> {"sk": ..., "pk": ..., "cert": int}

        self.last_seq = 0      # última mensagem lida do Broker (para quem esteve offline)
        # report_id -> {"report": ..., "pseudonym": pk do autor, "seq": n, "epoch": e}
        # (a máscara do autor serve para rejeitar autocorroborações; o seq e a época
        #  servem para abrir disputas)
        self.seen_reports = {}
        self.corroborations = {}       # report_id -> set(pseudónimos que corroboraram)

    # --------------------------------------------------------------- entrada
    def join(self, coordinator) -> None:
        """Regista-se no Coordinator e obtém a chave e o pseudónimo da época atual."""
        # TODO: coordinator.register_member(...) ; self.update_epoch_key(...) ; self.get_pseudonym(...)
        raise NotImplementedError

    def update_epoch_key(self, coordinator, epoch: int) -> None:
        """Pede a chave da época ao Coordinator e decifra-a com a chave RSA privada."""
        # TODO: enc = coordinator.get_epoch_key(...) ; self.epoch_keys[epoch] = cu.rsa_decrypt(...)
        raise NotImplementedError

    def get_pseudonym(self, coordinator, epoch: int) -> None:
        """Gera um pseudónimo para a época e pede ao Coordinator que o assine às cegas.

        1. gerar par Ed25519 (o pseudónimo)
        2. msg = epoch + bytes da chave pública
        3. blinded, r = cu.blind(coordinator.blind_pk(epoch), msg)
        4. s' = coordinator.sign_pseudonym(...)
        5. cert = cu.unblind(coordinator.blind_pk(epoch), s', r)
        """
        raise NotImplementedError

    # ------------------------------------------------------------- publicar
    def publish_report(self, report: dict, epoch: int, tsa, broker, arbiter_pk) -> str:
        """Publica um relatório. Devolve o report_id.

        1. validar o relatório (validate_report)
        2. identity_escrow = cu.hybrid_encrypt(arbiter_pk, member_id + assinatura
           com a chave de LONGO PRAZO sobre o hash do relatório)
           -> só o Arbiter consegue abrir, e o membro não pode negar (assinou)
        3. plaintext = relatório + identity_escrow
        4. cifrar com AES-GCM e a chave da época (cabeçalho como AAD)
        5. assinar o envelope com o PSEUDÓNIMO + juntar o certificado cego
        6. pedir timestamp à TSA sobre o hash do envelope
        7. broker.publish(envelope)
        """
        raise NotImplementedError

    def corroborate(self, report_id: str, epoch: int, tsa, broker) -> None:
        """Corrobora um relatório de outro membro.

        Igual ao publish_report, mas o conteúdo é só {"report_id", "corroboration_id"}
        e não leva identity_escrow (os corroboradores nunca são revelados).
        Não pode corroborar os próprios relatórios.
        """
        raise NotImplementedError

    # ----------------------------------------------------------------- ler
    def fetch(self, broker, coordinator, tsa) -> list:
        """Vai buscar ao Broker tudo o que há desde self.last_seq e verifica cada envelope.

        Para cada envelope:
        - timestamp da TSA válido?
        - certificado cego do pseudónimo válido com a chave DA ÉPOCA do envelope
          (cu.blind_verify(coordinator.blind_pk(epoch), ...))?
        - assinatura do pseudónimo válida?
        - decifra com a chave da época? (se não tiver a chave -> foi revogado)
        - relatório: report_id ainda não visto? (anti-replay) validate_report?
        - corroboração: pseudónimo ainda não corroborou este relatório?
                        pseudónimo diferente do autor do relatório?
        Devolve a lista de mensagens válidas.
        """
        raise NotImplementedError

    def confidence(self, report_id: str) -> int:
        """Número de corroborações independentes de um relatório."""
        raise NotImplementedError

    # ------------------------------------------------------------- disputas
    def open_dispute(self, arbiter, broker, coordinator, report_id: str, reason: str):
        """Pede ao Arbiter para revelar o autor de um relatório.

        Encontra o seq do envelope desse report_id e chama
        arbiter.resolve_dispute(seq, chave_da_época_do_envelope, broker, coordinator, reason).
        """
        raise NotImplementedError
