"""Membro da federação (um operador de rede).

Publica relatórios, corrobora relatórios de outros, lê tudo o que está no
Broker e pode abrir disputas.
"""

import json

from src import crypto_utils as cu
from src.envelope import envelope_bytes, envelope_hash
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
        self.rejected = []             # (seq, motivo) de cada envelope rejeitado no fetch

    # --------------------------------------------------------------- entrada
    def join(self, coordinator) -> None:
        """Regista-se no Coordinator e obtém a chave e o pseudónimo da época atual."""
        # 1. dar ao Coordinator as chaves PÚBLICAS (as privadas nunca saem daqui)
        coordinator.register_member(self.member_id, self.rsa_pk, self.sign_pk)
        # 2. receber a chave do grupo da época atual
        self.update_epoch_key(coordinator, coordinator.epoch)
        # 3. (fase 4) self.get_pseudonym(coordinator, coordinator.epoch)

    def update_epoch_key(self, coordinator, epoch: int) -> None:
        """Pede a chave da época ao Coordinator e decifra-a com a chave RSA privada."""
        # vem cifrada com a nossa chave pública RSA (o Coordinator recusa se estivermos revogados)
        enc = coordinator.get_epoch_key(self.member_id, epoch)
        # só a nossa chave privada a abre
        self.epoch_keys[epoch] = cu.rsa_decrypt(self.rsa_sk, enc)

    def sync_epoch(self, coordinator) -> int:
        """Pergunta ao Coordinator qual é a época atual e, se for nova, pede a chave.

        Chamar antes de publicar. Devolve a época atual.
        (Se estivermos revogados, o update_epoch_key dá PermissionError.)
        """
        epoch = coordinator.epoch
        if epoch not in self.epoch_keys:
            self.update_epoch_key(coordinator, epoch)
            # (fase 4) aqui também se pede o pseudónimo da época nova
        return epoch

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

        FASE 3 (agora): já cifrado; ainda sem pseudónimo e sem escrow.
        """
        # 1. o relatório cumpre o formato do enunciado?
        erros = validate_report(report)
        if erros:
            raise ValueError("relatório inválido: " + "; ".join(erros))

        # 2. precisamos da chave da época (um revogado não tem a da época atual)
        if epoch not in self.epoch_keys:
            raise PermissionError(f"não temos a chave da época {epoch}")
        key = self.epoch_keys[epoch]

        # 3. o que vai escondido (na fase 4 junta-se aqui o identity_escrow)
        plaintext = json.dumps({"report": report}).encode()

        # 4. cifrar com AES-GCM. O cabeçalho vai em claro mas entra como AAD:
        #    se alguém o mudar, a decifragem falha.
        header = {"type": "report", "epoch": epoch}
        nonce, ciphertext = cu.aes_encrypt(key, plaintext, aad=envelope_bytes(header))

        envelope = {**header, "nonce": nonce, "ciphertext": ciphertext}

        # 5. pedir o carimbo à TSA (só lhe enviamos o hash) e pô-lo no envelope
        envelope["timestamp"] = tsa.timestamp(envelope_hash(envelope))

        # 6. entregar ao Broker
        broker.publish(envelope)
        return report["report_id"]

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

        FASE 3 (agora): carimbo, época ainda aberta, decifrar, report_id repetido e formato.
        """
        validas = []
        for seq, envelope in broker.fetch(self.last_seq):
            # da próxima vez só pedimos o que vier depois deste
            self.last_seq = seq

            # 1. o carimbo é da TSA e é deste envelope? (senão foi alterado)
            if not tsa.verify_token(envelope["timestamp"], envelope_hash(envelope)):
                self.rejected.append((seq, "carimbo da TSA inválido"))
                continue

            # 2. a época do envelope ainda estava aberta quando foi carimbado?
            #    (um revogado tem a chave antiga, mas o carimbo dele é posterior
            #     ao início da época nova, e a TSA não deixa mentir na ordem)
            epoch = envelope["epoch"]
            fim = coordinator.epoch_end_serial(epoch)
            if fim is not None and envelope["timestamp"]["serial"] > fim:
                self.rejected.append((seq, f"época {epoch} já tinha acabado"))
                continue

            # 3. temos a chave da época do envelope? se não, pedimo-la
            #    (quem esteve offline pode ter perdido uma mudança de época)
            if epoch not in self.epoch_keys:
                try:
                    self.update_epoch_key(coordinator, epoch)
                except PermissionError:
                    self.rejected.append((seq, f"sem chave da época {epoch}"))
                    continue

            # 4. decifrar (o cabeçalho tem de ser o mesmo, porque é o AAD)
            header = {"type": envelope["type"], "epoch": epoch}
            plaintext = cu.aes_decrypt(self.epoch_keys[epoch], envelope["nonce"],
                                       envelope["ciphertext"], aad=envelope_bytes(header))
            if plaintext is None:
                self.rejected.append((seq, "não decifra (alterado ou chave errada)"))
                continue
            content = json.loads(plaintext)

            if envelope["type"] == "report":
                report = content["report"]
                rid = report.get("report_id")

                # 5. anti-replay: este report_id já apareceu antes?
                if rid in self.seen_reports:
                    self.rejected.append((seq, "report_id repetido (replay)"))
                    continue

                # 6. o relatório cumpre o formato do enunciado?
                if validate_report(report):
                    self.rejected.append((seq, "relatório com formato inválido"))
                    continue

                # tudo bem: guardar (o pseudónimo do autor só existe na fase 4)
                self.seen_reports[rid] = {"report": report, "pseudonym": None,
                                          "seq": seq, "epoch": epoch}
                validas.append({"seq": seq, "type": "report", "report": report})

        return validas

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
