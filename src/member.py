"""Membro da federação (um operador de rede).

Publica relatórios, corrobora relatórios de outros, lê tudo o que está no
Broker e pode abrir disputas.
"""

import json

from src import crypto_utils as cu
from src.envelope import (envelope_bytes, envelope_hash, pseudonym_message,
                          report_hash, signed_bytes)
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
        # 3. pedir o pseudónimo (assinado às cegas) da época atual
        self.get_pseudonym(coordinator, coordinator.epoch)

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
        # pseudónimo à parte: o fetch pode ter ido buscar a chave sem o pseudónimo
        if epoch not in self.pseudonyms:
            self.get_pseudonym(coordinator, epoch)
        return epoch

    def get_pseudonym(self, coordinator, epoch: int) -> None:
        """Gera um pseudónimo para a época e pede ao Coordinator que o assine às cegas.

        1. gerar par Ed25519 (o pseudónimo)
        2. msg = epoch + bytes da chave pública
        3. blinded, r = cu.blind(coordinator.blind_pk(epoch), msg)
        4. s' = coordinator.sign_pseudonym(...)
        5. cert = cu.unblind(coordinator.blind_pk(epoch), s', r)
        """
        # 1. par Ed25519 novo: este é o "nome" do membro durante esta época
        sk, pk = cu.new_signing_keypair()
        pk_bytes = cu.public_key_bytes(pk)

        # 2. a mensagem a certificar liga o pseudónimo à época
        msg = pseudonym_message(epoch, pk_bytes)

        # 3. esconder a mensagem com um r aleatório (o Coordinator não a vê)
        blind_pk = coordinator.blind_pk(epoch)
        blinded, r = cu.blind(blind_pk, msg)

        # 4. o Coordinator sabe QUEM pede (recusa revogados e segundos pedidos),
        #    mas assina sem saber O QUE assina
        blind_signature = coordinator.sign_pseudonym(self.member_id, epoch, blinded)

        # 5. tirar o r: fica uma assinatura RSA normal da mensagem
        cert = cu.unblind(blind_pk, blind_signature, r)
        if not cu.blind_verify(blind_pk, msg, cert):
            raise ValueError("o Coordinator devolveu um certificado inválido")

        self.pseudonyms[epoch] = {"sk": sk, "pk": pk_bytes, "cert": cert}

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
        # 1. o relatório cumpre o formato do enunciado?
        erros = validate_report(report)
        if erros:
            raise ValueError("relatório inválido: " + "; ".join(erros))

        # 2. precisamos da chave e do pseudónimo da época
        #    (um revogado não tem os da época atual)
        if epoch not in self.epoch_keys or epoch not in self.pseudonyms:
            raise PermissionError(f"não temos a chave ou o pseudónimo da época {epoch}")
        key = self.epoch_keys[epoch]

        # 3. o que vai escondido: o relatório e a identidade cifrada para o Arbiter
        content = {"report": report,
                   "identity_escrow": self._identity_escrow(report, arbiter_pk)}
        plaintext = json.dumps(content).encode()

        # 4. cifrar com AES-GCM. O cabeçalho vai em claro mas entra como AAD:
        #    se alguém o mudar, a decifragem falha.
        header = {"type": "report", "epoch": epoch}
        nonce, ciphertext = cu.aes_encrypt(key, plaintext, aad=envelope_bytes(header))

        envelope = {**header, "nonce": nonce, "ciphertext": ciphertext}

        # 5. assinar com o pseudónimo e juntar o certificado do Coordinator
        self._sign_envelope(envelope, epoch)

        # 6. pedir o carimbo à TSA (só lhe enviamos o hash) e pô-lo no envelope
        envelope["timestamp"] = tsa.timestamp(envelope_hash(envelope))

        # 7. entregar ao Broker
        broker.publish(envelope)
        return report["report_id"]

    def _identity_escrow(self, report: dict, arbiter_pk) -> dict:
        """Quem é o autor + assinatura com a chave de IDENTIDADE, cifrado para o Arbiter.

        - a assinatura é sobre o hash do relatório: o autor não pode negar
          que o escreveu (não-repúdio)
        - vai cifrado com a chave pública do Arbiter: mais ninguém o abre
        """
        identity = {
            "member_id": self.member_id,
            "signature": cu.sign(self.sign_sk, report_hash(report)).hex(),
        }
        blob = cu.hybrid_encrypt(arbiter_pk, json.dumps(identity).encode())
        # o JSON não aceita bytes: passar para texto hex
        return {campo: valor.hex() for campo, valor in blob.items()}

    def _sign_envelope(self, envelope: dict, epoch: int) -> None:
        """Junta o pseudónimo e o certificado da época e assina o envelope com ele."""
        pseudonym = self.pseudonyms[epoch]
        envelope["pseudonym_pk"] = pseudonym["pk"]
        envelope["pseudonym_cert"] = pseudonym["cert"]
        # a assinatura cobre tudo o que está acima (cabeçalho, ciphertext, pseudónimo...)
        envelope["signature"] = cu.sign(pseudonym["sk"], signed_bytes(envelope))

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
        validas = []
        for seq, envelope in broker.fetch(self.last_seq):
            # da próxima vez só pedimos o que vier depois deste
            self.last_seq = seq

            # Um envelope mal formado (campo em falta, tipo errado, lixo cifrado...)
            # não pode parar o fetch: senão qualquer um bloqueava a leitura a todos.
            try:
                resultado = self._check_envelope(seq, envelope, coordinator, tsa)
            except (KeyError, TypeError, ValueError, AttributeError):
                resultado = "envelope mal formado"

            if isinstance(resultado, str):      # texto = motivo da rejeição
                self.rejected.append((seq, resultado))
            elif resultado is not None:         # dict = mensagem válida
                validas.append(resultado)

        return validas

    def _check_envelope(self, seq: int, envelope: dict, coordinator, tsa):
        """Verifica UM envelope.

        Devolve a mensagem válida (dict), o motivo da rejeição (str),
        ou None se for um tipo que ainda não tratamos.
        """
        # 1. o carimbo é da TSA e é deste envelope? (senão foi alterado)
        if not tsa.verify_token(envelope["timestamp"], envelope_hash(envelope)):
            return "carimbo da TSA inválido"

        # 2. a época do envelope ainda estava aberta quando foi carimbado?
        #    (um revogado tem a chave antiga, mas o carimbo dele é posterior
        #     ao início da época nova, e a TSA não deixa mentir na ordem)
        epoch = envelope["epoch"]
        fim = coordinator.epoch_end_serial(epoch)
        if fim is not None and envelope["timestamp"]["serial"] > fim:
            return f"época {epoch} já tinha acabado"

        # 3. o pseudónimo foi certificado pelo Coordinator NESTA época?
        #    (com a chave cega da época do envelope: um certificado de outra
        #     época, ou um pseudónimo inventado, não passa)
        if not self._valid_pseudonym(envelope, coordinator):
            return "certificado do pseudónimo inválido"

        # 4. a assinatura do pseudónimo é válida? (senão foi alterado por alguém
        #    que não tem a chave privada do pseudónimo)
        pseudonym_pk = cu.public_key_from_bytes(envelope["pseudonym_pk"])
        if not cu.verify(pseudonym_pk, envelope["signature"], signed_bytes(envelope)):
            return "assinatura do pseudónimo inválida"

        # 5. temos a chave da época do envelope? se não, pedimo-la
        #    (quem esteve offline pode ter perdido uma mudança de época)
        if epoch not in self.epoch_keys:
            try:
                self.update_epoch_key(coordinator, epoch)
            except PermissionError:
                return f"sem chave da época {epoch}"

        # 6. decifrar (o cabeçalho tem de ser o mesmo, porque é o AAD)
        header = {"type": envelope["type"], "epoch": epoch}
        plaintext = cu.aes_decrypt(self.epoch_keys[epoch], envelope["nonce"],
                                   envelope["ciphertext"], aad=envelope_bytes(header))
        if plaintext is None:
            return "não decifra (alterado ou chave errada)"
        content = json.loads(plaintext)

        if envelope["type"] == "report":
            report = content["report"]
            rid = report.get("report_id")

            # 7. anti-replay: este report_id já apareceu antes?
            if rid in self.seen_reports:
                return "report_id repetido (replay)"

            # 8. o relatório cumpre o formato do enunciado?
            if validate_report(report):
                return "relatório com formato inválido"

            # tudo bem: guardar com o pseudónimo do autor
            # (para rejeitar autocorroborações e para abrir disputas)
            self.seen_reports[rid] = {"report": report,
                                      "pseudonym": envelope["pseudonym_pk"],
                                      "seq": seq, "epoch": epoch}
            return {"seq": seq, "type": "report", "report": report,
                    "pseudonym": envelope["pseudonym_pk"]}

        return None  # (fase 5) corroborações

    @staticmethod
    def _valid_pseudonym(envelope: dict, coordinator) -> bool:
        """O certificado cego do envelope é do Coordinator, para este pseudónimo e época?"""
        try:
            blind_pk = coordinator.blind_pk(envelope["epoch"])
        except KeyError:
            return False  # época que o Coordinator nunca abriu
        msg = pseudonym_message(envelope["epoch"], envelope["pseudonym_pk"])
        return cu.blind_verify(blind_pk, msg, envelope["pseudonym_cert"])

    def confidence(self, report_id: str) -> int:
        """Número de corroborações independentes de um relatório."""
        raise NotImplementedError

    # ------------------------------------------------------------- disputas
    def open_dispute(self, arbiter, broker, coordinator, report_id: str, reason: str):
        """Pede ao Arbiter para revelar o autor de um relatório.

        Encontra o seq do envelope desse report_id e chama
        arbiter.resolve_dispute(seq, chave_da_época_do_envelope, broker, coordinator, reason).
        """
        # só dá para disputar o que já lemos (é aí que guardámos o seq e a época)
        if report_id not in self.seen_reports:
            raise KeyError(f"relatório {report_id} desconhecido (fazer fetch primeiro)")
        seen = self.seen_reports[report_id]
        # damos ao Arbiter o n.º do envelope e a chave da época dele:
        # o Arbiter vai buscá-lo ao Broker sozinho, não confia no que lhe dizemos
        return arbiter.resolve_dispute(seen["seq"], self.epoch_keys[seen["epoch"]],
                                       broker, coordinator, reason)
