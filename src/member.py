"""Membro da federação (um operador de rede).

Publica relatórios, corrobora relatórios de outros, lê tudo o que está no
Broker e pode abrir disputas.
"""

import json

from src import crypto_utils as cu
from src.envelope import (envelope_bytes, envelope_hash, pseudonym_message,
                          report_hash, roster_bytes, signed_bytes)
from src.report import new_report_id, validate_report


class Member:
    def __init__(self, member_id: str):
        self.member_id = member_id

        # chave RSA: para receber as cópias da chave de cada relatório
        self.rsa_sk, self.rsa_pk = cu.new_rsa_keypair()
        # chave Ed25519 de longo prazo: a "identidade" (usada no campo para o Arbiter)
        self.sign_sk, self.sign_pk = cu.new_signing_keypair()

        self.pseudonyms = {}   # epoch -> {"sk": ..., "pk": ..., "cert": int}

        # a última lista (assinada) dos membros ativos, e a sua versão:
        # quem publica faz uma cópia da chave do relatório para cada membro dela
        self.roster = None
        self.roster_version = 0

        self.last_seq = 0      # última mensagem lida do Broker (para quem esteve offline)
        # report_id -> {"report": ..., "pseudonym": pk do autor, "seq": n, "epoch": e}
        # (a máscara do autor serve para rejeitar autocorroborações; o seq e a época
        #  servem para abrir disputas)
        self.seen_reports = {}
        self.corroborations = {}       # report_id -> set(pseudónimos que corroboraram)
        self.my_reports = set()        # report_ids que NÓS publicámos (não os podemos corroborar)
        self.my_corroborations = set() # report_ids que já corroborámos (só uma vez)
        self.rejected = []             # (seq, motivo) de cada envelope rejeitado no fetch

    # --------------------------------------------------------------- entrada
    def join(self, coordinator) -> None:
        """Regista-se no Coordinator e obtém o pseudónimo da época atual e a lista."""
        # 1. dar ao Coordinator as chaves PÚBLICAS (as privadas nunca saem daqui)
        coordinator.register_member(self.member_id, self.rsa_pk, self.sign_pk)
        # 2. pedir o pseudónimo (assinado às cegas) da época atual
        self.get_pseudonym(coordinator, coordinator.epoch)
        # 3. ir buscar a lista dos membros ativos
        self.update_roster(coordinator)

    def update_roster(self, coordinator) -> None:
        """Vai buscar a lista dos membros ativos e confirma que é verdadeira e recente."""
        roster = coordinator.get_roster()
        # assinada pelo Coordinator (o papel de CA)? senão alguém no meio trocou
        # as chaves públicas (man-in-the-middle).
        # (no mundo real a ca_pk vinha instalada à partida, como a de uma CA raiz)
        if not cu.verify(coordinator.ca_pk, roster["signature"], roster_bytes(roster)):
            raise ValueError("lista dos membros com assinatura inválida")
        # mais antiga do que a que já temos? é uma lista velha reenviada (replay)
        if roster["version"] < self.roster_version:
            raise ValueError("lista dos membros antiga (replay)")
        self.roster = roster
        self.roster_version = roster["version"]

    def sync_epoch(self, coordinator) -> int:
        """Atualiza a lista e, se a época for nova, pede o pseudónimo dela.

        Chamar antes de publicar. Devolve a época atual.
        (Se estivermos revogados, o Coordinator recusa o pseudónimo: PermissionError.)
        """
        # a lista muda sem mudar de época (quando alguém entra): pedir sempre
        self.update_roster(coordinator)
        epoch = coordinator.epoch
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
        2. identity_escrow: o nosso nome + assinatura com a chave de IDENTIDADE
           sobre o hash do relatório, cifrados para o Arbiter
        3. conteúdo = relatório + identity_escrow
        4. _send: chave nova + cópias para cada membro + assinatura do
           pseudónimo + carimbo da TSA + Broker
        """
        # 1. o relatório cumpre o formato do enunciado?
        erros = validate_report(report)
        if erros:
            raise ValueError("relatório inválido: " + "; ".join(erros))

        # 2 e 3. o que vai escondido: o relatório e a identidade cifrada para o Arbiter
        content = {"report": report,
                   "identity_escrow": self._identity_escrow(report, arbiter_pk)}

        # 4. cifrar, assinar, carimbar e publicar
        self._send("report", content, epoch, tsa, broker)
        self.my_reports.add(report["report_id"])
        return report["report_id"]

    def corroborate(self, report_id: str, epoch: int, tsa, broker) -> str:
        """Corrobora ("eu também vi isto") um relatório de OUTRO membro.

        Igual a publicar, mas o conteúdo é só {"report_id", "corroboration_id"}
        e NÃO leva identity_escrow: quem corrobora nunca é revelado, nem ao Arbiter.
        Devolve o corroboration_id.
        """
        # só se corrobora o que já lemos
        if report_id not in self.seen_reports:
            raise KeyError(f"relatório {report_id} desconhecido (fazer fetch primeiro)")
        # nunca o nosso próprio relatório
        if report_id in self.my_reports:
            raise ValueError("não se pode corroborar o próprio relatório")
        # só uma vez por relatório
        if report_id in self.my_corroborations:
            raise ValueError("este relatório já foi corroborado por nós")
        # só na época do relatório (ver _check_envelope: senão, com um
        # pseudónimo novo, um membro podia corroborar duas vezes)
        if epoch != self.seen_reports[report_id]["epoch"]:
            raise ValueError("a época do relatório já acabou: já não se pode corroborar")

        corroboration_id = new_report_id()   # também é um UUID v4
        content = {"report_id": report_id, "corroboration_id": corroboration_id}
        self._send("corroboration", content, epoch, tsa, broker)
        self.my_corroborations.add(report_id)
        return corroboration_id

    def _send(self, msg_type: str, content: dict, epoch: int, tsa, broker) -> None:
        """O que publicar e corroborar têm em comum: cifrar, assinar, carimbar, publicar."""
        # precisamos do pseudónimo da época (um revogado não tem o da época atual)
        # e da lista dos membros (para quem vamos fazer cópias da chave)
        if epoch not in self.pseudonyms:
            raise PermissionError(f"não temos o pseudónimo da época {epoch}")
        if self.roster is None:
            raise PermissionError("não temos a lista dos membros (fazer sync_epoch)")

        # 1. uma chave NOVA só para esta mensagem (a chave de sessão)
        #    e cifrar com AES-GCM. O cabeçalho vai em claro mas entra como AAD.
        key = cu.new_aes_key()
        header = {"type": msg_type, "epoch": epoch}
        plaintext = json.dumps(content).encode()
        nonce, ciphertext = cu.aes_encrypt(key, plaintext, aad=envelope_bytes(header))

        # 2. uma cópia da chave para cada membro da lista, fechada com a chave
        #    pública RSA desse membro (nós incluídos). O Coordinator não está
        #    na lista: não recebe cópia, não consegue ler.
        envelope = {**header, "keys": self._copies_of_key(key),
                    "nonce": nonce, "ciphertext": ciphertext}

        # 3. assinar com o pseudónimo e juntar o certificado do Coordinator
        #    (a assinatura também cobre as cópias da chave: ninguém as troca)
        self._sign_envelope(envelope, epoch)

        # 4. pedir o carimbo à TSA (só lhe enviamos o hash) e pô-lo no envelope
        envelope["timestamp"] = tsa.timestamp(envelope_hash(envelope))

        # 5. entregar ao Broker
        broker.publish(envelope)

    def _copies_of_key(self, key: bytes) -> dict:
        """member_id -> a chave cifrada com a chave pública RSA desse membro."""
        copias = {}
        for member_id, rsa_pk_bytes in self.roster["members"].items():
            rsa_pk = cu.rsa_public_key_from_bytes(rsa_pk_bytes)
            copias[member_id] = cu.rsa_encrypt(rsa_pk, key)
        return copias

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

        # 5. há uma cópia da chave do relatório para nós?
        #    (não há se fomos revogados antes, ou se entrámos depois)
        copia = envelope["keys"].get(self.member_id)
        if copia is None:
            return "sem cópia da chave para nós"
        # só a nossa chave privada RSA abre a nossa cópia
        report_key = cu.rsa_decrypt(self.rsa_sk, copia)

        # 6. decifrar (o cabeçalho tem de ser o mesmo, porque é o AAD)
        header = {"type": envelope["type"], "epoch": epoch}
        plaintext = cu.aes_decrypt(report_key, envelope["nonce"],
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
            # (a chave do relatório guarda-se para o caso de uma disputa)
            self.seen_reports[rid] = {"report": report,
                                      "pseudonym": envelope["pseudonym_pk"],
                                      "seq": seq, "epoch": epoch, "key": report_key}
            return {"seq": seq, "type": "report", "report": report,
                    "pseudonym": envelope["pseudonym_pk"]}

        if envelope["type"] == "corroboration":
            rid = content["report_id"]
            pseudonym = envelope["pseudonym_pk"]

            # 7. o relatório corroborado existe (e lemo-lo)?
            if rid not in self.seen_reports:
                return "corroboração de um relatório desconhecido"
            relatorio = self.seen_reports[rid]

            # 8. é da mesma época do relatório? (numa época nova o membro tem um
            #    pseudónimo novo: podia corroborar outra vez, ou o seu próprio
            #    relatório, sem se notar)
            if epoch != relatorio["epoch"]:
                return "corroboração de outra época"

            # 9. autocorroboração: o pseudónimo é o do autor do relatório?
            if pseudonym == relatorio["pseudonym"]:
                return "autocorroboração"

            # 10. duplicado: este pseudónimo já corroborou este relatório?
            #     (é aqui que "um pseudónimo por membro por época" conta)
            ja_corroboraram = self.corroborations.setdefault(rid, set())
            if pseudonym in ja_corroboraram:
                return "corroboração duplicada"

            ja_corroboraram.add(pseudonym)
            return {"seq": seq, "type": "corroboration", "report_id": rid,
                    "pseudonym": pseudonym}

        return "tipo de envelope desconhecido"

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
        """Número de corroborações independentes de um relatório.

        Cada membro conta sozinho, a partir do que leu e verificou no Broker:
        não há nenhum servidor a contar (ninguém consegue falsificar o número).
        """
        return len(self.corroborations.get(report_id, set()))

    # ------------------------------------------------------------- disputas
    def open_dispute(self, arbiter, broker, coordinator, report_id: str, reason: str):
        """Pede ao Arbiter para revelar o autor de um relatório.

        Encontra o seq do envelope desse report_id e chama
        arbiter.resolve_dispute(seq, chave_do_relatório, broker, coordinator, reason).
        """
        # só dá para disputar o que já lemos (é aí que guardámos o seq e a época)
        if report_id not in self.seen_reports:
            raise KeyError(f"relatório {report_id} desconhecido (fazer fetch primeiro)")
        seen = self.seen_reports[report_id]
        # damos ao Arbiter o n.º do envelope e a chave DESTE relatório (e não de
        # uma época inteira): o Arbiter vai buscá-lo ao Broker sozinho e só
        # consegue abrir este relatório
        return arbiter.resolve_dispute(seen["seq"], seen["key"], broker, coordinator, reason)
