"""Mostra, em português, os ataques que o sistema trava e porquê.

Correr:  python3 ataques.py

Cada ataque monta uma federação pequena (sem rede, tudo neste programa),
faz o ataque e escreve o que aconteceu. Os mesmos ataques (e mais) estão
também nos testes, em tests/.
"""

import json

from src import crypto_utils as cu
from src.arbiter import Arbiter
from src.broker import Broker
from src.coordinator import Coordinator
from src.envelope import envelope_hash, report_hash, roster_bytes, signed_bytes
from src.member import Member
from src.report import new_report_id
from src.tsa import TSA


# ---------------------------------------------------------------- preparação

class Federacao:
    """Coordinator, Broker, TSA, Arbiter e três membros (ISP-A, ISP-B, Campus-C)."""

    def __init__(self):
        self.tsa, self.broker, self.arbiter = TSA(), Broker(), Arbiter()
        self.fc = Coordinator(self.tsa)
        self.a, self.b, self.c = Member("ISP-A"), Member("ISP-B"), Member("Campus-C")
        for m in (self.a, self.b, self.c):
            m.join(self.fc)
        for m in (self.a, self.b, self.c):      # todos com a lista completa
            m.update_roster(self.fc)

    def publicar(self, membro, report=None):
        report = report or relatorio()
        membro.publish_report(report, membro.sync_epoch(self.fc), self.tsa, self.broker,
                              self.arbiter.pk)
        return report["report_id"]

    def ler(self, membro):
        return membro.fetch(self.broker, self.fc, self.tsa)

    def recarimbar(self, envelope):
        envelope["timestamp"] = self.tsa.timestamp(envelope_hash(envelope))

    def ultimo_motivo(self, membro):
        return membro.rejected[-1][1] if membro.rejected else None


def relatorio():
    with open("examples/report_example.json", encoding="utf-8") as f:
        report = json.load(f)
    report["report_id"] = new_report_id()
    return report


def rejeitado(motivo):
    return f"TRAVADO: rejeitado ({motivo})" if motivo else "PASSOU (!)"


def erro(funcao):
    """Corre a função e diz se deu erro (ou seja, se o ataque foi recusado)."""
    try:
        funcao()
        return "PASSOU (!)"
    except (PermissionError, ValueError, KeyError) as e:
        return f"TRAVADO: recusado ({e})"


# ---------------------------------------------------------- confidencialidade

def broker_tenta_ler():
    f = Federacao()
    f.publicar(f.a)
    env = f.broker.get(1)
    # o Broker só tem o envelope: o relatório está no ciphertext, e as cópias
    # da chave são só para os membros
    if "Broker" not in env["keys"] and "report_id" not in str(env):
        return "TRAVADO: não há cópia da chave para o Broker (só vê dados cifrados)"
    return "PASSOU (!)"


def coordinator_tenta_ler():
    f = Federacao()
    f.publicar(f.a)
    env = f.broker.get(1)
    if "Coordinator" not in env["keys"] and not hasattr(f.fc, "epoch_keys"):
        return "TRAVADO: não há cópia da chave para ele e ele não guarda nenhuma chave"
    return "PASSOU (!)"


def revogado_tenta_ler():
    f = Federacao()
    f.fc.revoke_member("ISP-B")
    f.publicar(f.a)
    f.ler(f.b)
    return rejeitado(f.ultimo_motivo(f.b))


# ------------------------------------------------------------- autenticidade

def intruso_publica():
    f = Federacao()
    intruso = Member("Intruso")             # não está registado: não tem certificado
    sk, pk = cu.new_signing_keypair()
    intruso.pseudonyms[0] = {"sk": sk, "pk": cu.public_key_bytes(pk), "cert": 12345}
    intruso.roster = f.fc.get_roster()
    intruso._send("report", {"report": relatorio(), "identity_escrow": {}}, 0, f.tsa, f.broker)
    f.ler(f.b)
    return rejeitado(f.ultimo_motivo(f.b))


def certificado_de_outra_epoca():
    f = Federacao()
    antiga = f.a.pseudonyms[0]              # a máscara (e o certificado) da época 0
    f.fc.new_epoch()
    f.publicar(f.a)                         # publicado na época 1...
    env = f.broker.log[0]
    env["pseudonym_pk"], env["pseudonym_cert"] = antiga["pk"], antiga["cert"]  # ...com o da 0
    env["signature"] = cu.sign(antiga["sk"], signed_bytes(env))
    f.recarimbar(env)
    f.ler(f.b)
    return rejeitado(f.ultimo_motivo(f.b))


def lista_dos_membros_alterada():
    f = Federacao()
    roster = f.fc.get_roster()
    _, chave_atacante = cu.new_rsa_keypair()   # man-in-the-middle troca a chave do ISP-B
    roster["members"]["ISP-B"] = cu.rsa_public_key_bytes(chave_atacante)
    f.fc.get_roster = lambda: roster
    return erro(lambda: f.a.update_roster(f.fc))


# ---------------------------------------------------------------- integridade

def broker_altera_envelope():
    f = Federacao()
    f.publicar(f.a)
    f.broker.log[0]["epoch"] = 7
    f.ler(f.b)
    return rejeitado(f.ultimo_motivo(f.b))


def altera_e_pede_carimbo_novo():
    f = Federacao()
    f.publicar(f.a)
    env = f.broker.log[0]
    env["ciphertext"] = bytes([env["ciphertext"][0] ^ 1]) + env["ciphertext"][1:]
    f.recarimbar(env)
    f.ler(f.b)
    return rejeitado(f.ultimo_motivo(f.b))


def membro_muda_o_tipo_e_reassina():
    f = Federacao()
    f.publicar(f.a)
    env = f.broker.log[0]
    env["type"] = "corroboration"
    f.b._sign_envelope(env, 0)              # assina com a SUA máscara (válida)
    f.recarimbar(env)
    f.ler(f.c)
    return rejeitado(f.ultimo_motivo(f.c))


def trocar_uma_copia_da_chave():
    f = Federacao()
    f.publicar(f.a)
    env = f.broker.log[0]
    env["keys"]["ISP-B"] = cu.rsa_encrypt(f.b.rsa_pk, cu.new_aes_key())
    f.recarimbar(env)
    f.ler(f.b)
    return rejeitado(f.ultimo_motivo(f.b))


# ------------------------------------------------------------ replay e ordem

def replay_exato():
    f = Federacao()
    f.publicar(f.a)
    return erro(lambda: f.broker.publish(dict(f.broker.get(1))))


def replay_com_carimbo_novo():
    f = Federacao()
    f.publicar(f.a)
    copia = dict(f.broker.get(1))
    f.recarimbar(copia)
    f.broker.publish(copia)
    f.ler(f.b)
    return rejeitado(f.ultimo_motivo(f.b))


def lista_antiga_reenviada():
    f = Federacao()
    antiga = f.fc.get_roster()              # ainda com o ISP-B
    f.fc.revoke_member("ISP-B")
    f.a.update_roster(f.fc)
    f.fc.get_roster = lambda: antiga
    return erro(lambda: f.a.update_roster(f.fc))


# ------------------------------------------------------------------ revogação

def revogado_publica_com_mascara_antiga():
    f = Federacao()
    f.fc.revoke_member("ISP-B")
    f.b.publish_report(relatorio(), 0, f.tsa, f.broker, f.arbiter.pk)   # força a época 0
    f.ler(f.c)
    return rejeitado(f.ultimo_motivo(f.c))


def revogado_pede_mascara_nova():
    f = Federacao()
    f.fc.revoke_member("ISP-B")
    return erro(lambda: f.b.sync_epoch(f.fc))


# -------------------------------------------------------------- accountability

def autor_nega():
    f = Federacao()
    rid = f.publicar(f.a)
    f.ler(f.c)
    r = f.c.open_dispute(f.arbiter, f.broker, f.fc, rid, "falso")
    return f"TRAVADO: o Arbiter revela {r['member_id']}, que assinou com a chave de identidade e não pode negar"


def escrow_com_lixo():
    f = Federacao()
    report = relatorio()
    f.a._send("report", {"report": report, "identity_escrow": {"lixo": "00"}}, 0, f.tsa, f.broker)
    f.ler(f.c)
    r = f.c.open_dispute(f.arbiter, f.broker, f.fc, report["report_id"], "falso")
    return f"TRAVADO: o relatório é declarado inválido (member_id={r['member_id']}, valid={r['valid']})"


def culpar_outro_membro():
    f = Federacao()
    report = relatorio()
    # o ISP-A escreve "ISP-B" no escrow (assinado com a chave dele, não com a do ISP-B)
    identidade = {"member_id": "ISP-B",
                  "signature": cu.sign(f.a.sign_sk, report_hash(report)).hex()}
    blob = cu.hybrid_encrypt(f.arbiter.pk, json.dumps(identidade).encode())
    escrow = {campo: valor.hex() for campo, valor in blob.items()}
    f.a._send("report", {"report": report, "identity_escrow": escrow}, 0, f.tsa, f.broker)
    f.ler(f.c)
    r = f.c.open_dispute(f.arbiter, f.broker, f.fc, report["report_id"], "falso")
    return (f"TRAVADO: o ISP-B não é acusado (member_id={r['member_id']}): "
            f"a assinatura não bate com a chave verdadeira do ISP-B")


# --------------------------------------------------------------- corroborações

def corroboracao_duplicada():
    f = Federacao()
    rid = f.publicar(f.a)
    f.ler(f.b)
    f.b.corroborate(rid, 0, f.tsa, f.broker)
    f.b._send("corroboration", {"report_id": rid, "corroboration_id": new_report_id()},
              0, f.tsa, f.broker)           # outra vez, saltando a verificação local
    f.ler(f.c)
    return rejeitado(f.ultimo_motivo(f.c)) + f" | confiança continua {f.c.confidence(rid)}"


def autocorroboracao():
    f = Federacao()
    rid = f.publicar(f.a)
    f.a._send("corroboration", {"report_id": rid, "corroboration_id": new_report_id()},
              0, f.tsa, f.broker)
    f.ler(f.c)
    return rejeitado(f.ultimo_motivo(f.c))


def corroborar_outra_vez_noutra_epoca():
    f = Federacao()
    rid = f.publicar(f.a)
    f.ler(f.b)
    f.b.corroborate(rid, 0, f.tsa, f.broker)
    f.fc.new_epoch()                        # época nova: o ISP-B tem outra máscara
    f.b._send("corroboration", {"report_id": rid, "corroboration_id": new_report_id()},
              f.b.sync_epoch(f.fc), f.tsa, f.broker)
    f.ler(f.c)
    return rejeitado(f.ultimo_motivo(f.c)) + f" | confiança continua {f.c.confidence(rid)}"


# ------------------------------------------------------------------ robustez

def envelope_mal_formado():
    f = Federacao()
    lixo = {"type": "report", "epoch": 0}
    f.recarimbar(lixo)
    f.broker.publish(lixo)
    rid = f.publicar(f.a)
    lidas = f.ler(f.b)
    ok = [m["report"]["report_id"] for m in lidas] == [rid]
    return rejeitado(f.b.rejected[0][1]) + (" | o relatório seguinte foi lido" if ok else "")


# ------------------------------------------------------------------- correr

ATAQUES = [
    ("Confidencialidade", [
        ("O Broker tenta ler um relatório", broker_tenta_ler),
        ("O Coordinator tenta ler um relatório", coordinator_tenta_ler),
        ("Um membro revogado tenta ler um relatório novo", revogado_tenta_ler),
    ]),
    ("Autenticidade", [
        ("Alguém de fora publica com uma máscara inventada", intruso_publica),
        ("Um membro usa o certificado de outra época", certificado_de_outra_epoca),
        ("Man-in-the-middle troca uma chave na lista dos membros", lista_dos_membros_alterada),
    ]),
    ("Integridade", [
        ("O Broker altera um envelope", broker_altera_envelope),
        ("Alguém altera o envelope e pede um carimbo novo", altera_e_pede_carimbo_novo),
        ("Um membro muda o tipo e assina com a sua máscara", membro_muda_o_tipo_e_reassina),
        ("Alguém troca uma cópia da chave no envelope", trocar_uma_copia_da_chave),
    ]),
    ("Replay", [
        ("Reenviar um envelope exatamente igual", replay_exato),
        ("Reenviar um envelope antigo com carimbo novo", replay_com_carimbo_novo),
        ("Reenviar uma lista dos membros antiga", lista_antiga_reenviada),
    ]),
    ("Revogação", [
        ("Um revogado publica com a máscara antiga", revogado_publica_com_mascara_antiga),
        ("Um revogado pede uma máscara nova", revogado_pede_mascara_nova),
    ]),
    ("Accountability", [
        ("O autor de um relatório falso tenta negar", autor_nega),
        ("Um membro põe lixo no escrow", escrow_com_lixo),
        ("Um membro põe o nome de outro no escrow", culpar_outro_membro),
    ]),
    ("Corroborações", [
        ("Um membro corrobora duas vezes", corroboracao_duplicada),
        ("O autor corrobora o próprio relatório", autocorroboracao),
        ("Corroborar outra vez numa época nova", corroborar_outra_vez_noutra_epoca),
    ]),
    ("Robustez", [
        ("Alguém publica um envelope mal formado", envelope_mal_formado),
    ]),
]


if __name__ == "__main__":
    total, travados = 0, 0
    for grupo, ataques in ATAQUES:
        print(f"\n== {grupo} ==")
        for descricao, ataque in ataques:
            resultado = ataque()
            total += 1
            travados += "PASSOU" not in resultado
            print(f"[ATAQUE] {descricao}\n         -> {resultado}")
    print(f"\n{travados} de {total} ataques travados.")
