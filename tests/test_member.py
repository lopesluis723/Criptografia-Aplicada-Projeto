import json
import unittest

from src import crypto_utils as cu
from src.arbiter import Arbiter
from src.broker import Broker
from src.coordinator import Coordinator
from src.envelope import envelope_bytes, envelope_hash, pseudonym_message, signed_bytes
from src.member import Member
from src.report import new_report_id
from src.tsa import TSA


def novo_relatorio() -> dict:
    with open("examples/report_example.json", encoding="utf-8") as f:
        report = json.load(f)
    report["report_id"] = new_report_id()
    return report


class Base(unittest.TestCase):
    """Federação pequena: Coordinator, Broker, TSA, Arbiter e dois membros já registados."""

    def setUp(self):
        self.broker, self.tsa, self.arbiter = Broker(), TSA(), Arbiter()
        self.fc = Coordinator(self.tsa)
        self.isp_a, self.isp_b = Member("ISP-A"), Member("ISP-B")
        self.isp_a.join(self.fc)
        self.isp_b.join(self.fc)

    def publicar(self, membro=None, report=None):
        membro = membro or self.isp_a
        report = report or novo_relatorio()
        epoch = membro.sync_epoch(self.fc)        # saber a época atual antes de publicar
        return membro.publish_report(report, epoch, self.tsa, self.broker, self.arbiter.pk)

    def ler(self, membro=None):
        return (membro or self.isp_b).fetch(self.broker, self.fc, self.tsa)


class TestEntrar(Base):
    def test_join_regista_e_recebe_chave(self):
        self.assertTrue(self.fc.is_active("ISP-A"))
        self.assertEqual(self.isp_a.epoch_keys[0], self.fc.epoch_keys[0])

    def test_membro_ativo_recebe_chave_da_epoca_nova(self):
        self.fc.new_epoch()
        self.isp_a.update_epoch_key(self.fc, 1)
        self.assertEqual(self.isp_a.epoch_keys[1], self.fc.epoch_keys[1])

    def test_sync_epoch_apanha_a_epoca_nova(self):
        self.fc.revoke_member("ISP-B")            # muda para a época 1
        self.assertEqual(self.isp_a.sync_epoch(self.fc), 1)
        self.assertIn(1, self.isp_a.epoch_keys)
        with self.assertRaises(PermissionError):  # o revogado não consegue
            self.isp_b.sync_epoch(self.fc)

    def test_revogado_nao_recebe_chave_nova_mas_fica_com_a_antiga(self):
        self.fc.revoke_member("ISP-A")
        with self.assertRaises(PermissionError):
            self.isp_a.update_epoch_key(self.fc, 1)
        self.assertNotIn(1, self.isp_a.epoch_keys)
        self.assertIn(0, self.isp_a.epoch_keys)   # a antiga não se lhe pode tirar


class TestPublicar(Base):
    def test_envelope_tem_carimbo_valido(self):
        self.publicar()
        envelope = self.broker.get(1)
        self.assertTrue(self.tsa.verify_token(envelope["timestamp"], envelope_hash(envelope)))

    def test_relatorio_invalido_nao_e_publicado(self):
        report = novo_relatorio()
        report["severity"] = "enorme"
        with self.assertRaises(ValueError):
            self.publicar(report=report)
        self.assertEqual(self.broker.fetch(0), [])

    def test_broker_nao_consegue_ler(self):
        report = novo_relatorio()
        self.publicar(report=report)
        envelope = self.broker.get(1)
        self.assertNotIn("content", envelope)                      # nada em claro
        guardado = json.dumps({k: str(v) for k, v in envelope.items()})
        self.assertNotIn(report["report_id"], guardado)
        self.assertNotIn("203.0.113.0/24", guardado)

    def test_revogado_nao_publica_na_epoca_nova(self):
        self.fc.revoke_member("ISP-A")
        with self.assertRaises(PermissionError):
            self.isp_a.publish_report(novo_relatorio(), 1, self.tsa, self.broker, self.arbiter.pk)


class TestLer(Base):
    def test_ler_relatorio(self):
        rid = self.publicar()
        lidas = self.ler()
        self.assertEqual(len(lidas), 1)
        self.assertEqual(lidas[0]["report"]["report_id"], rid)
        self.assertIn(rid, self.isp_b.seen_reports)

    def test_nao_le_duas_vezes_o_mesmo(self):
        self.publicar()
        self.ler()
        self.assertEqual(self.ler(), [])

    def test_membro_que_esteve_offline(self):
        self.publicar()
        self.ler()               # leu o 1.º
        self.publicar()          # ISP-B está offline
        self.publicar()
        self.assertEqual([m["seq"] for m in self.ler()], [2, 3])  # só o que perdeu

    def test_offline_durante_mudanca_de_epoca(self):
        self.fc.new_epoch()      # o ISP-B não deu por isto (estava offline)
        self.publicar()          # o ISP-A faz sync_epoch e publica na época 1
        self.assertEqual(len(self.ler()), 1)   # o ISP-B pede a chave sozinho

    def test_envelope_alterado_no_broker_e_rejeitado(self):
        self.publicar()
        self.broker.log[0]["epoch"] = 7          # o Broker muda o cabeçalho
        self.assertEqual(self.ler(), [])
        self.assertEqual(self.isp_b.rejected[0][1], "carimbo da TSA inválido")

    def test_alterado_e_recarimbado_e_rejeitado(self):
        # o atacante muda um byte do ciphertext e pede um carimbo NOVO à TSA
        self.publicar()
        env = self.broker.log[0]
        env["ciphertext"] = bytes([env["ciphertext"][0] ^ 1]) + env["ciphertext"][1:]
        env["timestamp"] = self.tsa.timestamp(envelope_hash(env))
        self.assertEqual(self.ler(), [])
        # não tem a chave privada do pseudónimo, por isso a assinatura já não bate
        self.assertEqual(self.isp_b.rejected[0][1], "assinatura do pseudónimo inválida")

    def test_mudar_o_tipo_no_cabecalho_e_rejeitado(self):
        self.publicar()
        env = self.broker.log[0]
        env["type"] = "corroboration"
        env["timestamp"] = self.tsa.timestamp(envelope_hash(env))
        self.assertEqual(self.ler(), [])
        self.assertEqual(self.isp_b.rejected[0][1], "assinatura do pseudónimo inválida")

    def test_membro_que_reassina_o_tipo_mudado_e_rejeitado(self):
        # um MEMBRO malicioso (tem pseudónimo válido) muda o "type" e volta a
        # assinar com o seu pseudónimo: aí é o AAD do AES-GCM que o apanha
        self.publicar()
        env = self.broker.log[0]
        env["type"] = "corroboration"
        self.isp_b._sign_envelope(env, 0)
        env["timestamp"] = self.tsa.timestamp(envelope_hash(env))
        leitor = Member("Campus-C")
        leitor.join(self.fc)
        self.assertEqual(self.ler(leitor), [])
        self.assertEqual(leitor.rejected[0][1], "não decifra (alterado ou chave errada)")

    def test_replay_com_carimbo_novo_e_rejeitado(self):
        report = novo_relatorio()
        self.publicar(report=report)
        self.publicar(report=report)   # o mesmo relatório outra vez (carimbo novo)
        self.assertEqual(len(self.ler()), 1)
        self.assertEqual(self.isp_b.rejected[0], (2, "report_id repetido (replay)"))

    def test_revogado_nao_le_relatorios_novos(self):
        self.publicar()                # época 0: o ISP-B lê
        self.fc.revoke_member("ISP-B")
        self.publicar()                # época 1: o ISP-B já não tem a chave
        lidas = self.ler()
        self.assertEqual([m["seq"] for m in lidas], [1])
        self.assertEqual(self.isp_b.rejected[0], (2, "sem chave da época 1"))


    def test_revogado_nao_publica_com_a_chave_antiga(self):
        self.fc.revoke_member("ISP-A")
        # o ISP-A ainda tem a chave da época 0 e tenta publicar com ela
        self.isp_a.publish_report(novo_relatorio(), 0, self.tsa, self.broker, self.arbiter.pk)
        self.assertEqual(self.ler(), [])
        self.assertEqual(self.isp_b.rejected[0], (1, "época 0 já tinha acabado"))

    def test_relatorio_antigo_lido_depois_da_mudanca_de_epoca(self):
        # publicado na época 0 ANTES da revogação: continua válido para quem lê tarde
        self.publicar()
        self.fc.revoke_member("ISP-A")
        self.assertEqual(len(self.ler()), 1)


class TestPseudonimos(Base):
    def test_join_recebe_pseudonimo_certificado(self):
        p = self.isp_a.pseudonyms[0]
        msg = pseudonym_message(0, p["pk"])
        self.assertTrue(cu.blind_verify(self.fc.blind_pk(0), msg, p["cert"]))

    def test_pseudonimos_diferentes_por_membro_e_por_epoca(self):
        self.assertNotEqual(self.isp_a.pseudonyms[0]["pk"], self.isp_b.pseudonyms[0]["pk"])
        self.fc.new_epoch()
        self.isp_a.sync_epoch(self.fc)
        self.assertNotEqual(self.isp_a.pseudonyms[0]["pk"], self.isp_a.pseudonyms[1]["pk"])

    def test_nao_pede_dois_pseudonimos_na_mesma_epoca(self):
        with self.assertRaises(PermissionError):
            self.isp_a.get_pseudonym(self.fc, 0)

    def test_revogado_nao_recebe_pseudonimo(self):
        self.fc.revoke_member("ISP-B")
        with self.assertRaises(PermissionError):
            self.isp_b.get_pseudonym(self.fc, 1)

    def test_envelope_assinado_e_sem_identidade_em_claro(self):
        self.publicar()
        env = self.broker.get(1)
        self.assertEqual(env["pseudonym_pk"], self.isp_a.pseudonyms[0]["pk"])
        pk = cu.public_key_from_bytes(env["pseudonym_pk"])
        self.assertTrue(cu.verify(pk, env["signature"], signed_bytes(env)))
        self.assertNotIn("ISP-A", json.dumps({k: str(v) for k, v in env.items()}))

    def test_autor_guardado_pelo_pseudonimo(self):
        rid = self.publicar()
        self.ler()
        self.assertEqual(self.isp_b.seen_reports[rid]["pseudonym"],
                         self.isp_a.pseudonyms[0]["pk"])

    def test_mesmo_pseudonimo_na_mesma_epoca(self):
        # unlinkability por época: dois relatórios da mesma época têm o mesmo pseudónimo
        self.publicar()
        self.publicar()
        self.assertEqual(self.broker.get(1)["pseudonym_pk"], self.broker.get(2)["pseudonym_pk"])


class TestAtaquesAoPseudonimo(Base):
    def test_pseudonimo_inventado_e_rejeitado(self):
        # não-membro: gera um pseudónimo e um "certificado" ao calhas
        self.publicar()
        env = self.broker.log[0]
        sk, pk = cu.new_signing_keypair()
        env["pseudonym_pk"] = cu.public_key_bytes(pk)
        env["pseudonym_cert"] = 12345
        env["signature"] = cu.sign(sk, signed_bytes(env))
        env["timestamp"] = self.tsa.timestamp(envelope_hash(env))
        self.assertEqual(self.ler(), [])
        self.assertEqual(self.isp_b.rejected[0], (1, "certificado do pseudónimo inválido"))

    def test_certificado_de_outra_epoca_e_rejeitado(self):
        # pseudónimo da época 0 usado num envelope da época 1
        cert_antigo = self.isp_a.pseudonyms[0]
        self.fc.new_epoch()
        self.publicar()
        env = self.broker.log[0]
        env["pseudonym_pk"], env["pseudonym_cert"] = cert_antigo["pk"], cert_antigo["cert"]
        env["signature"] = cu.sign(cert_antigo["sk"], signed_bytes(env))
        env["timestamp"] = self.tsa.timestamp(envelope_hash(env))
        self.assertEqual(self.ler(), [])
        self.assertEqual(self.isp_b.rejected[0], (1, "certificado do pseudónimo inválido"))

    def test_trocar_o_pseudonimo_pelo_de_outro_e_rejeitado(self):
        # o Broker põe o pseudónimo (e o certificado) do ISP-B no envelope do ISP-A
        self.publicar()
        env = self.broker.log[0]
        env["pseudonym_pk"] = self.isp_b.pseudonyms[0]["pk"]
        env["pseudonym_cert"] = self.isp_b.pseudonyms[0]["cert"]
        env["timestamp"] = self.tsa.timestamp(envelope_hash(env))
        self.assertEqual(self.ler(), [])
        self.assertEqual(self.isp_b.rejected[0], (1, "assinatura do pseudónimo inválida"))


class TestEnvelopesMalFormados(Base):
    """Um envelope estragado é rejeitado e NÃO impede de ler os seguintes."""

    def test_envelope_sem_campos_nao_bloqueia_o_fetch(self):
        # qualquer um (até de fora) pede um carimbo à TSA e publica isto
        lixo = {"type": "report", "epoch": 0}
        lixo["timestamp"] = self.tsa.timestamp(envelope_hash(lixo))
        self.broker.publish(lixo)
        rid = self.publicar()                    # um relatório bom a seguir
        lidas = self.ler()
        self.assertEqual([m["report"]["report_id"] for m in lidas], [rid])
        self.assertEqual(self.isp_b.rejected[0], (1, "envelope mal formado"))

    def test_envelope_que_nem_e_um_dict(self):
        self.broker.publish("isto não é um envelope")
        self.publicar()
        self.assertEqual(len(self.ler()), 1)
        self.assertEqual(self.isp_b.rejected[0], (1, "envelope mal formado"))

    def test_membro_que_cifra_lixo(self):
        # um MEMBRO cifra algo que não é JSON (carimbo, pseudónimo e AES-GCM válidos)
        key = self.isp_a.epoch_keys[0]
        header = {"type": "report", "epoch": 0}
        nonce, ct = cu.aes_encrypt(key, b"isto nao e json", aad=envelope_bytes(header))
        env = {**header, "nonce": nonce, "ciphertext": ct}
        self.isp_a._sign_envelope(env, 0)
        env["timestamp"] = self.tsa.timestamp(envelope_hash(env))
        self.broker.publish(env)
        self.publicar()
        self.assertEqual(len(self.ler()), 1)
        self.assertEqual(self.isp_b.rejected[0], (1, "envelope mal formado"))


if __name__ == "__main__":
    unittest.main()
