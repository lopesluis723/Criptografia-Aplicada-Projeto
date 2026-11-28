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
    def test_join_regista_e_recebe_pseudonimo_e_lista(self):
        self.assertTrue(self.fc.is_active("ISP-A"))
        self.assertIn(0, self.isp_a.pseudonyms)
        self.assertIn("ISP-A", self.isp_a.roster["members"])

    def test_sync_epoch_apanha_a_epoca_nova(self):
        self.fc.revoke_member("ISP-B")            # muda para a época 1
        self.assertEqual(self.isp_a.sync_epoch(self.fc), 1)
        self.assertIn(1, self.isp_a.pseudonyms)
        self.assertNotIn("ISP-B", self.isp_a.roster["members"])

    def test_revogado_nao_recebe_pseudonimo_novo_mas_fica_com_o_antigo(self):
        self.fc.revoke_member("ISP-A")
        with self.assertRaises(PermissionError):
            self.isp_a.sync_epoch(self.fc)
        self.assertNotIn(1, self.isp_a.pseudonyms)
        self.assertIn(0, self.isp_a.pseudonyms)   # o antigo não se lhe pode tirar
                                                  # (é a verificação 2 que o trava)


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
        leitor = Member("Campus-C")
        leitor.join(self.fc)              # entra ANTES, para receber uma cópia
        self.publicar()
        env = self.broker.log[0]
        env["type"] = "corroboration"
        self.isp_b._sign_envelope(env, 0)
        env["timestamp"] = self.tsa.timestamp(envelope_hash(env))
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
        self.publicar()                # o ISP-B já não está na lista: sem cópia
        lidas = self.ler()
        self.assertEqual([m["seq"] for m in lidas], [1])
        self.assertEqual(self.isp_b.rejected[0], (2, "sem cópia da chave para nós"))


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
        # os nomes só aparecem nas cópias da chave, e lá estão TODOS os membros
        # (o autor incluído): não dá para saber qual deles é o autor
        self.assertEqual(set(env["keys"]), {"ISP-A", "ISP-B"})
        resto = {k: str(v) for k, v in env.items() if k != "keys"}
        self.assertNotIn("ISP-A", json.dumps(resto))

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
        self.isp_a.update_roster(self.fc)        # a lista atual (já com o ISP-B)
        key = cu.new_aes_key()
        header = {"type": "report", "epoch": 0}
        nonce, ct = cu.aes_encrypt(key, b"isto nao e json", aad=envelope_bytes(header))
        env = {**header, "keys": self.isp_a._copies_of_key(key), "nonce": nonce, "ciphertext": ct}
        self.isp_a._sign_envelope(env, 0)
        env["timestamp"] = self.tsa.timestamp(envelope_hash(env))
        self.broker.publish(env)
        self.publicar()
        self.assertEqual(len(self.ler()), 1)
        self.assertEqual(self.isp_b.rejected[0], (1, "envelope mal formado"))


class TestChavePorRelatorio(Base):
    """Opção B: cada relatório tem a sua chave, com uma cópia para cada membro."""

    def test_uma_copia_para_cada_membro_ativo(self):
        self.publicar()
        self.assertEqual(set(self.broker.get(1)["keys"]), {"ISP-A", "ISP-B"})

    def test_o_coordinator_ja_nao_consegue_ler(self):
        self.publicar()
        env = self.broker.get(1)
        # não há cópia para o Coordinator...
        self.assertNotIn("Coordinator", env["keys"])
        # ...e o Coordinator nem sequer tem uma chave que abra relatórios
        self.assertFalse(hasattr(self.fc, "epoch_keys"))
        # (quem tenta com uma chave qualquer não consegue)
        header = {"type": env["type"], "epoch": env["epoch"]}
        self.assertIsNone(cu.aes_decrypt(cu.new_aes_key(), env["nonce"],
                                         env["ciphertext"], aad=envelope_bytes(header)))

    def test_cada_relatorio_tem_uma_chave_diferente(self):
        r1, r2 = self.publicar(), self.publicar()
        self.ler()
        self.assertNotEqual(self.isp_b.seen_reports[r1]["key"], self.isp_b.seen_reports[r2]["key"])

    def test_membro_novo_le_os_relatorios_seguintes(self):
        self.publicar()                          # antes de o Campus-C entrar
        novo = Member("Campus-C")
        novo.join(self.fc)
        self.publicar()                          # depois: já tem cópia
        lidas = self.ler(novo)
        self.assertEqual([m["seq"] for m in lidas], [2])
        self.assertEqual(novo.rejected[0], (1, "sem cópia da chave para nós"))

    def test_trocar_uma_copia_da_chave_e_detetado(self):
        # um atacante troca a cópia do ISP-B: a assinatura do pseudónimo apanha
        self.publicar()
        env = self.broker.log[0]
        env["keys"]["ISP-B"] = cu.rsa_encrypt(self.isp_b.rsa_pk, cu.new_aes_key())
        env["timestamp"] = self.tsa.timestamp(envelope_hash(env))
        self.assertEqual(self.ler(), [])
        self.assertEqual(self.isp_b.rejected[0][1], "assinatura do pseudónimo inválida")

    def test_lista_dos_membros_antiga_e_rejeitada(self):
        antiga = self.fc.get_roster()            # ainda com o ISP-B
        self.fc.revoke_member("ISP-B")
        self.isp_a.update_roster(self.fc)        # o ISP-A já tem a versão nova
        # um atacante reenvia a lista antiga (assinatura verdadeira, versão velha)
        self.fc.get_roster = lambda: antiga
        with self.assertRaises(ValueError):
            self.isp_a.update_roster(self.fc)


class TestCorroboracoes(Base):
    """Fase 5: "eu também vi isto", anónimo, uma vez por membro, nunca o próprio."""

    def setUp(self):
        super().setUp()
        self.campus_c = Member("Campus-C")
        self.campus_c.join(self.fc)
        self.rid = self.publicar()                    # o ISP-A publica
        self.ler(self.isp_b)                          # os outros leem
        self.ler(self.campus_c)

    def corroborar(self, membro):
        return membro.corroborate(self.rid, membro.sync_epoch(self.fc), self.tsa, self.broker)

    def corroborar_a_mao(self, membro, rid=None, epoch=None):
        # um membro MALICIOSO que não usa o corroborate (salta as verificações locais)
        epoch = membro.sync_epoch(self.fc) if epoch is None else epoch
        content = {"report_id": rid or self.rid, "corroboration_id": new_report_id()}
        membro._send("corroboration", content, epoch, self.tsa, self.broker)

    def test_corroboracao_conta(self):
        self.corroborar(self.isp_b)
        self.corroborar(self.campus_c)
        self.ler(self.isp_a)
        self.assertEqual(self.isp_a.confidence(self.rid), 2)

    def test_sem_corroboracoes_a_confianca_e_zero(self):
        self.assertEqual(self.isp_b.confidence(self.rid), 0)

    def test_nao_se_corrobora_o_proprio_relatorio(self):
        self.ler(self.isp_a)
        with self.assertRaises(ValueError):
            self.corroborar(self.isp_a)

    def test_nao_se_corrobora_duas_vezes(self):
        self.corroborar(self.isp_b)
        with self.assertRaises(ValueError):
            self.corroborar(self.isp_b)

    def test_nao_se_corrobora_o_que_nao_se_leu(self):
        with self.assertRaises(KeyError):
            self.isp_b.corroborate(new_report_id(), 0, self.tsa, self.broker)

    def test_ataque_corroboracao_duplicada(self):
        self.corroborar(self.isp_b)
        self.corroborar_a_mao(self.isp_b)             # outra vez, à mão
        self.ler(self.campus_c)
        self.assertEqual(self.campus_c.confidence(self.rid), 1)
        self.assertEqual(self.campus_c.rejected[-1][1], "corroboração duplicada")

    def test_ataque_autocorroboracao(self):
        self.corroborar_a_mao(self.isp_a)             # o autor corrobora-se a si próprio
        self.ler(self.campus_c)
        self.assertEqual(self.campus_c.confidence(self.rid), 0)
        self.assertEqual(self.campus_c.rejected[-1][1], "autocorroboração")

    def test_ataque_corroborar_relatorio_que_nao_existe(self):
        self.corroborar_a_mao(self.isp_b, rid=new_report_id())
        self.ler(self.campus_c)
        self.assertEqual(self.campus_c.rejected[-1][1], "corroboração de um relatório desconhecido")

    def test_ataque_corroborar_outra_vez_noutra_epoca(self):
        # numa época nova o ISP-B tem outro pseudónimo: se contasse, valia por dois
        self.corroborar(self.isp_b)
        self.fc.new_epoch()
        with self.assertRaises(ValueError):           # o corroborate normal recusa
            self.corroborar(self.isp_b)
        self.corroborar_a_mao(self.isp_b)             # à mão, com o pseudónimo novo
        self.ler(self.campus_c)
        self.assertEqual(self.campus_c.confidence(self.rid), 1)
        self.assertEqual(self.campus_c.rejected[-1][1], "corroboração de outra época")

    def test_quem_corrobora_nunca_e_revelado(self):
        self.corroborar(self.isp_b)
        env = self.broker.get(2)
        self.assertEqual(env["type"], "corroboration")
        # não há escrow: o Arbiter nem aceita disputar uma corroboração
        with self.assertRaises(ValueError):
            self.arbiter.resolve_dispute(2, cu.new_aes_key(), self.broker, self.fc, "?")
        # e o envelope não leva nenhum escrow
        self.assertNotIn("identity_escrow", json.dumps({k: str(v) for k, v in env.items()}))

    def test_revogado_nao_corrobora(self):
        self.fc.revoke_member("ISP-B")
        with self.assertRaises(PermissionError):
            self.corroborar(self.isp_b)


if __name__ == "__main__":
    unittest.main()
