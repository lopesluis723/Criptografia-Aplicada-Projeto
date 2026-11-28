import unittest

from src import crypto_utils as cu
from src.coordinator import Coordinator
from src.envelope import roster_bytes
from src.member import Member
from src.tsa import TSA


class TestCoordinator(unittest.TestCase):
    def setUp(self):
        self.fc = Coordinator(TSA())
        self.isp_a = Member("ISP-A")
        self.fc.register_member("ISP-A", self.isp_a.rsa_pk, self.isp_a.sign_pk)

    def test_registado_fica_ativo(self):
        self.assertTrue(self.fc.is_active("ISP-A"))
        self.assertFalse(self.fc.is_active("Desconhecido"))

    def test_nao_regista_duas_vezes(self):
        with self.assertRaises(ValueError):
            self.fc.register_member("ISP-A", self.isp_a.rsa_pk, self.isp_a.sign_pk)

    def test_revogar_muda_de_epoca(self):
        self.fc.revoke_member("ISP-A")
        self.assertEqual(self.fc.epoch, 1)
        self.assertFalse(self.fc.is_active("ISP-A"))

    def test_revogar_duas_vezes_da_erro(self):
        self.fc.revoke_member("ISP-A")
        with self.assertRaises(ValueError):
            self.fc.revoke_member("ISP-A")

    def test_coordinator_nao_guarda_chaves_de_relatorios(self):
        # já não há chave do grupo: o Coordinator não tem nada que abra os relatórios
        self.assertFalse(hasattr(self.fc, "epoch_keys"))

    def test_nova_epoca_fica_marcada_na_tsa(self):
        self.assertIsNone(self.fc.epoch_end_serial(0))   # a época 0 ainda está aberta
        self.fc.new_epoch()
        self.assertEqual(self.fc.epoch_end_serial(0), 1)  # acabou no n.º de série 1
        self.assertIsNone(self.fc.epoch_end_serial(1))

    def test_chave_de_identidade_para_o_arbiter(self):
        self.assertIs(self.fc.get_sign_pk("ISP-A"), self.isp_a.sign_pk)


    # ---------------------------------------------------------- pseudónimos
    def pedir(self, member_id="ISP-A", epoch=0):
        msg = b"0|" + bytes(32)
        blinded, _ = cu.blind(self.fc.blind_pk(epoch), msg)
        return self.fc.sign_pseudonym(member_id, epoch, blinded)

    def test_assina_pseudonimo_as_cegas(self):
        msg = b"0|" + bytes(32)
        blinded, r = cu.blind(self.fc.blind_pk(0), msg)
        cert = cu.unblind(self.fc.blind_pk(0), self.fc.sign_pseudonym("ISP-A", 0, blinded), r)
        self.assertTrue(cu.blind_verify(self.fc.blind_pk(0), msg, cert))

    def test_um_pseudonimo_por_membro_por_epoca(self):
        self.pedir()
        with self.assertRaises(PermissionError):
            self.pedir()

    def test_pseudonimo_so_na_epoca_atual(self):
        self.fc.new_epoch()
        with self.assertRaises(PermissionError):
            self.pedir(epoch=0)
        self.pedir(epoch=1)

    def test_revogado_nao_recebe_pseudonimo(self):
        self.fc.revoke_member("ISP-A")
        with self.assertRaises(PermissionError):
            self.pedir(epoch=1)

    def test_nao_membro_nao_recebe_pseudonimo(self):
        with self.assertRaises(PermissionError):
            self.pedir(member_id="Desconhecido")

    def test_chave_cega_diferente_por_epoca(self):
        self.fc.new_epoch()
        self.assertNotEqual(self.fc.blind_pk(0).public_numbers(),
                            self.fc.blind_pk(1).public_numbers())

class TestLista(unittest.TestCase):
    """A lista assinada dos membros ativos (o Coordinator faz de CA)."""

    def setUp(self):
        self.fc = Coordinator(TSA())
        self.isp_a, self.isp_b = Member("ISP-A"), Member("ISP-B")
        self.fc.register_member("ISP-A", self.isp_a.rsa_pk, self.isp_a.sign_pk)
        self.fc.register_member("ISP-B", self.isp_b.rsa_pk, self.isp_b.sign_pk)

    def test_lista_tem_os_membros_ativos_e_as_chaves(self):
        roster = self.fc.get_roster()
        self.assertEqual(set(roster["members"]), {"ISP-A", "ISP-B"})
        chave = cu.rsa_public_key_from_bytes(roster["members"]["ISP-A"])
        # a chave da lista é mesmo a do ISP-A: só ele abre o que for cifrado com ela
        self.assertEqual(cu.rsa_decrypt(self.isp_a.rsa_sk, cu.rsa_encrypt(chave, b"ola")), b"ola")

    def test_lista_vem_assinada_pelo_coordinator(self):
        roster = self.fc.get_roster()
        self.assertTrue(cu.verify(self.fc.ca_pk, roster["signature"], roster_bytes(roster)))

    def test_lista_alterada_e_detetada(self):
        # um atacante no meio troca a chave do ISP-B pela dele (man-in-the-middle)
        roster = self.fc.get_roster()
        _, chave_atacante = cu.new_rsa_keypair()
        roster["members"]["ISP-B"] = cu.rsa_public_key_bytes(chave_atacante)
        self.assertFalse(cu.verify(self.fc.ca_pk, roster["signature"], roster_bytes(roster)))

    def test_revogado_sai_da_lista_e_a_versao_sobe(self):
        antes = self.fc.get_roster()["version"]
        self.fc.revoke_member("ISP-B")
        roster = self.fc.get_roster()
        self.assertEqual(set(roster["members"]), {"ISP-A"})
        self.assertGreater(roster["version"], antes)
        self.assertEqual(roster["epoch"], 1)

    def test_membro_novo_entra_na_lista(self):
        novo = Member("Campus-C")
        self.fc.register_member("Campus-C", novo.rsa_pk, novo.sign_pk)
        self.assertIn("Campus-C", self.fc.get_roster()["members"])


if __name__ == "__main__":
    unittest.main()
