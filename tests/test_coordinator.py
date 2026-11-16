import unittest

from src import crypto_utils as cu
from src.coordinator import Coordinator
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

    def test_so_o_membro_abre_a_chave_da_epoca(self):
        enc = self.fc.get_epoch_key("ISP-A", 0)
        self.assertEqual(cu.rsa_decrypt(self.isp_a.rsa_sk, enc), self.fc.epoch_keys[0])
        # outro membro (com outra chave RSA) não consegue abrir
        outro = Member("ISP-B")
        with self.assertRaises(ValueError):
            cu.rsa_decrypt(outro.rsa_sk, enc)

    def test_nao_membro_nao_recebe_chave(self):
        with self.assertRaises(PermissionError):
            self.fc.get_epoch_key("Desconhecido", 0)

    def test_revogar_muda_de_epoca_e_de_chave(self):
        chave_antiga = self.fc.epoch_keys[0]
        self.fc.revoke_member("ISP-A")
        self.assertEqual(self.fc.epoch, 1)
        self.assertNotEqual(self.fc.epoch_keys[1], chave_antiga)
        self.assertFalse(self.fc.is_active("ISP-A"))

    def test_revogado_nao_recebe_chave_nova(self):
        self.fc.revoke_member("ISP-A")
        with self.assertRaises(PermissionError):
            self.fc.get_epoch_key("ISP-A", 1)

    def test_membro_novo_nao_recebe_epocas_anteriores(self):
        self.fc.new_epoch()
        novo = Member("Campus-C")
        self.fc.register_member("Campus-C", novo.rsa_pk, novo.sign_pk)
        self.fc.get_epoch_key("Campus-C", 1)          # a atual: sim
        with self.assertRaises(PermissionError):
            self.fc.get_epoch_key("Campus-C", 0)      # antes de entrar: não

    def test_epoca_futura_recusada(self):
        with self.assertRaises(PermissionError):
            self.fc.get_epoch_key("ISP-A", 5)

    def test_nova_epoca_fica_marcada_na_tsa(self):
        self.assertIsNone(self.fc.epoch_end_serial(0))   # a época 0 ainda está aberta
        self.fc.new_epoch()
        self.assertEqual(self.fc.epoch_end_serial(0), 1)  # acabou no n.º de série 1
        self.assertIsNone(self.fc.epoch_end_serial(1))

    def test_chave_de_identidade_para_o_arbiter(self):
        self.assertIs(self.fc.get_sign_pk("ISP-A"), self.isp_a.sign_pk)


if __name__ == "__main__":
    unittest.main()
