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

if __name__ == "__main__":
    unittest.main()
