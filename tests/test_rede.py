import unittest

from src import crypto_utils as cu
from src.rede import de_texto, para_texto
from src.tsa import TSA, verify_token_with_pk


class TestRede(unittest.TestCase):
    def test_envelope_ida_e_volta_pela_rede(self):
        # bytes, inteiros enormes (certificados cegos), dicionários e listas
        env = {"type": "report", "epoch": 0, "nonce": b"\x00\xff",
               "keys": {"ISP-A": b"\x01" * 256}, "pseudonym_cert": 2 ** 4000 + 7,
               "lista": [1, b"\x02"]}
        self.assertEqual(de_texto(para_texto(env)), env)

    def test_carimbo_verifica_so_com_a_chave_publica(self):
        tsa = TSA()
        h = cu.sha256(b"envelope")
        token = de_texto(para_texto(tsa.timestamp(h)))   # como se viesse pela rede
        self.assertTrue(verify_token_with_pk(tsa.pk, token, h))
        self.assertFalse(verify_token_with_pk(tsa.pk, token, cu.sha256(b"outro")))


if __name__ == "__main__":
    unittest.main()
