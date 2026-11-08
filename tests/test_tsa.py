"""Testes da TSA. Correr com:  python3 -m unittest -v"""

import unittest

from src import crypto_utils as cu
from src.tsa import TSA


class TestTSA(unittest.TestCase):
    def setUp(self):
        self.tsa = TSA()
        self.h = cu.sha256(b"envelope do relatorio")

    def test_carimbo_valido(self):
        token = self.tsa.timestamp(self.h)
        self.assertTrue(self.tsa.verify_token(token, self.h))

    def test_numeros_de_serie_sobem(self):
        t1 = self.tsa.timestamp(self.h)
        t2 = self.tsa.timestamp(cu.sha256(b"outro"))
        self.assertLess(t1["serial"], t2["serial"])

    def test_carimbo_noutros_dados_falha(self):
        # reaproveitar o carimbo de um envelope noutro envelope
        token = self.tsa.timestamp(self.h)
        self.assertFalse(self.tsa.verify_token(token, cu.sha256(b"envelope falso")))

    def test_mudar_a_hora_falha(self):
        token = self.tsa.timestamp(self.h)
        token["time"] = "2020-01-01T00:00:00Z"  # mentir sobre a hora
        self.assertFalse(self.tsa.verify_token(token, self.h))

    def test_mudar_o_numero_falha(self):
        token = self.tsa.timestamp(self.h)
        token["serial"] = 0  # fingir que foi o primeiro
        self.assertFalse(self.tsa.verify_token(token, self.h))

    def test_carimbo_de_tsa_falsa_falha(self):
        falsa = TSA()  # outra "TSA", com outra chave
        token = falsa.timestamp(self.h)
        self.assertFalse(self.tsa.verify_token(token, self.h))


if __name__ == "__main__":
    unittest.main()
