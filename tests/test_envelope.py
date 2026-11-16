import unittest

from src.envelope import envelope_hash


class TestEnvelope(unittest.TestCase):
    def setUp(self):
        self.env = {"type": "report", "epoch": 0, "content": {"a": 1}, "nonce": b"\x01\x02"}

    def test_mesmo_envelope_mesmo_hash(self):
        self.assertEqual(envelope_hash(self.env), envelope_hash(dict(self.env)))

    def test_ordem_das_chaves_nao_importa(self):
        invertido = dict(reversed(list(self.env.items())))
        self.assertEqual(envelope_hash(self.env), envelope_hash(invertido))

    def test_carimbo_nao_entra_no_hash(self):
        com_carimbo = dict(self.env, timestamp={"serial": 1})
        self.assertEqual(envelope_hash(self.env), envelope_hash(com_carimbo))

    def test_alterar_conteudo_muda_hash(self):
        alterado = dict(self.env, content={"a": 2})
        self.assertNotEqual(envelope_hash(self.env), envelope_hash(alterado))

    def test_alterar_bytes_muda_hash(self):
        alterado = dict(self.env, nonce=b"\x01\x03")
        self.assertNotEqual(envelope_hash(self.env), envelope_hash(alterado))


if __name__ == "__main__":
    unittest.main()
