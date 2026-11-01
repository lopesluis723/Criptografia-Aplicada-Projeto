"""Testes das funções criptográficas. Correr com:  python3 -m unittest -v"""

import unittest

from src import crypto_utils as cu


class TestCryptoUtils(unittest.TestCase):
    def test_aes_gcm(self):
        key = cu.new_aes_key()
        nonce, ct = cu.aes_encrypt(key, b"relatorio", b"cabecalho")
        self.assertEqual(cu.aes_decrypt(key, nonce, ct, b"cabecalho"), b"relatorio")

    def test_aes_gcm_deteta_alteracao(self):
        key = cu.new_aes_key()
        nonce, ct = cu.aes_encrypt(key, b"relatorio")
        alterado = bytes([ct[0] ^ 1]) + ct[1:]
        self.assertIsNone(cu.aes_decrypt(key, nonce, alterado))

    def test_aes_gcm_chave_errada(self):
        nonce, ct = cu.aes_encrypt(cu.new_aes_key(), b"relatorio")
        self.assertIsNone(cu.aes_decrypt(cu.new_aes_key(), nonce, ct))

    def test_rsa_oaep(self):
        sk, pk = cu.new_rsa_keypair()
        key = cu.new_aes_key()
        self.assertEqual(cu.rsa_decrypt(sk, cu.rsa_encrypt(pk, key)), key)

    def test_cifra_hibrida(self):
        sk, pk = cu.new_rsa_keypair()
        data = b"x" * 1000  # maior do que o RSA aguenta sozinho
        self.assertEqual(cu.hybrid_decrypt(sk, cu.hybrid_encrypt(pk, data)), data)

    def test_ed25519(self):
        sk, pk = cu.new_signing_keypair()
        sig = cu.sign(sk, b"mensagem")
        self.assertTrue(cu.verify(pk, sig, b"mensagem"))
        self.assertFalse(cu.verify(pk, sig, b"mensagem alterada"))

    def test_chave_publica_bytes(self):
        _, pk = cu.new_signing_keypair()
        raw = cu.public_key_bytes(pk)
        self.assertEqual(len(raw), 32)
        self.assertEqual(cu.public_key_bytes(cu.public_key_from_bytes(raw)), raw)

    def test_assinatura_cega(self):
        sk, pk = cu.new_rsa_keypair()
        pseudonimo = b"chave publica do pseudonimo"
        cegada, r = cu.blind(pk, pseudonimo)
        self.assertNotEqual(cegada, cu._h_int(pseudonimo, pk.public_numbers().n))
        s = cu.unblind(pk, cu.blind_sign(sk, cegada), r)
        self.assertTrue(cu.blind_verify(pk, pseudonimo, s))
        self.assertFalse(cu.blind_verify(pk, b"outro pseudonimo", s))


if __name__ == "__main__":
    unittest.main()
