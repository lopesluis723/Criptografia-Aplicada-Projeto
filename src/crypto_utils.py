"""Funções criptográficas usadas por todas as classes.

São só "embrulhos" à volta da biblioteca `cryptography`, para o resto do código
ficar simples. Cada função diz em que aula aparece a matéria.

Documentação: https://cryptography.io/en/latest/
"""

import hashlib
import os
import secrets

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


# --------------------------------------------------------------------- Hash
# Aula 05 (funções de hash)

def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


# ------------------------------------------------------------------ AES-GCM
# Aula 06 (cifra autenticada): confidencialidade + integridade com uma só chave

def new_aes_key() -> bytes:
    """Chave AES-256 aleatória (a chave de cada relatório)."""
    return AESGCM.generate_key(bit_length=256)


def aes_encrypt(key: bytes, plaintext: bytes, aad: bytes = b"") -> tuple[bytes, bytes]:
    """Cifra com AES-GCM. Devolve (nonce, ciphertext). O ciphertext já inclui a tag.

    `aad` são dados que vão em claro mas ficam autenticados (ex.: o cabeçalho).
    """
    nonce = os.urandom(12)  # NUNCA repetir o nonce com a mesma chave (aula 06, modo CTR)
    return nonce, AESGCM(key).encrypt(nonce, plaintext, aad)


def aes_decrypt(key: bytes, nonce: bytes, ciphertext: bytes, aad: bytes = b"") -> bytes | None:
    """Decifra. Devolve None se a chave estiver errada ou os dados tiverem sido alterados."""
    try:
        return AESGCM(key).decrypt(nonce, ciphertext, aad)
    except InvalidTag:
        return None


# ---------------------------------------------------------------------- RSA
# Aula 07 (criptografia assimétrica)

def new_rsa_keypair():
    """Par de chaves RSA 2048. Devolve (privada, pública)."""
    sk = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return sk, sk.public_key()


_OAEP = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)


def rsa_public_key_bytes(public_key) -> bytes:
    """Chave pública RSA -> bytes (formato DER), para poder ir numa lista ou na rede."""
    return public_key.public_bytes(serialization.Encoding.DER,
                                   serialization.PublicFormat.SubjectPublicKeyInfo)


def rsa_public_key_from_bytes(data: bytes):
    """Bytes (DER) -> chave pública RSA."""
    return serialization.load_der_public_key(data)


def rsa_encrypt(public_key, data: bytes) -> bytes:
    """Cifra com a chave pública (RSA-OAEP). Máximo ~190 bytes: serve para cifrar chaves."""
    return public_key.encrypt(data, _OAEP)


def rsa_decrypt(private_key, ciphertext: bytes) -> bytes:
    return private_key.decrypt(ciphertext, _OAEP)


def hybrid_encrypt(public_key, data: bytes) -> dict:
    """Cifra híbrida (aula 07): AES-GCM para os dados + RSA para a chave AES.

    Serve para dados maiores do que o RSA aguenta (ex.: o campo de identidade
    cifrado para o Arbiter).
    """
    key = new_aes_key()
    nonce, ct = aes_encrypt(key, data)
    return {"enc_key": rsa_encrypt(public_key, key), "nonce": nonce, "ciphertext": ct}


def hybrid_decrypt(private_key, blob: dict) -> bytes | None:
    key = rsa_decrypt(private_key, blob["enc_key"])
    return aes_decrypt(key, blob["nonce"], blob["ciphertext"])


# ------------------------------------------------------------------ Ed25519
# Assinaturas digitais (curvas elípticas, aula 07 + próximas)

def new_signing_keypair():
    """Par de chaves Ed25519. Devolve (privada, pública)."""
    sk = Ed25519PrivateKey.generate()
    return sk, sk.public_key()


def sign(private_key: Ed25519PrivateKey, data: bytes) -> bytes:
    return private_key.sign(data)


def verify(public_key: Ed25519PublicKey, signature: bytes, data: bytes) -> bool:
    try:
        public_key.verify(signature, data)
        return True
    except InvalidSignature:
        return False


def public_key_bytes(public_key: Ed25519PublicKey) -> bytes:
    """32 bytes da chave pública (para guardar, enviar ou fazer hash)."""
    return public_key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def public_key_from_bytes(data: bytes) -> Ed25519PublicKey:
    return Ed25519PublicKey.from_public_bytes(data)


# --------------------------------------------------------- Assinatura cega RSA
# Usa a matemática do RSA da aula 07 (C = M^e mod n, M = C^d mod n).
#
# Ideia: o membro quer que o Coordinator assine a chave pública do seu pseudónimo
# SEM que o Coordinator a veja. Então:
#   1. membro "esconde" a mensagem:   m' = H(msg) * r^e mod n   (r aleatório)
#   2. Coordinator assina m':         s' = (m')^d mod n
#   3. membro tira o r:               s  = s' * r^-1 mod n = H(msg)^d mod n
# O resultado s é uma assinatura RSA normal de H(msg), mas o Coordinator nunca
# viu H(msg), por isso não consegue ligar o pseudónimo ao membro.
#
# Nota: versão de "livro" (sem padding), suficiente para o projeto. A norma real
# é o RFC 9474 (RSA Blind Signatures).

def _h_int(msg: bytes, n: int) -> int:
    return int.from_bytes(sha256(msg), "big") % n


def blind(public_key, msg: bytes) -> tuple[int, int]:
    """Lado do membro. Devolve (mensagem_cegada, r). Guardar r para o unblind."""
    nums = public_key.public_numbers()
    n, e = nums.n, nums.e
    while True:
        r = secrets.randbelow(n - 2) + 2
        try:
            pow(r, -1, n)  # r tem de ter inverso mod n
            break
        except ValueError:
            continue
    return (_h_int(msg, n) * pow(r, e, n)) % n, r


def blind_sign(private_key, blinded: int) -> int:
    """Lado do Coordinator: assina sem saber o que está a assinar."""
    nums = private_key.private_numbers()
    return pow(blinded, nums.d, nums.public_numbers.n)


def unblind(public_key, blind_signature: int, r: int) -> int:
    """Lado do membro: tira o fator r e fica com a assinatura verdadeira."""
    n = public_key.public_numbers().n
    return (blind_signature * pow(r, -1, n)) % n


def blind_verify(public_key, msg: bytes, signature: int) -> bool:
    """Qualquer pessoa verifica: s^e mod n == H(msg) ?"""
    nums = public_key.public_numbers()
    return pow(signature, nums.e, nums.n) == _h_int(msg, nums.n)
