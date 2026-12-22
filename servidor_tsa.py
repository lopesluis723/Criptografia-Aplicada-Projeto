"""Programa da TSA: carimba hashes com a hora e um n.º de série.

Correr:  python3 servidor_tsa.py
"""

from src import crypto_utils as cu
from src import rede
from src.tsa import TSA

tsa = TSA()


def timestamp(data_hash):
    token = tsa.timestamp(data_hash)
    print(f"[TSA] carimbo n.º {token['serial']} às {token['time']} "
          f"sobre o hash {token['hash'][:16]}... (só vê o hash)")
    return token


def public_key():
    return cu.public_key_bytes(tsa.pk)


if __name__ == "__main__":
    servidor = rede.servir(rede.PORTA_TSA, {"timestamp": timestamp, "public_key": public_key})
    print(f"[TSA] à espera na porta {rede.PORTA_TSA}")
    servidor.serve_forever()
