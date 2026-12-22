"""Programa do Arbiter: resolve disputas (revela o autor de UM relatório).

Correr (depois do Broker e do Coordinator):  python3 servidor_arbiter.py
"""

from src import crypto_utils as cu
from src import rede
from src.arbiter import Arbiter

arbiter = Arbiter()
broker = rede.BrokerRemoto()             # o Arbiter vai buscar o envelope ao Broker sozinho
coordinator = rede.CoordinatorRemoto()   # e a chave de identidade ao Coordinator


def resolve_dispute(seq, report_key, reason):
    print(f"[Arbiter] disputa sobre o envelope n.º {seq} (motivo: {reason})")
    resultado = arbiter.resolve_dispute(seq, report_key, broker, coordinator, reason)
    if resultado["valid"]:
        print(f"[Arbiter] o autor é {resultado['member_id']} (assinou, não pode negar)")
    else:
        print("[Arbiter] escrow inválido: o relatório é declarado inválido")
    return resultado


if __name__ == "__main__":
    servidor = rede.servir(rede.PORTA_ARBITER, {
        "resolve_dispute": resolve_dispute,
        "public_key": lambda: cu.rsa_public_key_bytes(arbiter.pk),
    })
    print(f"[Arbiter] à espera na porta {rede.PORTA_ARBITER}")
    servidor.serve_forever()
