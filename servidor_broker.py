"""Programa do Broker: guarda e entrega os envelopes. Não lê nada.

Correr:  python3 servidor_broker.py
"""

from src import rede
from src.broker import Broker

broker = Broker()


def publish(envelope):
    seq = broker.publish(envelope)
    # o que o Broker consegue ver de cada envelope (para o relatório):
    # o IP de quem publica, o cabeçalho, os destinatários e o tamanho. O conteúdo não.
    if isinstance(envelope, dict):
        destinatarios = ", ".join(envelope.get("keys", {}))
        print(f"[Broker] envelope n.º {seq} vindo do IP {rede.ip_do_pedido()} | "
              f"tipo={envelope.get('type')} época={envelope.get('epoch')} | "
              f"{len(rede.para_texto(envelope))} bytes cifrados | cópias da chave para: {destinatarios}")
    return seq


def fetch(since):
    envelopes = broker.fetch(since)
    print(f"[Broker] o IP {rede.ip_do_pedido()} pediu os envelopes depois do n.º {since} "
          f"({len(envelopes)} envelopes)")
    return envelopes


def get(seq):
    print(f"[Broker] o IP {rede.ip_do_pedido()} pediu o envelope n.º {seq}")
    return broker.get(seq)


if __name__ == "__main__":
    servidor = rede.servir(rede.PORTA_BROKER, {"publish": publish, "fetch": fetch, "get": get})
    print(f"[Broker] à espera na porta {rede.PORTA_BROKER}")
    servidor.serve_forever()
