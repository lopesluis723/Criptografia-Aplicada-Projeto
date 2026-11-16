"""Funções sobre o envelope (a "carta" que vai para o Broker).

O token da TSA vai DENTRO do envelope, mas é calculado SOBRE o envelope.
Por isso o hash é sempre calculado SEM o campo "timestamp".
"""

import json

from src import crypto_utils as cu


def _para_json(valor):
    """Converte bytes em texto hex (o JSON não aceita bytes). Entra em dicts e listas."""
    if isinstance(valor, bytes):
        return valor.hex()
    if isinstance(valor, dict):
        return {chave: _para_json(v) for chave, v in valor.items()}
    if isinstance(valor, list):
        return [_para_json(v) for v in valor]
    return valor  # str, int, bool, None ficam iguais


def envelope_bytes(envelope: dict) -> bytes:
    """Envelope SEM o carimbo, em bytes, sempre pela mesma ordem."""
    sem_carimbo = {chave: v for chave, v in envelope.items() if chave != "timestamp"}
    texto = json.dumps(_para_json(sem_carimbo), sort_keys=True, separators=(",", ":"))
    return texto.encode()


def envelope_hash(envelope: dict) -> bytes:
    """Hash SHA-256 do envelope sem o carimbo. É isto que se envia à TSA."""
    return cu.sha256(envelope_bytes(envelope))
