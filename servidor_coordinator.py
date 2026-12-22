"""Programa do Coordinator: membros, épocas, lista assinada e pseudónimos às cegas.

Correr (depois da TSA):  python3 servidor_coordinator.py

Além de servir os membros, aceita comandos no próprio terminal:
  membros         -> ver os membros e se estão ativos
  revogar <nome>  -> revogar um membro (muda de época)
  epoca           -> mudar de época à mão
"""

import threading

from src import crypto_utils as cu
from src import rede
from src.coordinator import Coordinator

coordinator = Coordinator(rede.TSARemota())   # o Coordinator usa a TSA pela rede


def register_member(member_id, rsa_pk_bytes, sign_pk_bytes):
    coordinator.register_member(member_id, cu.rsa_public_key_from_bytes(rsa_pk_bytes),
                                cu.public_key_from_bytes(sign_pk_bytes))
    print(f"[Coordinator] {member_id} registou-se (IP {rede.ip_do_pedido()})")


def sign_pseudonym(member_id, epoch, blinded):
    blind_signature = coordinator.sign_pseudonym(member_id, epoch, blinded)
    print(f"[Coordinator] {member_id} pediu um pseudónimo para a época {epoch}: "
          f"assinei às cegas (sei QUEM pediu, não vejo O QUE assinei)")
    return blind_signature


FUNCOES = {
    "epoch": lambda: coordinator.epoch,
    "register_member": register_member,
    "is_active": coordinator.is_active,
    "get_roster": coordinator.get_roster,
    "blind_pk": lambda epoch: cu.rsa_public_key_bytes(coordinator.blind_pk(epoch)),
    "sign_pseudonym": sign_pseudonym,
    "epoch_end_serial": coordinator.epoch_end_serial,
    "get_sign_pk": lambda member_id: cu.public_key_bytes(coordinator.get_sign_pk(member_id)),
    "ca_public_key": lambda: cu.public_key_bytes(coordinator.ca_pk),
}


def comandos():
    """Comandos escritos no terminal do Coordinator (correm ao lado do servidor)."""
    while True:
        try:
            partes = input().split()
        except EOFError:          # sem terminal (ex.: lançado em segundo plano): só servir
            return
        if not partes:
            continue
        try:
            if partes[0] == "membros":
                for nome, dados in coordinator.members.items():
                    print(f"  {nome}: {'ativo' if dados['active'] else 'REVOGADO'}")
                print(f"  época atual: {coordinator.epoch}")
            elif partes[0] == "revogar" and len(partes) == 2:
                coordinator.revoke_member(partes[1])
                print(f"[Coordinator] {partes[1]} revogado. Época nova: {coordinator.epoch}")
            elif partes[0] == "epoca":
                print(f"[Coordinator] época nova: {coordinator.new_epoch()}")
            else:
                print("comandos: membros | revogar <nome> | epoca")
        except Exception as erro:
            print(f"[Coordinator] erro: {erro}")


if __name__ == "__main__":
    servidor = rede.servir(rede.PORTA_COORDINATOR, FUNCOES)
    fio = threading.Thread(target=servidor.serve_forever, daemon=True)
    fio.start()
    print(f"[Coordinator] à espera na porta {rede.PORTA_COORDINATOR}  "
          f"(comandos: membros | revogar <nome> | epoca)")
    comandos()
    fio.join()
