"""Comunicação pela rede entre os programas (XML-RPC, da biblioteca padrão do Python).

Cada entidade (Broker, TSA, Coordinator, Arbiter) corre num programa à parte e
fica à espera numa porta. Os membros chamam as funções dela pela rede.

O transporte NÃO é seguro (sem TLS) e não precisa de ser: toda a segurança está
nos envelopes (cifra, assinaturas, carimbos). Quem escutar a rede vê o mesmo que
o Broker: dados cifrados.

Duas partes:
- servir(...)    : o lado do servidor (pôr funções disponíveis numa porta)
- os "Remotos"   : o lado do cliente. Têm os MESMOS métodos das classes
                   originais (Broker, TSA, Coordinator, Arbiter), por isso o
                   Member e o Arbiter usam-nos sem mudar uma linha.
"""

import json
from xmlrpc.client import ServerProxy
from xmlrpc.server import SimpleXMLRPCRequestHandler, SimpleXMLRPCServer

from src import crypto_utils as cu
from src.tsa import verify_token_with_pk

# portas de cada servidor (tudo na mesma máquina: localhost)
HOST = "localhost"
PORTA_BROKER = 8001
PORTA_TSA = 8002
PORTA_COORDINATOR = 8003
PORTA_ARBITER = 8004


# ------------------------------------------------------------ converter dados
# O XML-RPC não aceita bytes nem inteiros grandes (os certificados cegos têm
# 617 algarismos). Por isso tudo vai como TEXTO JSON, com os bytes em hex.

def _codificar(valor):
    if isinstance(valor, bytes):
        return {"_bytes": valor.hex()}
    if isinstance(valor, dict):
        return {chave: _codificar(v) for chave, v in valor.items()}
    if isinstance(valor, (list, tuple)):
        return [_codificar(v) for v in valor]
    return valor


def _descodificar(valor):
    if isinstance(valor, dict):
        if set(valor) == {"_bytes"}:
            return bytes.fromhex(valor["_bytes"])
        return {chave: _descodificar(v) for chave, v in valor.items()}
    if isinstance(valor, list):
        return [_descodificar(v) for v in valor]
    return valor


def para_texto(valor) -> str:
    return json.dumps(_codificar(valor))


def de_texto(texto: str):
    return _descodificar(json.loads(texto))


# os erros também viajam: o cliente volta a lançar o mesmo tipo de erro
_ERROS = {"PermissionError": PermissionError, "ValueError": ValueError,
          "KeyError": KeyError}


# ------------------------------------------------------------ lado do servidor

class _Pedido(SimpleXMLRPCRequestHandler):
    """Guarda o IP de quem fez o pedido (para mostrar o problema do IP)."""
    ultimo_ip = None

    def do_POST(self):
        _Pedido.ultimo_ip = self.client_address[0]
        super().do_POST()

    def log_message(self, *args):   # não encher o terminal com linhas HTTP
        pass


def ip_do_pedido() -> str:
    """IP de quem fez o pedido que está a ser tratado agora."""
    return _Pedido.ultimo_ip


def servir(porta: int, funcoes: dict) -> SimpleXMLRPCServer:
    """Põe as funções disponíveis na porta. Cada uma recebe e devolve texto JSON."""
    servidor = SimpleXMLRPCServer((HOST, porta), requestHandler=_Pedido,
                                  allow_none=True, logRequests=False)
    for nome, funcao in funcoes.items():
        servidor.register_function(_embrulhar(funcao), nome)
    return servidor


def _embrulhar(funcao):
    def chamada(texto_args):
        try:
            return para_texto({"ok": funcao(*de_texto(texto_args))})
        except Exception as erro:  # o erro vai para o cliente em vez de parar o servidor
            return para_texto({"erro": type(erro).__name__, "msg": str(erro)})
    return chamada


# ------------------------------------------------------------ lado do cliente

class _Ligacao:
    """Chama uma função de outro programa como se fosse local."""

    def __init__(self, porta: int):
        self._proxy = ServerProxy(f"http://{HOST}:{porta}", allow_none=True)

    def chamar(self, nome: str, *args):
        resposta = de_texto(getattr(self._proxy, nome)(para_texto(args)))
        if "erro" in resposta:
            raise _ERROS.get(resposta["erro"], RuntimeError)(resposta["msg"])
        return resposta["ok"]


class BrokerRemoto:
    def __init__(self):
        self._r = _Ligacao(PORTA_BROKER)

    def publish(self, envelope):
        return self._r.chamar("publish", envelope)

    def fetch(self, since):
        return [(seq, env) for seq, env in self._r.chamar("fetch", since)]

    def get(self, seq):
        return self._r.chamar("get", seq)


class TSARemota:
    def __init__(self):
        self._r = _Ligacao(PORTA_TSA)
        # a chave pública da TSA pede-se UMA vez; os carimbos verificam-se
        # depois aqui, sem perguntar à TSA (não precisamos de confiar nela para isso)
        self.pk = cu.public_key_from_bytes(self._r.chamar("public_key"))

    def timestamp(self, data_hash):
        return self._r.chamar("timestamp", data_hash)

    def verify_token(self, token, data_hash):
        return verify_token_with_pk(self.pk, token, data_hash)


class CoordinatorRemoto:
    def __init__(self):
        self._r = _Ligacao(PORTA_COORDINATOR)
        self._blind_pks = {}   # as chaves cegas de cada época não mudam: guardar
        self.ca_pk = cu.public_key_from_bytes(self._r.chamar("ca_public_key"))

    @property
    def epoch(self):
        return self._r.chamar("epoch")

    def register_member(self, member_id, rsa_pk, sign_pk):
        self._r.chamar("register_member", member_id,
                       cu.rsa_public_key_bytes(rsa_pk), cu.public_key_bytes(sign_pk))

    def is_active(self, member_id):
        return self._r.chamar("is_active", member_id)

    def get_roster(self):
        return self._r.chamar("get_roster")

    def blind_pk(self, epoch):
        if epoch not in self._blind_pks:
            self._blind_pks[epoch] = cu.rsa_public_key_from_bytes(
                self._r.chamar("blind_pk", epoch))
        return self._blind_pks[epoch]

    def sign_pseudonym(self, member_id, epoch, blinded):
        return self._r.chamar("sign_pseudonym", member_id, epoch, blinded)

    def epoch_end_serial(self, epoch):
        return self._r.chamar("epoch_end_serial", epoch)

    def get_sign_pk(self, member_id):
        return cu.public_key_from_bytes(self._r.chamar("get_sign_pk", member_id))


class ArbiterRemoto:
    def __init__(self):
        self._r = _Ligacao(PORTA_ARBITER)
        self.pk = cu.rsa_public_key_from_bytes(self._r.chamar("public_key"))

    def resolve_dispute(self, seq, report_key, broker, coordinator, reason):
        # o Arbiter usa as SUAS ligações ao Broker e ao Coordinator, não as nossas
        return self._r.chamar("resolve_dispute", seq, report_key, reason)
