"""Broker: guarda os envelopes e entrega-os a todos os membros.

É honest-but-curious: não pode conseguir ler o conteúdo (vai cifrado) nem saber
quem publicou (envelopes só têm pseudónimos).
Guarda tudo para que membros que estiveram offline possam ir buscar depois.
"""


class Broker:
    def __init__(self):
        self.log = []  # lista de envelopes; o n.º de sequência é a posição + 1

    def publish(self, envelope: dict) -> int:
        """Guarda um envelope e devolve o seu número de sequência."""
        # TODO: rejeitar envelopes exatamente iguais aos já guardados (replay simples)
        raise NotImplementedError

    def fetch(self, since: int = 0) -> list:
        """Devolve [(seq, envelope)] de todos os envelopes com seq > since."""
        raise NotImplementedError

    def get(self, seq: int) -> dict:
        """Devolve um envelope pelo número (usado pelo Arbiter numa disputa)."""
        raise NotImplementedError
