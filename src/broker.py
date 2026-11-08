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
        # o mesmo envelope duas vezes é um replay: rejeitar
        if envelope in self.log:
            raise ValueError("envelope repetido (replay)")
        self.log.append(envelope)
        return len(self.log)  # 1.º envelope = 1, 2.º = 2, ...

    def fetch(self, since: int = 0) -> list:
        """Devolve [(seq, envelope)] de todos os envelopes com seq > since.

        Um membro que leu até ao n.º 5 e esteve offline pede fetch(5)
        e recebe só os que perdeu (6, 7, ...).
        """
        resultado = []
        numero = 1
        for envelope in self.log:
            if numero > since:
                resultado.append((numero, envelope))
            numero = numero + 1
        return resultado

    def get(self, seq: int) -> dict:
        """Devolve um envelope pelo número (usado pelo Arbiter numa disputa)."""
        if not 1 <= seq <= len(self.log):
            raise KeyError(f"não existe envelope n.º {seq}")
        return self.log[seq - 1]