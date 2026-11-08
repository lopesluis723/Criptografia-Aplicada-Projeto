"""Testes do Broker. Correr com:  python3 -m unittest -v"""

import unittest

from src.broker import Broker


class TestBroker(unittest.TestCase):
    def setUp(self):
        # corre antes de cada teste: um Broker novo com 3 envelopes
        self.broker = Broker()
        self.e1 = {"msg": "um"}
        self.e2 = {"msg": "dois"}
        self.e3 = {"msg": "tres"}
        for e in (self.e1, self.e2, self.e3):
            self.broker.publish(e)

    def test_publish_devolve_numeros_seguidos(self):
        self.assertEqual(self.broker.publish({"msg": "quatro"}), 4)

    def test_fetch_tudo(self):
        self.assertEqual(self.broker.fetch(0), [(1, self.e1), (2, self.e2), (3, self.e3)])

    def test_fetch_membro_que_esteve_offline(self):
        # leu até ao 1, perdeu o 2 e o 3
        self.assertEqual(self.broker.fetch(1), [(2, self.e2), (3, self.e3)])

    def test_fetch_sem_novidades(self):
        self.assertEqual(self.broker.fetch(3), [])

    def test_get(self):
        self.assertEqual(self.broker.get(2), self.e2)

    def test_get_inexistente(self):
        with self.assertRaises(KeyError):
            self.broker.get(99)

    def test_replay_rejeitado(self):
        with self.assertRaises(ValueError):
            self.broker.publish({"msg": "um"})


if __name__ == "__main__":
    unittest.main()
