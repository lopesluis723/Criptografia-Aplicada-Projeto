"""Testes da validação do relatório. Correr com:  python3 -m unittest -v"""

import copy
import json
import unittest
from pathlib import Path

from src.report import new_report_id, validate_report

EXAMPLE = json.loads(
    (Path(__file__).parent.parent / "examples" / "report_example.json").read_text()
)


class TestReport(unittest.TestCase):
    def report(self):
        return copy.deepcopy(EXAMPLE)

    def test_exemplo_do_enunciado_e_valido(self):
        self.assertEqual(validate_report(self.report()), [])

    def test_novo_id_e_valido(self):
        r = self.report()
        r["report_id"] = new_report_id()
        self.assertEqual(validate_report(r), [])

    def test_tipo_de_incidente_invalido(self):
        r = self.report()
        r["incident_type"] = "phishing"
        self.assertTrue(validate_report(r))

    def test_severidade_invalida(self):
        r = self.report()
        r["severity"] = "urgent"
        self.assertTrue(validate_report(r))

    def test_campo_extra_rejeitado(self):
        r = self.report()
        r["reporter"] = "ISP X"  # não pode haver campos que identifiquem o autor
        self.assertTrue(validate_report(r))

    def test_campo_em_falta(self):
        r = self.report()
        del r["severity"]
        self.assertTrue(validate_report(r))

    def test_prefixo_invalido(self):
        r = self.report()
        r["indicators"]["source_prefixes"].append("300.0.0.0/8")
        self.assertTrue(validate_report(r))

    def test_porta_fora_do_intervalo(self):
        r = self.report()
        r["indicators"]["destination_ports"].append(70000)
        self.assertTrue(validate_report(r))

    def test_data_sem_utc(self):
        r = self.report()
        r["observation_period"]["start"] = "2026-11-20T14:05:00+01:00"
        self.assertTrue(validate_report(r))

    def test_inicio_depois_do_fim(self):
        r = self.report()
        r["observation_period"]["start"] = "2026-11-21T00:00:00Z"
        self.assertTrue(validate_report(r))

    def test_id_que_nao_e_uuid(self):
        r = self.report()
        r["report_id"] = "relatorio-1"
        self.assertTrue(validate_report(r))


if __name__ == "__main__":
    unittest.main()
