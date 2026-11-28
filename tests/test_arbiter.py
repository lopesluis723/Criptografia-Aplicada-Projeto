import json
import unittest

from src import crypto_utils as cu
from src.arbiter import Arbiter
from src.broker import Broker
from src.coordinator import Coordinator
from src.envelope import report_hash
from src.member import Member
from src.report import new_report_id
from src.tsa import TSA


def novo_relatorio() -> dict:
    with open("examples/report_example.json", encoding="utf-8") as f:
        report = json.load(f)
    report["report_id"] = new_report_id()
    return report


class MembroComEscrowLixo(Member):
    """Membro malicioso: põe lixo no identity_escrow."""
    def _identity_escrow(self, report, arbiter_pk):
        return {"enc_key": "00", "nonce": "00", "ciphertext": "00"}


class MembroQueCulpaOutro(Member):
    """Membro malicioso: escreve o nome de OUTRO membro no escrow (e assina com a sua chave)."""
    culpado = "ISP-B"

    def _identity_escrow(self, report, arbiter_pk):
        identity = {"member_id": self.culpado,
                    "signature": cu.sign(self.sign_sk, report_hash(report)).hex()}
        blob = cu.hybrid_encrypt(arbiter_pk, json.dumps(identity).encode())
        return {campo: valor.hex() for campo, valor in blob.items()}


class TestDisputa(unittest.TestCase):
    def setUp(self):
        self.broker, self.tsa, self.arbiter = Broker(), TSA(), Arbiter()
        self.fc = Coordinator(self.tsa)
        self.isp_a, self.isp_b = Member("ISP-A"), Member("ISP-B")
        self.isp_a.join(self.fc)
        self.isp_b.join(self.fc)

    def publicar(self, membro):
        epoch = membro.sync_epoch(self.fc)
        return membro.publish_report(novo_relatorio(), epoch, self.tsa, self.broker,
                                     self.arbiter.pk)

    def disputar(self, rid, motivo="falso"):
        self.isp_b.fetch(self.broker, self.fc, self.tsa)
        return self.isp_b.open_dispute(self.arbiter, self.broker, self.fc, rid, motivo)

    def test_arbiter_revela_o_autor(self):
        rid = self.publicar(self.isp_a)
        resultado = self.disputar(rid)
        self.assertEqual(resultado, {"report_id": rid, "member_id": "ISP-A", "valid": True})
        self.assertEqual(self.arbiter.disputes, [(rid, "falso", resultado)])

    def test_autor_revogado_continua_responsavel(self):
        rid = self.publicar(self.isp_a)
        self.isp_b.fetch(self.broker, self.fc, self.tsa)
        self.fc.revoke_member("ISP-A")
        resultado = self.isp_b.open_dispute(self.arbiter, self.broker, self.fc, rid, "falso")
        self.assertEqual(resultado["member_id"], "ISP-A")

    def test_escrow_com_lixo_torna_o_relatorio_invalido(self):
        malicioso = MembroComEscrowLixo("Mal-D")
        malicioso.join(self.fc)
        rid = self.publicar(malicioso)
        resultado = self.disputar(rid)
        self.assertEqual(resultado, {"report_id": rid, "member_id": None, "valid": False})

    def test_nao_da_para_culpar_outro_membro(self):
        malicioso = MembroQueCulpaOutro("Mal-D")
        malicioso.join(self.fc)
        rid = self.publicar(malicioso)
        resultado = self.disputar(rid)
        # a assinatura não é do ISP-B: o Arbiter não o acusa
        self.assertIsNone(resultado["member_id"])
        self.assertFalse(resultado["valid"])

    def test_chave_errada_nao_acusa_ninguem(self):
        self.publicar(self.isp_a)
        with self.assertRaises(ValueError):
            self.arbiter.resolve_dispute(1, cu.new_aes_key(), self.broker, self.fc, "falso")
        self.assertEqual(self.arbiter.disputes, [])

    def test_so_o_arbiter_abre_o_escrow(self):
        rid = self.publicar(self.isp_a)
        self.isp_b.fetch(self.broker, self.fc, self.tsa)
        chave_do_relatorio = self.isp_b.seen_reports[rid]["key"]
        outro_arbiter = Arbiter()
        resultado = outro_arbiter.resolve_dispute(1, chave_do_relatorio,
                                                  self.broker, self.fc, "falso")
        self.assertIsNone(resultado["member_id"])

    def test_disputa_de_relatorio_desconhecido(self):
        with self.assertRaises(KeyError):
            self.isp_b.open_dispute(self.arbiter, self.broker, self.fc, new_report_id(), "?")


if __name__ == "__main__":
    unittest.main()
