"""Demonstração do sistema completo (vai funcionando à medida que preenchem as classes).

    python3 main.py
"""

import json

from src.arbiter import Arbiter
from src.broker import Broker
from src.coordinator import Coordinator
from src.member import Member
from src.report import new_report_id
from src.tsa import TSA


def main():
    # 1. servidores
    tsa = TSA()
    coordinator, broker, arbiter = Coordinator(tsa), Broker(), Arbiter()

    # 2. membros entram na federação
    isp_a, isp_b, isp_c = Member("ISP-A"), Member("ISP-B"), Member("Campus-C")
    for m in (isp_a, isp_b, isp_c):
        m.join(coordinator)

    # 3. ISP-A publica um relatório
    with open("examples/report_example.json", encoding="utf-8") as f:
        report = json.load(f)
    report["report_id"] = new_report_id()
    isp_a.publish_report(report, isp_a.sync_epoch(coordinator), tsa, broker, arbiter.pk)

    # 4. os outros leem e ISP-B corrobora
    isp_b.fetch(broker, coordinator, tsa)
    isp_b.corroborate(report["report_id"], isp_b.sync_epoch(coordinator), tsa, broker)
    isp_c.fetch(broker, coordinator, tsa)
    isp_b.fetch(broker, coordinator, tsa)
    print("Corroborações vistas pelo Campus-C:", isp_c.confidence(report["report_id"]))

    # 5. Campus-C acha que o relatório é falso e abre uma disputa
    result = isp_c.open_dispute(arbiter, broker, coordinator, report["report_id"], "tráfego legítimo")
    print("Resultado da disputa:", result)

    # 6. ISP-B é revogado e deixa de conseguir ler relatórios novos
    coordinator.revoke_member("ISP-B")
    report2 = dict(report, report_id=new_report_id())
    isp_a.publish_report(report2, isp_a.sync_epoch(coordinator), tsa, broker, arbiter.pk)
    print("O ISP-B (revogado) leu:", isp_b.fetch(broker, coordinator, tsa))
    print("Rejeitados pelo ISP-B:", isp_b.rejected)


if __name__ == "__main__":
    main()
