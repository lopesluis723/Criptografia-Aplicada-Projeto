"""Programa de um membro (operador de rede), com comandos no terminal.

Correr (com os 4 servidores já ligados):  python3 membro.py ISP-A

Comandos:
  publicar [ficheiro.json]    publicar um relatório (por omissão o exemplo do enunciado)
  ler                         ir buscar ao Broker o que ainda não leu (e verificar tudo)
  relatorios                  os relatórios lidos e quantas corroborações têm
  corroborar <report_id>      "eu também vi isto" (basta o início do id)
  disputa <report_id> [motivo]  pedir ao Arbiter que revele o autor
  rejeitados                  os envelopes rejeitados e porquê
  sair
"""

import json
import sys

from src import rede
from src.member import Member
from src.report import new_report_id

AJUDA = ("comandos: publicar [ficheiro] | ler | relatorios | corroborar <id> | "
         "disputa <id> [motivo] | rejeitados | sair")


def achar_relatorio(membro, inicio):
    """Aceita só o início do report_id (para não ter de escrever o UUID todo)."""
    encontrados = [rid for rid in membro.seen_reports if rid.startswith(inicio)]
    if len(encontrados) != 1:
        raise KeyError(f"nenhum (ou mais de um) relatório lido começa por '{inicio}'")
    return encontrados[0]


def main(nome):
    # ligar aos 4 servidores (cada um é outro programa)
    coordinator, tsa = rede.CoordinatorRemoto(), rede.TSARemota()
    broker, arbiter = rede.BrokerRemoto(), rede.ArbiterRemoto()

    membro = Member(nome)          # cria as chaves (as privadas nunca saem daqui)
    try:
        membro.join(coordinator)   # regista-se, recebe o pseudónimo e a lista
    except ValueError as erro:
        # as chaves do membro só existem em memória: se o programa fechou, perderam-se,
        # e o Coordinator (com razão) não deixa ninguém ficar com o nome de outro
        print(f"[{nome}] {erro}. As chaves antigas perderam-se quando o programa fechou: "
              f"usa outro nome, ou reinicia os servidores para recomeçar.")
        return
    print(f"[{nome}] entrei na federação (época {coordinator.epoch}). {AJUDA}")

    while True:
        partes = input(f"[{nome}] > ").split(maxsplit=2)
        if not partes:
            continue
        comando = partes[0]
        try:
            if comando == "publicar":
                ficheiro = partes[1] if len(partes) > 1 else "examples/report_example.json"
                with open(ficheiro, encoding="utf-8") as f:
                    report = json.load(f)
                report["report_id"] = new_report_id()    # cada relatório com um id novo
                epoch = membro.sync_epoch(coordinator)
                membro.publish_report(report, epoch, tsa, broker, arbiter.pk)
                print(f"  publicado: {report['report_id']}")

            elif comando == "ler":
                antes = len(membro.rejected)
                for m in membro.fetch(broker, coordinator, tsa):
                    if m["type"] == "report":
                        r = m["report"]
                        print(f"  n.º {m['seq']} RELATÓRIO {r['report_id']} | "
                              f"{r['incident_type']} | severidade {r['severity']} | "
                              f"pseudónimo do autor {m['pseudonym'].hex()[:8]}...")
                    else:
                        print(f"  n.º {m['seq']} CORROBORAÇÃO do relatório {m['report_id'][:8]}... "
                              f"(pseudónimo {m['pseudonym'].hex()[:8]}...)")
                for seq, motivo in membro.rejected[antes:]:
                    print(f"  n.º {seq} REJEITADO: {motivo}")

            elif comando == "relatorios":
                for rid, dados in membro.seen_reports.items():
                    print(f"  {rid} | {dados['report']['incident_type']} | "
                          f"corroborações: {membro.confidence(rid)}")

            elif comando == "corroborar" and len(partes) > 1:
                rid = achar_relatorio(membro, partes[1])
                epoch = membro.sync_epoch(coordinator)
                membro.corroborate(rid, epoch, tsa, broker)
                print(f"  corroborei o relatório {rid}")

            elif comando == "disputa" and len(partes) > 1:
                rid = achar_relatorio(membro, partes[1])
                motivo = partes[2] if len(partes) > 2 else "relatório falso"
                resultado = membro.open_dispute(arbiter, broker, coordinator, rid, motivo)
                print(f"  resultado: {resultado}")

            elif comando == "rejeitados":
                for seq, motivo in membro.rejected:
                    print(f"  n.º {seq}: {motivo}")

            elif comando == "sair":
                break
            else:
                print(AJUDA)
        except Exception as erro:
            print(f"  erro: {erro}")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("uso: python3 membro.py <nome>   (ex.: python3 membro.py ISP-A)")
        sys.exit(1)
    try:
        main(sys.argv[1])
    except (KeyboardInterrupt, EOFError):   # Ctrl+C ou Ctrl+D: sair sem mensagem de erro
        print()