"""Validação do conteúdo de um relatório de incidente.

Implementa as regras do enunciado (ver schemas/report.schema.json) só com a
biblioteca padrão, para poder ser usado por clientes e servidores.

Uso:
    from src.report import validate_report, new_report_id
    erros = validate_report(relatorio_dict)   # lista vazia = válido
"""

from __future__ import annotations

import ipaddress
import uuid
from datetime import datetime

INCIDENT_TYPES = {"ddos", "scanning", "botnet_c2", "prefix_hijacking", "other"}
SEVERITIES = {"low", "medium", "high", "critical"}
MITIGATIONS = {"rate_limiting", "blackholing", "filtering", "monitoring"}

TOP_LEVEL_FIELDS = {
    "report_id",
    "incident_type",
    "indicators",
    "observation_period",
    "severity",
    "recommended_mitigation",
}
INDICATOR_FIELDS = {"source_prefixes", "source_asns", "destination_ports", "protocols"}
PERIOD_FIELDS = {"start", "end"}


def new_report_id() -> str:
    """Gera um identificador aleatório (UUID versão 4), como pede o enunciado."""
    return str(uuid.uuid4())


def parse_utc(value: str) -> datetime:
    """Converte '2026-11-20T14:05:00Z' num datetime. Só aceita UTC com 'Z'."""
    if not isinstance(value, str) or not value.endswith("Z"):
        raise ValueError("tem de estar em UTC e terminar em 'Z'")
    return datetime.fromisoformat(value[:-1] + "+00:00")


def _check_fields(obj, expected: set[str], where: str, errors: list[str]) -> bool:
    if not isinstance(obj, dict):
        errors.append(f"{where}: tem de ser um objeto JSON")
        return False
    missing = expected - obj.keys()
    extra = obj.keys() - expected
    if missing:
        errors.append(f"{where}: faltam os campos {sorted(missing)}")
    if extra:
        errors.append(f"{where}: campos não permitidos {sorted(extra)}")
    return True


def _check_list(value, where: str, item_check, errors: list[str]) -> None:
    if not isinstance(value, list):
        errors.append(f"{where}: tem de ser uma lista")
        return
    for i, item in enumerate(value):
        msg = item_check(item)
        if msg:
            errors.append(f"{where}[{i}]: {msg}")


def _prefix(item):
    if not isinstance(item, str):
        return "tem de ser string"
    try:
        ipaddress.ip_network(item, strict=True)
    except ValueError as e:
        return f"prefixo inválido ({e})"
    return None


def _asn(item):
    if isinstance(item, bool) or not isinstance(item, int) or not 0 <= item <= 4294967295:
        return "ASN tem de ser inteiro entre 0 e 4294967295"
    return None


def _port(item):
    if isinstance(item, bool) or not isinstance(item, int) or not 0 <= item <= 65535:
        return "porta tem de ser inteiro entre 0 e 65535"
    return None


def _protocol(item):
    if not isinstance(item, str) or not item:
        return "protocolo tem de ser string não vazia"
    return None


def validate_report(report: dict) -> list[str]:
    """Devolve a lista de erros encontrados. Lista vazia significa relatório válido."""
    errors: list[str] = []
    if not _check_fields(report, TOP_LEVEL_FIELDS, "relatório", errors):
        return errors

    rid = report.get("report_id")
    try:
        if uuid.UUID(str(rid)).version != 4 or str(uuid.UUID(str(rid))) != rid:
            errors.append("report_id: tem de ser um UUID v4 em minúsculas")
    except ValueError:
        errors.append("report_id: não é um UUID válido")

    if report.get("incident_type") not in INCIDENT_TYPES:
        errors.append(f"incident_type: tem de ser um de {sorted(INCIDENT_TYPES)}")
    if report.get("severity") not in SEVERITIES:
        errors.append(f"severity: tem de ser um de {sorted(SEVERITIES)}")
    if report.get("recommended_mitigation") not in MITIGATIONS:
        errors.append(f"recommended_mitigation: tem de ser um de {sorted(MITIGATIONS)}")

    ind = report.get("indicators")
    if _check_fields(ind, INDICATOR_FIELDS, "indicators", errors):
        _check_list(ind.get("source_prefixes"), "indicators.source_prefixes", _prefix, errors)
        _check_list(ind.get("source_asns"), "indicators.source_asns", _asn, errors)
        _check_list(ind.get("destination_ports"), "indicators.destination_ports", _port, errors)
        _check_list(ind.get("protocols"), "indicators.protocols", _protocol, errors)

    period = report.get("observation_period")
    if _check_fields(period, PERIOD_FIELDS, "observation_period", errors):
        times = {}
        for key in ("start", "end"):
            try:
                times[key] = parse_utc(period.get(key))
            except (ValueError, TypeError) as e:
                errors.append(f"observation_period.{key}: data inválida ({e})")
        if len(times) == 2 and times["start"] > times["end"]:
            errors.append("observation_period: start é posterior a end")

    return errors


if __name__ == "__main__":
    import json
    import sys

    data = json.load(open(sys.argv[1], encoding="utf-8"))
    problems = validate_report(data)
    print("válido" if not problems else "\n".join(problems))
