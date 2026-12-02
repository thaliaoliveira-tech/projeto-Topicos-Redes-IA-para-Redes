"""Avaliação objetiva da IA com verdade-terreno dos incidentes injetados (relatório §5.3 e §14).

Um alerta é verdadeiro positivo (VP) quando coincide no tempo, no tipo compatível e no alvo com
algum incidente injetado; caso contrário é falso positivo (FP). Um incidente é detectado quando
recebe ao menos um VP. Daí saem precisão, recall, tempo médio até detectar (MTTD) e falsos
alarmes por hora: o "custo de triagem" que um NOC/SOC sentiria.
"""

from __future__ import annotations

from netlab.cenarios import Incidente
from netlab.ia.deteccao import Alerta

COMPATIVEIS = {
    "falha_enlace": {"falha_enlace"},
    "degradacao": {"degradacao", "anomalia", "congestionamento"},
    "congestionamento": {"congestionamento", "previsao_congestionamento", "anomalia"},
    "ddos": {"ddos", "varredura", "anomalia"},
    "varredura": {"varredura", "ddos", "anomalia"},
}
TOLERANCIA_ANTES_S = 2.0
TOLERANCIA_DEPOIS_S = 15.0


def _hosts_do_alerta(a: Alerta) -> set[str]:
    hosts = set(a.dados.get("hosts", []) or [])
    if a.dados.get("destino"):
        hosts.add(a.dados["destino"])
    return hosts


def corresponde(a: Alerta, inc: Incidente, agora: float) -> bool:
    if a.tipo not in COMPATIVEIS[inc.tipo]:
        return False
    fim = inc.fim if inc.fim is not None else agora
    if not (inc.inicio - TOLERANCIA_ANTES_S <= a.inicio <= fim + TOLERANCIA_DEPOIS_S):
        return False
    if inc.tipo in ("falha_enlace", "degradacao"):
        return a.alvo == inc.alvo
    if inc.tipo in ("ddos", "varredura"):
        return bool(_hosts_do_alerta(a) & inc.elementos)
    # congestionamento: qualquer enlace de núcleo; alertas de host não contam
    return "hosts" not in a.dados


def avaliar(incidentes: list[Incidente], alertas: list[Alerta], agora: float, inicio_sessao: float) -> dict:
    vp = fp = 0
    por_tipo_alerta: dict[str, dict[str, int]] = {}
    for a in alertas:
        ok = any(corresponde(a, inc, agora) for inc in incidentes)
        vp += ok
        fp += not ok
        d = por_tipo_alerta.setdefault(a.tipo, {"vp": 0, "fp": 0})
        d["vp" if ok else "fp"] += 1

    detalhes = []
    detectados = 0
    mttds = []
    for inc in incidentes:
        casados = [a for a in alertas if corresponde(a, inc, agora)]
        primeiro = min((a.inicio for a in casados), default=None)
        mttd = max(0.0, primeiro - inc.inicio) if primeiro is not None else None
        if mttd is not None:
            detectados += 1
            mttds.append(mttd)
        detalhes.append({
            "id": inc.id, "tipo": inc.tipo, "alvo": inc.alvo, "inicio": inc.inicio, "fim": inc.fim,
            "detectado": mttd is not None, "mttd_s": None if mttd is None else round(mttd, 1),
            "alertas": len(casados),
        })

    horas = max((agora - inicio_sessao) / 3600.0, 1e-6)
    total_alertas = vp + fp
    return {
        "incidentes": len(incidentes),
        "detectados": detectados,
        "recall": (detectados / len(incidentes)) if incidentes else None,
        "alertas": total_alertas,
        "vp": vp,
        "fp": fp,
        "precisao": (vp / total_alertas) if total_alertas else None,
        "mttd_medio_s": (sum(mttds) / len(mttds)) if mttds else None,
        "fp_por_hora": fp / horas,
        "por_tipo_alerta": por_tipo_alerta,
        "detalhes": detalhes[-12:],
    }
