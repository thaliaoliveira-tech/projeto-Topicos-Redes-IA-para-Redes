"""Detecção híbrida de anomalias, falhas e intrusões (relatório §5, §9 e §14).

Combina regras explicáveis (falha, congestionamento, degradação física, SYN flood) com
IsolationForest treinado na linha de base "normal" da própria rede. Cada alerta guarda a
origem (regra, ML ou previsão), as evidências numéricas e exige persistência de alguns
segundos antes de disparar, para reduzir falsos positivos (problema da taxa-base, §5.3).
"""

from __future__ import annotations

import itertools
from dataclasses import dataclass, field

import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler

from netlab.telemetria import Amostra
from netlab.topologias import Topologia

PERSISTENCIA = {"congestionamento": 3, "degradacao": 3, "previsao": 2, "anomalia": 4, "syn": 2}


@dataclass
class Alerta:
    id: int
    chave: str
    tipo: str
    alvo: str
    inicio: float
    ultimo: float
    severidade: str
    mensagem: str
    origem: str
    dados: dict = field(default_factory=dict)
    acao_sugerida: dict | None = None
    fim: float | None = None

    def para_json(self) -> dict:
        return {
            "id": self.id, "tipo": self.tipo, "alvo": self.alvo, "inicio": self.inicio, "ultimo": self.ultimo,
            "fim": self.fim, "ativo": self.fim is None, "severidade": self.severidade, "mensagem": self.mensagem,
            "origem": self.origem, "dados": self.dados, "acao_sugerida": self.acao_sugerida,
        }


class GerenciadorAlertas:
    def __init__(self, tolerancia_s: float = 4.0) -> None:
        self.ativos: dict[str, Alerta] = {}
        self.historico: list[Alerta] = []
        self.novos: list[Alerta] = []
        self._seq = itertools.count(1)
        self.tolerancia_s = tolerancia_s

    def sinalizar(self, chave: str, tipo: str, alvo: str, t: float, severidade: str, mensagem: str,
                  origem: str, dados: dict | None = None, acao: dict | None = None) -> Alerta:
        a = self.ativos.get(chave)
        if a is None:
            a = Alerta(next(self._seq), chave, tipo, alvo, t, t, severidade, mensagem, origem, dados or {}, acao)
            self.ativos[chave] = a
            self.historico.append(a)
            self.novos.append(a)
        else:
            a.ultimo, a.mensagem, a.severidade, a.alvo = t, mensagem, severidade, alvo
            a.dados = dados or a.dados
            if acao is not None:
                a.acao_sugerida = acao
        return a

    def finalizar_inativos(self, t: float) -> list[Alerta]:
        encerrados = []
        for chave, a in list(self.ativos.items()):
            if t - a.ultimo > self.tolerancia_s:
                a.fim = t
                encerrados.append(a)
                del self.ativos[chave]
        return encerrados

    def consumir_novos(self) -> list[Alerta]:
        novos, self.novos = self.novos, []
        return novos


def _vetor_enlace(reg: dict) -> list[float]:
    return [reg["util"], float(np.log1p(reg["drops"])), reg["perda"]]


def _vetor_host(reg: dict) -> list[float]:
    return [float(np.log1p(reg["syn_s"])), float(np.log1p(reg["pps_out"])), reg["mbps_out"], reg["bytes_por_pkt"] / 1500.0]


class DetectorIA:
    def __init__(self, topo: Topologia, amostras_linha_base: int = 60) -> None:
        self.topo = topo
        self.n_base = amostras_linha_base
        self.rotulos = {s.id: s.rotulo for s in topo.switches}
        self.reaprender()

    # ---- linha de base ------------------------------------------------------------
    def reaprender(self) -> None:
        self._base_enlaces: list[list[float]] = []
        self._base_hosts: list[list[float]] = []
        self._base_syn: list[float] = []
        self.treinado = False
        self.if_enlaces = self.if_hosts = None
        self.sc_enlaces = self.sc_hosts = None
        self.limiar_syn = 30.0
        self._contagem: dict[str, int] = {}

    @property
    def progresso_linha_base(self) -> tuple[int, int]:
        return (min(len(self._base_enlaces) // max(len(self.topo.enlaces_nucleo), 1), self.n_base), self.n_base)

    def aprender(self, amostra: Amostra, incidente_ativo: bool) -> None:
        if self.treinado or incidente_ativo:
            return
        for reg in amostra.enlaces.values():
            if reg["up"]:
                self._base_enlaces.append(_vetor_enlace(reg))
        for reg in amostra.hosts.values():
            self._base_hosts.append(_vetor_host(reg))
            self._base_syn.append(reg["syn_s"])
        if self.progresso_linha_base[0] >= self.n_base:
            self._treinar()

    def _treinar(self) -> None:
        xe = np.asarray(self._base_enlaces)
        xh = np.asarray(self._base_hosts)
        self.sc_enlaces = StandardScaler().fit(xe)
        self.sc_hosts = StandardScaler().fit(xh)
        self.if_enlaces = IsolationForest(n_estimators=150, contamination=0.01, random_state=7).fit(self.sc_enlaces.transform(xe))
        self.if_hosts = IsolationForest(n_estimators=150, contamination=0.01, random_state=7).fit(self.sc_hosts.transform(xh))
        syn = np.asarray(self._base_syn)
        med = float(np.median(syn))
        mad = float(np.median(np.abs(syn - med)) * 1.4826)
        self.limiar_syn = max(30.0, med + 8 * mad)
        self.treinado = True

    # ---- avaliação ------------------------------------------------------------------
    def _persistiu(self, chave: str, condicao: bool, n: int) -> bool:
        if condicao:
            self._contagem[chave] = self._contagem.get(chave, 0) + 1
        else:
            self._contagem[chave] = 0
        return self._contagem[chave] >= n

    def _nome(self, link_id: str) -> str:
        e = self.topo.enlace(link_id)
        return f"{self.rotulos.get(e.a, e.a)}–{self.rotulos.get(e.b, e.b)}"

    def avaliar(self, amostra: Amostra, previsoes: dict[tuple[str, str], tuple[float, float]], alertas: GerenciadorAlertas,
                horizonte_s: int) -> None:
        t = amostra.t
        # ---- enlaces ----
        for e in self.topo.enlaces_nucleo:
            reg = amostra.enlaces[e.id]
            nome = self._nome(e.id)
            if not reg["up"]:
                alertas.sinalizar(f"falha:{e.id}", "falha_enlace", e.id, t, "critico",
                                  f"Enlace {nome} caiu: interfaces sem portadora.", "regra", {"enlace": e.id})
                continue
            util, perda, drops = reg["util"], reg["perda"], reg["drops"]
            evid = {"enlace": e.id, "util_pct": round(100 * util, 1), "perda_pct": round(perda, 2), "descartes_s": round(drops, 1)}
            regra_disparou = False
            if self._persistiu(f"cong:{e.id}", util >= 0.92 or (perda > 0.5 and util >= 0.8), PERSISTENCIA["congestionamento"]):
                alertas.sinalizar(f"cong:{e.id}", "congestionamento", e.id, t, "alto",
                                  f"Enlace {nome} saturado: {100 * util:.0f}% de uso, {drops:.0f} descartes/s na fila.", "regra", evid)
                regra_disparou = True
            if self._persistiu(f"degr:{e.id}", perda >= 0.5 and util < 0.8, PERSISTENCIA["degradacao"]):
                alertas.sinalizar(f"degr:{e.id}", "degradacao", e.id, t, "alto",
                                  f"Enlace {nome} perde {perda:.1f}% dos pacotes com só {100 * util:.0f}% de uso: "
                                  "sintoma de falha física, não de congestionamento.", "regra", evid,
                                  {"tipo": "drenar_enlace", "enlace": e.id, "automatica": True})
                regra_disparou = True
            p90 = max(previsoes.get((e.id, "ab"), (0, 0))[1], previsoes.get((e.id, "ba"), (0, 0))[1])
            if self._persistiu(f"prev:{e.id}", p90 >= 0.95 and util < 0.92, PERSISTENCIA["previsao"]):
                alertas.sinalizar(f"prev:{e.id}", "previsao_congestionamento", e.id, t, "medio",
                                  f"Previsão: {nome} pode saturar em até {horizonte_s} s (p90 = {100 * p90:.0f}%, agora {100 * util:.0f}%).",
                                  "previsao", {**evid, "p90_pct": round(100 * p90, 1)})
                regra_disparou = True
            if self.treinado:
                x = self.sc_enlaces.transform([_vetor_enlace(reg)])
                anomalo = int(self.if_enlaces.predict(x)[0]) == -1 and not regra_disparou
                if self._persistiu(f"ml:{e.id}", anomalo, PERSISTENCIA["anomalia"]):
                    score = float(-self.if_enlaces.score_samples(x)[0])
                    alertas.sinalizar(f"ml:{e.id}", "anomalia", e.id, t, "baixo",
                                      f"IsolationForest: comportamento incomum em {nome} em relação à linha de base aprendida.",
                                      "ml", {**evid, "score": round(score, 3)})

        # ---- hosts (intrusão) ----
        suspeitos = []
        for h in self.topo.hosts:
            reg = amostra.hosts[h.id]
            if self._persistiu(f"syn:{h.id}", reg["syn_s"] > self.limiar_syn, PERSISTENCIA["syn"]):
                suspeitos.append(h.id)
        destinos = {}
        for s in suspeitos:
            pares = [(p, v) for p, v in amostra.pares_pps.items() if p[0] == s]
            if pares:
                destinos[s] = max(pares, key=lambda kv: kv[1])[0][1]
        bloqueados = [s for s in suspeitos if amostra.hosts[s]["syn_bloqueados_s"] > 0]
        sufixo = f" ({len(bloqueados)} já bloqueado(s) na borda)" if bloqueados else ""
        if len(suspeitos) >= 2:
            alvo_prov = max(set(destinos.values()), key=list(destinos.values()).count) if destinos else "?"
            total = sum(amostra.hosts[s]["syn_s"] for s in suspeitos)
            alertas.sinalizar("intrusao:ddos", "ddos", ",".join(suspeitos), t, "critico",
                              f"Possível DDoS SYN flood: {len(suspeitos)} origens somando {total:.0f} SYN/s contra {alvo_prov}{sufixo}.",
                              "regra", {"hosts": suspeitos, "destino": alvo_prov, "syn_total_s": round(total), "limiar_syn_s": round(self.limiar_syn)},
                              {"tipo": "bloquear_syn", "hosts": suspeitos, "automatica": False})
        elif len(suspeitos) == 1:
            s = suspeitos[0]
            syn = amostra.hosts[s]["syn_s"]
            alertas.sinalizar(f"intrusao:{s}", "varredura", s, t, "alto",
                              f"{s} envia {syn:.0f} SYN/s para {destinos.get(s, '?')}: padrão de varredura ou ataque de origem única{sufixo}.",
                              "regra", {"hosts": [s], "destino": destinos.get(s), "syn_s": round(syn), "limiar_syn_s": round(self.limiar_syn)},
                              {"tipo": "bloquear_syn", "hosts": [s], "automatica": False})
        if self.treinado:
            for h in self.topo.hosts:
                if h.id in suspeitos:
                    self._persistiu(f"mlh:{h.id}", False, 1)
                    continue
                reg = amostra.hosts[h.id]
                x = self.sc_hosts.transform([_vetor_host(reg)])
                anomalo = int(self.if_hosts.predict(x)[0]) == -1
                if self._persistiu(f"mlh:{h.id}", anomalo, PERSISTENCIA["anomalia"]):
                    alertas.sinalizar(f"mlh:{h.id}", "anomalia", h.id, t, "baixo",
                                      f"IsolationForest: perfil de tráfego incomum saindo de {h.id} "
                                      f"({reg['pps_out']:.0f} pps, {reg['mbps_out']:.2f} Mbit/s).", "ml",
                                      {"hosts": [h.id], "pps_out": round(reg["pps_out"]), "mbps_out": round(reg["mbps_out"], 2),
                                       "score": round(float(-self.if_hosts.score_samples(x)[0]), 3)})
