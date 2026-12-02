"""Controladores de roteamento: estático, reativo (estilo OSPF) e IA com escudo de segurança.

O modo IA segue a arquitetura de controle seguro do relatório (§10, §11 e ETSI ZSM):
- auto-healing imediato quando um enlace cai;
- engenharia de tráfego preditiva usando a banda p90 da previsão, não só a medição atual;
- dreno preventivo de enlaces com degradação física (manutenção preditiva, §9);
- escudo: histerese, cooldown por par, limite canário de pares movidos por ciclo,
  verificação pós-ação com rollback automático, disjuntor após rollbacks repetidos e
  abstenção de otimizar enquanto há suspeita de ataque (dados fora da distribuição).
Toda decisão vira uma ação registrada com motivo, para auditoria (§17.3).
"""

from __future__ import annotations

import itertools
from collections import deque
from dataclasses import dataclass, field

from netlab.roteamento import Par, PlanoRoteamento, Rota
from netlab.topologias import Topologia

MODOS = {
    "estatico": "Estático (rotas fixas, sem reação)",
    "reativo": "Reativo (estilo OSPF: menor nº de saltos, recalcula só em falha)",
    "ia": "IA preditiva com escudo de segurança",
}

Aresta = tuple[str, str]  # (link_id, direção)


@dataclass
class Contexto:
    down: set[str]
    util: dict[Aresta, float]
    p90: dict[Aresta, float]
    pares_bps: dict[Par, float]
    degradados: set[str] = field(default_factory=set)
    intrusao: bool = False
    perda: dict[str, float] = field(default_factory=dict)


@dataclass
class AcaoIA:
    id: int
    t: float
    tipo: str
    descricao: str
    pares: list[Par] = field(default_factory=list)
    status: str = "aplicada"
    detalhes: dict = field(default_factory=dict)

    def para_json(self) -> dict:
        return {"id": self.id, "t": self.t, "tipo": self.tipo, "descricao": self.descricao,
                "pares": [f"{a}→{b}" for a, b in self.pares], "status": self.status, "detalhes": self.detalhes}


class Controlador:
    def __init__(self, plano: PlanoRoteamento, topo: Topologia, k_canario: int = 2, histerese: float = 0.10,
                 cooldown_s: float = 15.0, verificacao_s: float = 6.0) -> None:
        self.plano = plano
        self.topo = topo
        self.modo = "ia"
        self.rotas_base: dict[Par, Rota | None] = plano.rotas_menor_salto()
        self.rotas: dict[Par, Rota | None] = dict(self.rotas_base)
        self.k_canario = k_canario
        self.histerese = histerese
        self.cooldown_s = cooldown_s
        self.verificacao_s = verificacao_s
        self.cooldown: dict[Par, float] = {}
        self.verificacoes: list[dict] = []
        self.rollbacks: deque[float] = deque(maxlen=20)
        self.disjuntor_ate = 0.0
        self.acoes: deque[AcaoIA] = deque(maxlen=300)
        self._seq = itertools.count(1)
        self._ultima_abstencao = -1e9
        self.cap = {e.id: (e.bw_mbps or 1000.0) for e in topo.enlaces_nucleo}

    # ---- utilidades ------------------------------------------------------------------
    def _registrar(self, t: float, tipo: str, descricao: str, pares=None, status="aplicada", **detalhes) -> AcaoIA:
        a = AcaoIA(next(self._seq), t, tipo, descricao, list(pares or []), status, detalhes)
        self.acoes.append(a)
        return a

    def _arestas(self, rota: Rota | None) -> list[Aresta]:
        return self.plano.enlaces_da_rota(rota)

    def _risco(self, aresta: Aresta, ctx: Contexto) -> float:
        r = max(ctx.util.get(aresta, 0.0), ctx.p90.get(aresta, 0.0))
        if aresta[0] in ctx.degradados:
            r += 1.0
        return r

    def definir_modo(self, modo: str, t: float, down: set[str]) -> bool:
        if modo not in MODOS:
            raise ValueError(f"Modo inválido: {modo}")
        antigo = dict(self.rotas)
        self.modo = modo
        self.verificacoes.clear()
        if modo == "estatico":
            self.rotas = dict(self.rotas_base)
        elif modo == "reativo":
            self.rotas = self.plano.rotas_menor_salto(down)
        self._registrar(t, "modo", f"Controlador alterado para: {MODOS[modo]}")
        return antigo != self.rotas

    # ---- passo de controle ---------------------------------------------------------------
    def passo(self, t: float, ctx: Contexto) -> bool:
        if self.modo == "estatico":
            return False
        if self.modo == "reativo":
            novas = self.plano.rotas_menor_salto(ctx.down)
            mudaram = [p for p in novas if novas[p] != self.rotas.get(p)]
            if mudaram:
                self.rotas = novas
                self._registrar(t, "reconvergencia", f"Reconvergência por menor nº de saltos: {len(mudaram)} pares recalculados.", mudaram[:6])
            return bool(mudaram)
        return self._passo_ia(t, ctx)

    def _passo_ia(self, t: float, ctx: Contexto) -> bool:
        mudou = False

        # 1) verificação pós-ação + rollback
        for v in list(self.verificacoes):
            if t < v["t_check"]:
                continue
            self.verificacoes.remove(v)
            depois = max((ctx.util.get(a, 0.0) for a in v["arestas"]), default=0.0)
            # Enlaces degradados (agora ou no momento da ação) ficam fora da checagem de perda:
            # drenados, carregam poucos pacotes e o % medido oscila muito.
            ignorar = ctx.degradados | v["degradados"]
            perda_depois = max((ctx.perda.get(a[0], 0.0) for a in v["arestas"] if a[0] not in ignorar), default=0.0)
            # Reverte se a ação não aliviou o gargalo (continua quente e sem melhora real) ou se surgiu perda nova.
            sem_alivio = depois > 0.85 and depois >= v["antes"] - 0.02
            perda_nova = perda_depois > v["perda_antes"] + 1.0
            if sem_alivio or perda_nova:
                motivo = (f"gargalo {100 * v['antes']:.0f}% → {100 * depois:.0f}%, sem alívio" if sem_alivio
                          else f"perda subiu de {v['perda_antes']:.1f}% para {perda_depois:.1f}% nos novos caminhos")
                revertidos = []
                for par, antiga in v["antigas"].items():
                    if self.plano.rota_valida(antiga, ctx.down):
                        self.rotas[par] = antiga
                        revertidos.append(par)
                    self.cooldown[par] = t + 30.0
                self.rollbacks.append(t)
                v["acao"].status = "revertida"
                self._registrar(t, "rollback", f"Verificação falhou ({motivo}): "
                                f"{len(revertidos)} par(es) voltaram ao caminho anterior.", revertidos)
                mudou = mudou or bool(revertidos)
                recentes = [x for x in self.rollbacks if t - x <= 120]
                if len(recentes) >= 3 and t >= self.disjuntor_ate:
                    self.disjuntor_ate = t + 60.0
                    self._registrar(t, "disjuntor", "3 rollbacks em 2 min: engenharia de tráfego suspensa por 60 s (só auto-healing).")
            else:
                v["acao"].status = "verificada"

        # 2) auto-healing: pares cujo caminho usa enlace caído
        quebrados = [p for p, r in self.rotas.items() if not self.plano.rota_valida(r, ctx.down)]
        if quebrados:
            custo = self._custo(ctx, None, None)
            recuperados, sem_caminho = [], []
            for par in quebrados:
                nova = self.plano.caminho(par, custo, ctx.down)
                if nova != self.rotas.get(par):
                    self.rotas[par] = nova
                    (recuperados if nova else sem_caminho).append(par)
                    self.cooldown[par] = t + self.cooldown_s
            if recuperados or sem_caminho:
                mudou = True
                caidos = ", ".join(sorted(ctx.down)) or "?"
                txt = f"Auto-healing: {len(recuperados)} par(es) desviados do(s) enlace(s) caído(s) {caidos}."
                if sem_caminho:
                    txt += f" {len(sem_caminho)} sem caminho alternativo."
                self._registrar(t, "auto_healing", txt, recuperados[:8])

        # 3) engenharia de tráfego (com abstenção e disjuntor)
        if ctx.intrusao:
            if t - self._ultima_abstencao > 20:
                self._ultima_abstencao = t
                self._registrar(t, "abstencao", "Abstenção: suspeita de ataque (tráfego fora da distribuição). "
                                "Engenharia de tráfego congelada; só auto-healing continua.")
            return mudou
        if t < self.disjuntor_ate:
            return mudou

        carga = {a: ctx.util.get(a, 0.0) * self.cap[a[0]] for a in ctx.util}
        quentes = {a for a in ctx.util if self._risco(a, ctx) >= 0.85}
        movidos: dict[Par, Rota | None] = {}
        arestas_afetadas: set[Aresta] = set()
        if quentes:
            candidatos = [p for p, r in self.rotas.items() if r and quentes & set(self._arestas(r))
                          and self.cooldown.get(p, 0) <= t]
            candidatos.sort(key=lambda p: -ctx.pares_bps.get(p, 0.0))
            for par in candidatos:
                if len(movidos) >= self.k_canario:
                    break
                atual = self.rotas[par]
                mbps = ctx.pares_bps.get(par, 0.0) / 1e6
                arestas_atuais = set(self._arestas(atual))
                degradado_no_caminho = any(a[0] in ctx.degradados for a in arestas_atuais)
                if mbps < 0.05 and not degradado_no_caminho:
                    continue
                nova = self.plano.caminho(par, self._custo(ctx, carga, (arestas_atuais, mbps)), ctx.down)
                if not nova or nova == atual:
                    continue
                gargalo_atual = max(self._risco(a, ctx) for a in arestas_atuais)
                gargalo_novo = max(
                    ((carga.get(a, 0.0) + (0 if a in arestas_atuais else mbps)) / self.cap[a[0]] + (1.0 if a[0] in ctx.degradados else 0.0))
                    for a in self._arestas(nova)
                )
                if gargalo_novo < gargalo_atual - self.histerese:
                    movidos[par] = atual
                    self.rotas[par] = nova
                    self.cooldown[par] = t + self.cooldown_s
                    for a in arestas_atuais:
                        carga[a] = max(0.0, carga.get(a, 0.0) - mbps)
                    for a in self._arestas(nova):
                        if a not in arestas_atuais:
                            carga[a] = carga.get(a, 0.0) + mbps
                    arestas_afetadas |= arestas_atuais | set(self._arestas(nova))
            if movidos:
                mudou = True
                motivo_degr = [a[0] for a in quentes if a[0] in ctx.degradados]
                tipo = "dreno_preventivo" if motivo_degr else "engenharia_trafego"
                if motivo_degr:
                    txt = f"Dreno preventivo: {len(movidos)} par(es) retirados do enlace degradado {', '.join(sorted(set(motivo_degr)))} (canário ≤ {self.k_canario}/ciclo)."
                else:
                    nomes = ", ".join(sorted({a[0] for a in quentes}))
                    txt = f"Engenharia de tráfego: {len(movidos)} par(es) desviados de {nomes} (risco p90 ≥ 85%, canário ≤ {self.k_canario}/ciclo)."
                acao = self._registrar(t, tipo, txt, list(movidos), "em verificação")
                antes = max((self._risco(a, ctx) if a[0] not in ctx.degradados else ctx.util.get(a, 0.0)) for a in arestas_afetadas)
                self.verificacoes.append({
                    "t_check": t + self.verificacao_s, "antigas": movidos, "arestas": arestas_afetadas,
                    "antes": min(antes, 1.0),
                    "perda_antes": max((ctx.perda.get(a[0], 0.0) for a in arestas_afetadas if a[0] not in ctx.degradados), default=0.0),
                    "degradados": set(ctx.degradados),
                    "acao": acao,
                })

        # 4) retorno ao caminho preferencial quando a rede alivia.
        #    Pares sem tráfego voltam todos de uma vez (risco nulo); pares com tráfego respeitam o canário.
        if not movidos:
            voltaram = []
            com_trafego = 0
            for par, rota in self.rotas.items():
                base = self.rotas_base.get(par)
                if rota == base or self.cooldown.get(par, 0) > t or not self.plano.rota_valida(base, ctx.down):
                    continue
                mbps = ctx.pares_bps.get(par, 0.0) / 1e6
                if mbps >= 0.05:
                    if com_trafego >= self.k_canario:
                        continue
                    com_trafego += 1
                arestas_rota = set(self._arestas(rota))
                ok = all(
                    a[0] not in ctx.degradados
                    and (carga.get(a, 0.0) + (0 if a in arestas_rota else mbps)) / self.cap[a[0]] < 0.7
                    and ctx.p90.get(a, 0.0) < 0.75
                    for a in self._arestas(base)
                )
                if ok:
                    self.rotas[par] = base
                    self.cooldown[par] = t + self.cooldown_s
                    voltaram.append(par)
            if voltaram:
                mudou = True
                ativos = sum(1 for p in voltaram if ctx.pares_bps.get(p, 0.0) >= 5e4)
                self._registrar(t, "retorno", f"Rede aliviada: {len(voltaram)} par(es) voltaram ao caminho preferencial "
                                f"({ativos} com tráfego, canário ≤ {self.k_canario}/ciclo).", voltaram[:8])
        return mudou

    def _custo(self, ctx: Contexto, carga: dict[Aresta, float] | None, par_info: tuple[set[Aresta], float] | None):
        def custo(u: str, v: str) -> float:
            e = self.topo.enlace_entre(u, v)
            aresta = (e.id, "ab" if e.a == u else "ba")
            base = 1.0 + (e.delay_ms or 1.0) / 10.0
            if e.id in ctx.degradados:
                base += 50.0
            if carga is not None:
                atuais, mbps = par_info if par_info else (set(), 0.0)
                apos = (carga.get(aresta, 0.0) + (0 if aresta in atuais else mbps)) / self.cap[e.id]
                apos = max(apos, ctx.p90.get(aresta, 0.0) if aresta not in atuais else 0.0)
                if apos > 0.7:
                    base += 30.0 * (apos - 0.7)
            return base
        return custo
