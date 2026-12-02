"""Motor do laboratório: ciclo fechado de 1 s (observar -> prever -> detectar -> decidir -> agir -> verificar).

É o "loop" de automação em malha fechada do ETSI ZSM / ITU-T Y.3061 (relatório §11 e §12),
rodando sobre uma rede emulada real.
"""

from __future__ import annotations

import itertools
import logging
import threading
import time
import traceback
from collections import deque

from netlab.cenarios import GerenciadorCenarios
from netlab.ia.avaliacao import avaliar
from netlab.ia.controle import MODOS, Contexto, Controlador
from netlab.ia.deteccao import DetectorIA, GerenciadorAlertas
from netlab.ia.previsao import PrevisorHolt
from netlab.rede import RedeMininet
from netlab.roteamento import PlanoRoteamento
from netlab.telemetria import Amostra, Coletor
from netlab.topologias import carregar
from netlab.trafego import GerenciadorTrafego

log = logging.getLogger("netlab")

HORIZONTE_S = 10
JANELA_HISTORICO = 300
MITIGACAO_S = 120.0


class Motor:
    def __init__(self, nome_topologia: str = "backbone_br") -> None:
        self.topo = carregar(nome_topologia)
        self.plano = PlanoRoteamento(self.topo)
        self.rede = RedeMininet(self.topo)
        self.controlador = Controlador(self.plano, self.topo)
        self.detector = DetectorIA(self.topo)
        self.alertas = GerenciadorAlertas()
        self.previsores = {(e.id, d): PrevisorHolt(HORIZONTE_S) for e in self.topo.enlaces_nucleo for d in ("ab", "ba")}
        self.coletor: Coletor | None = None
        self.trafego: GerenciadorTrafego | None = None
        self.cenarios: GerenciadorCenarios | None = None
        self.lock = threading.RLock()
        self.rodando = False
        self.pronto = False
        self.erro: str | None = None
        self.t0 = time.time()
        self.passo_idx = 0
        self.ultima: Amostra | None = None
        self.previsoes: dict = {}
        self.mitigacoes: dict[str, float] = {}
        self.pendentes: dict[int, dict] = {}
        self._pend_seq = itertools.count(1)
        self._alerta_pendente: set[int] = set()
        self.eventos: deque[dict] = deque(maxlen=250)
        self.hist_enlaces = {e.id: deque(maxlen=JANELA_HISTORICO) for e in self.topo.enlaces_nucleo}
        self.hist_sondas = {f"{a}->{b}": deque(maxlen=JANELA_HISTORICO) for a, b in self.topo.sondas}
        self.sla = {m: {"segundos": 0, "violacao": 0, "soma_rtt": 0.0, "n_rtt": 0, "soma_perda": 0.0} for m in MODOS}
        self._tabelas: dict[str, list[str]] = {}
        self._ultima_acao_id = 0
        self._thread: threading.Thread | None = None

    # ---- ciclo de vida ------------------------------------------------------------------
    def iniciar(self) -> None:
        self.rodando = True
        self._thread = threading.Thread(target=self._executar, daemon=True, name="motor")
        self._thread.start()

    def _executar(self) -> None:
        try:
            self._evento("sistema", f"Criando rede emulada '{self.topo.nome}' no Mininet…")
            self.rede.iniciar()
            self.coletor = Coletor(self.rede, self.plano)
            self.trafego = GerenciadorTrafego(self.rede)
            self.cenarios = GerenciadorCenarios(self.rede, self.trafego)
            self._programar(forcar=True)
            self.coletor.iniciar_sondas()
            self.trafego.iniciar()
            self.t0 = time.time()
            self.pronto = True
            self._evento("sistema", f"Rede no ar: {len(self.topo.switches)} switches OVS, {len(self.topo.hosts)} hosts, "
                         f"{len(self.topo.enlaces_nucleo)} enlaces de núcleo. Aprendendo a linha de base normal…")
        except Exception as exc:  # noqa: BLE001
            self.erro = f"{exc}"
            log.error("Falha ao iniciar a rede: %s\n%s", exc, traceback.format_exc())
            self.rodando = False
            return
        while self.rodando:
            inicio = time.time()
            try:
                with self.lock:
                    self._passo()
            except Exception as exc:  # noqa: BLE001
                log.error("Erro no ciclo: %s\n%s", exc, traceback.format_exc())
                self._evento("erro", f"Erro no ciclo de controle: {exc}")
            time.sleep(max(0.05, 1.0 - (time.time() - inicio)))

    def parar(self) -> None:
        self.rodando = False
        try:
            if self.cenarios:
                self.cenarios.encerrar_todos()
        except Exception:  # noqa: BLE001
            pass
        for comp in (self.trafego, self.coletor):
            try:
                if comp:
                    comp.parar()
            except Exception:  # noqa: BLE001
                pass
        self.rede.parar()

    # ---- ciclo de controle --------------------------------------------------------------
    def _passo(self) -> None:
        a = self.coletor.amostrar()
        self.ultima = a
        self.passo_idx += 1
        t = a.t

        for inc in self.cenarios.tick(t):
            self._evento("cenario", f"Incidente #{inc.id} ({inc.tipo}) terminou sozinho.")

        down = {lid for lid, r in a.enlaces.items() if not r["up"]}
        self.previsoes = {}
        for (lid, d), prev in self.previsores.items():
            y = 0.0 if lid in down else a.enlaces[lid][f"util_{d}"]
            self.previsoes[(lid, d)] = prev.atualizar(self.passo_idx, y)

        if self.passo_idx > 3:
            self.detector.aprender(a, self.cenarios.ha_ativos())
            if self.detector.treinado and not getattr(self, "_avisou_treino", False):
                self._avisou_treino = True
                self._evento("ia", f"Linha de base aprendida ({self.detector.n_base} s de tráfego normal). "
                             f"IsolationForest ativo; limiar de SYN = {self.detector.limiar_syn:.0f}/s.")
            self.detector.avaliar(a, self.previsoes, self.alertas, HORIZONTE_S)
        for al in self.alertas.consumir_novos():
            self._evento("alerta", al.mensagem, severidade=al.severidade, origem=al.origem)
        for al in self.alertas.finalizar_inativos(t):
            self._evento("alerta_fim", f"Alerta encerrado: {al.mensagem}", severidade="ok")

        # ações que exigem aprovação humana (mitigação de ataque)
        for al in self.alertas.ativos.values():
            acao = al.acao_sugerida
            if acao and acao["tipo"] == "bloquear_syn" and al.id not in self._alerta_pendente:
                alvos = [h for h in acao["hosts"] if h not in self.mitigacoes]
                if alvos:
                    pid = next(self._pend_seq)
                    self._alerta_pendente.add(al.id)
                    self.pendentes[pid] = {"id": pid, "t": t, "alerta": al.id, "tipo": "bloquear_syn", "hosts": alvos,
                                           "descricao": f"Bloquear TCP SYN na porta de acesso de {', '.join(alvos)} por {MITIGACAO_S:.0f} s"}
                    self._evento("ia", f"Ação aguardando aprovação humana: bloquear SYN de {', '.join(alvos)}.")
        ids_ativos = {al.id for al in self.alertas.ativos.values()}
        for pid in [pid for pid, p in self.pendentes.items() if p["alerta"] not in ids_ativos]:
            del self.pendentes[pid]
        expiradas = [h for h, fim in self.mitigacoes.items() if t >= fim]
        for h in expiradas:
            del self.mitigacoes[h]
            self._evento("acao", f"Bloqueio de {h} expirou (ação reversível por tempo).")
        if expiradas:
            self._programar()

        if self.passo_idx % 2 == 0:
            ctx = Contexto(
                down=down,
                util={(lid, d): a.enlaces[lid][f"util_{d}"] for lid in a.enlaces for d in ("ab", "ba")},
                p90={k: v[1] for k, v in self.previsoes.items()},
                pares_bps=a.pares_bps,
                degradados={al.alvo for al in self.alertas.ativos.values() if al.tipo == "degradacao"},
                intrusao=any(al.tipo in ("ddos", "varredura") for al in self.alertas.ativos.values()),
                perda={lid: r["perda"] for lid, r in a.enlaces.items()},
            )
            if self.controlador.passo(t, ctx):
                self._programar()
        for ac in list(self.controlador.acoes):
            if ac.id > self._ultima_acao_id:
                self._evento("acao", ac.descricao, tipo_acao=ac.tipo)
                self._ultima_acao_id = ac.id

        # SLA por modo de controle
        s = self.sla[self.controlador.modo]
        s["segundos"] += 1
        violou = False
        for sid, sd in a.sondas.items():
            rtt, perda = sd["rtt_ms"], sd["perda_pct"]
            # Segundo violado = alguma sonda sem resposta agora ou com RTT acima do limite (impacto real ao usuário).
            if not sd["respondeu"] or rtt is None or rtt > self.topo.sla_rtt_ms:
                violou = True
            if rtt is not None:
                s["soma_rtt"] += rtt
                s["n_rtt"] += 1
            s["soma_perda"] += perda
            self.hist_sondas[sid].append({"t": t, "rtt": rtt, "perda": perda})
        s["violacao"] += violou

        for lid, r in a.enlaces.items():
            p_ab, p_ba = self.previsoes[(lid, "ab")], self.previsoes[(lid, "ba")]
            self.hist_enlaces[lid].append({
                "t": t, "util": r["util"], "util_ab": r["util_ab"], "util_ba": r["util_ba"],
                "p50": max(p_ab[0], p_ba[0]), "p90": max(p_ab[1], p_ba[1]), "perda": r["perda"], "up": r["up"],
            })

    def _programar(self, forcar: bool = False) -> None:
        tabelas = self.plano.gerar_tabelas(self.controlador.rotas, self.rede.portas, set(self.mitigacoes))
        for sw, linhas in tabelas.items():
            if forcar or self._tabelas.get(sw) != linhas:
                self.rede.aplicar_tabela(sw, linhas)
                self._tabelas[sw] = linhas

    def _evento(self, tipo: str, texto: str, **extra) -> None:
        self.eventos.append({"t": time.time(), "tipo": tipo, "texto": texto, **extra})

    # ---- comandos (chamados pela API) --------------------------------------------------------
    def _exigir_pronto(self) -> None:
        if not self.pronto:
            raise RuntimeError(self.erro or "A rede ainda está sendo criada.")

    def definir_modo(self, modo: str) -> None:
        self._exigir_pronto()
        with self.lock:
            down = {lid for lid, r in (self.ultima.enlaces.items() if self.ultima else []) if not r["up"]}
            if self.controlador.definir_modo(modo, time.time(), down):
                self._programar()

    def definir_carga(self, carga: float) -> None:
        self._exigir_pronto()
        self.trafego.definir_carga(carga)
        self._evento("sistema", f"Carga de tráfego de fundo ajustada para {100 * self.trafego.carga:.0f}%.")

    def iniciar_cenario(self, tipo: str, alvo: str | None) -> dict:
        self._exigir_pronto()
        with self.lock:
            inc = self.cenarios.iniciar(tipo, alvo)
        self._evento("cenario", f"Incidente #{inc.id} injetado: {inc.descricao}")
        return inc.para_json()

    def encerrar_cenario(self, inc_id: int | None) -> None:
        self._exigir_pronto()
        with self.lock:
            if inc_id is None:
                self.cenarios.encerrar_todos()
                self._evento("cenario", "Todos os incidentes foram encerrados.")
            else:
                inc = self.cenarios.encerrar(inc_id)
                self._evento("cenario", f"Incidente #{inc.id} ({inc.tipo}) encerrado manualmente.")

    def decidir_pendente(self, pid: int, aprovar: bool) -> None:
        self._exigir_pronto()
        with self.lock:
            p = self.pendentes.pop(pid, None)
            if p is None:
                raise ValueError("Ação pendente não encontrada")
            if aprovar:
                fim = time.time() + MITIGACAO_S
                for h in p["hosts"]:
                    self.mitigacoes[h] = fim
                self._programar()
                self._evento("acao", f"Aprovado por humano: SYN de {', '.join(p['hosts'])} descartado na borda por {MITIGACAO_S:.0f} s.",
                             tipo_acao="mitigacao")
            else:
                self._evento("acao", f"Rejeitado por humano: bloqueio de {', '.join(p['hosts'])}.", tipo_acao="mitigacao")

    def zerar_sla(self) -> None:
        with self.lock:
            for s in self.sla.values():
                s.update(segundos=0, violacao=0, soma_rtt=0.0, n_rtt=0, soma_perda=0.0)
        self._evento("sistema", "Comparativo de SLA por modo zerado.")

    def reaprender(self) -> None:
        with self.lock:
            self.detector.reaprender()
            self._avisou_treino = False
        self._evento("ia", "Linha de base descartada: a IA vai reaprender o tráfego normal (60 s sem incidentes).")

    # ---- leitura de estado ----------------------------------------------------------------------
    def estado(self) -> dict:
        with self.lock:
            base = {
                "pronto": self.pronto, "erro": self.erro, "t": time.time(), "uptime_s": time.time() - self.t0,
                "topologia": self.topo.para_json(), "modo": self.controlador.modo, "modos": MODOS,
                "eventos": list(self.eventos)[-60:],
            }
            if not self.pronto or self.ultima is None:
                return base
            a = self.ultima
            enlaces = {}
            for e in self.topo.enlaces_nucleo:
                r = a.enlaces[e.id]
                p50, p90 = (max(self.previsoes[(e.id, "ab")][i], self.previsoes[(e.id, "ba")][i]) for i in (0, 1))
                alertas_e = [al.tipo for al in self.alertas.ativos.values() if al.alvo == e.id]
                enlaces[e.id] = {
                    "up": r["up"], "util": r["util"], "util_ab": r["util_ab"], "util_ba": r["util_ba"],
                    "mbps_ab": r["mbps_ab"], "mbps_ba": r["mbps_ba"], "perda": r["perda"], "drops": r["drops"],
                    "p50": p50, "p90": p90, "alertas": alertas_e,
                }
            hosts = {}
            for h in self.topo.hosts:
                r = a.hosts[h.id]
                hosts[h.id] = {**{k: round(v, 3) for k, v in r.items()}, "mitigado": h.id in self.mitigacoes}
            fluxos = []
            for par, bps in sorted(a.pares_bps.items(), key=lambda kv: -kv[1]):
                if bps < 50_000:
                    continue
                rota = self.controlador.rotas.get(par)
                fluxos.append({"src": par[0], "dst": par[1], "mbps": round(bps / 1e6, 2), "rota": list(rota or []),
                               "enlaces": [lid for lid, _ in self.plano.enlaces_da_rota(rota)],
                               "desviado": rota != self.controlador.rotas_base.get(par)})
            sondas = []
            for sid, sd in a.sondas.items():
                par = (sd["origem"], sd["destino"])
                rota = self.controlador.rotas.get(par)
                ok = sd["respondeu"] and sd["rtt_ms"] is not None and sd["rtt_ms"] <= self.topo.sla_rtt_ms
                sondas.append({"id": sid, **sd, "sla_ok": ok, "rota": list(rota or []),
                               "enlaces": [lid for lid, _ in self.plano.enlaces_da_rota(rota)]})
            sla = {}
            for m, s in self.sla.items():
                sla[m] = {
                    "segundos": s["segundos"],
                    "violacao_pct": (100.0 * s["violacao"] / s["segundos"]) if s["segundos"] else None,
                    "rtt_medio_ms": (s["soma_rtt"] / s["n_rtt"]) if s["n_rtt"] else None,
                    "perda_media_pct": (s["soma_perda"] / (s["segundos"] * max(len(self.topo.sondas), 1))) if s["segundos"] else None,
                }
            maes = [(p.mae_modelo, p.mae_ingenuo, p.cobertura_p90) for p in self.previsores.values() if p.mae_modelo is not None]
            previsao = None
            if maes:
                cob = [c for _, _, c in maes if c is not None]
                previsao = {
                    "horizonte_s": HORIZONTE_S,
                    "mae_holt_pct": 100 * sum(m for m, _, _ in maes) / len(maes),
                    "mae_ingenuo_pct": 100 * sum(n for _, n, _ in maes) / len(maes),
                    "cobertura_p90": (sum(cob) / len(cob)) if cob else None,
                }
            prog = self.detector.progresso_linha_base
            return {
                **base,
                "carga": self.trafego.carga,
                "enlaces": enlaces,
                "hosts": hosts,
                "fluxos": fluxos[:25],
                "fluxos_gerados": self.trafego.resumo(),
                "sondas": sondas,
                "alertas": [al.para_json() for al in sorted(self.alertas.ativos.values(), key=lambda x: x.inicio, reverse=True)],
                "pendentes": list(self.pendentes.values()),
                "mitigacoes": {h: round(fim - time.time()) for h, fim in self.mitigacoes.items()},
                "acoes": [ac.para_json() for ac in list(self.controlador.acoes)[-30:]][::-1],
                "incidentes": [i.para_json() for i in self.cenarios.incidentes][-15:][::-1],
                "avaliacao": avaliar(self.cenarios.incidentes, self.alertas.historico, time.time(), self.t0),
                "sla": sla,
                "previsao": previsao,
                "ia": {"treinado": self.detector.treinado, "linha_base": prog, "limiar_syn": self.detector.limiar_syn,
                       "disjuntor_s": max(0.0, self.controlador.disjuntor_ate - time.time()),
                       "rollbacks": len(self.controlador.rollbacks)},
            }

    def historico_enlace(self, link_id: str) -> list[dict]:
        with self.lock:
            return list(self.hist_enlaces.get(link_id, []))

    def historico_sonda(self, sonda_id: str) -> list[dict]:
        with self.lock:
            return list(self.hist_sondas.get(sonda_id, []))
