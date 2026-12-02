"""Injeção de incidentes reais na rede emulada, com registro de verdade-terreno.

Como sabemos exatamente quando e onde cada incidente começou, o laboratório mede de forma
objetiva o desempenho da IA (precisão, recall, tempo até detectar), algo impossível numa
rede doméstica real sem rótulos (relatório §14 e §5.3).
"""

from __future__ import annotations

import itertools
import threading
import time
from dataclasses import dataclass, field
from subprocess import DEVNULL

TIPOS = {
    "falha_enlace": "Falha de enlace (fibra rompida)",
    "degradacao": "Degradação gradual (perda física crescente)",
    "congestionamento": "Congestionamento (pico de demanda / flash crowd)",
    "ddos": "DDoS SYN flood distribuído (bots)",
    "varredura": "Varredura de portas (origem única)",
}


@dataclass
class Incidente:
    id: int
    tipo: str
    alvo: str
    elementos: set[str]
    inicio: float
    fim: float | None = None
    descricao: str = ""
    procs: list = field(default_factory=list, repr=False)
    extra: dict = field(default_factory=dict, repr=False)

    def para_json(self) -> dict:
        return {
            "id": self.id, "tipo": self.tipo, "nome": TIPOS[self.tipo], "alvo": self.alvo,
            "elementos": sorted(self.elementos), "inicio": self.inicio, "fim": self.fim,
            "ativo": self.fim is None, "descricao": self.descricao,
        }


class GerenciadorCenarios:
    def __init__(self, rede, trafego) -> None:
        self.rede = rede
        self.trafego = trafego
        self.topo = rede.topo
        self.incidentes: list[Incidente] = []
        self._seq = itertools.count(1)
        self._lock = threading.RLock()

    def ativos(self) -> list[Incidente]:
        return [i for i in self.incidentes if i.fim is None]

    def ha_ativos(self) -> bool:
        return any(i.fim is None for i in self.incidentes)

    # ---- início ------------------------------------------------------------------------
    def iniciar(self, tipo: str, alvo: str | None = None) -> Incidente:
        if tipo not in TIPOS:
            raise ValueError(f"Cenário desconhecido: {tipo}")
        with self._lock:
            agora = time.time()
            inc_id = next(self._seq)
            if tipo in ("falha_enlace", "degradacao"):
                alvo = alvo or self.topo.enlaces_nucleo[0].id
                e = self.topo.enlace(alvo)
                if not e.nucleo:
                    raise ValueError("Escolha um enlace de núcleo (entre switches).")
                if any(i.alvo == alvo and i.tipo in ("falha_enlace", "degradacao") for i in self.ativos()):
                    raise ValueError(f"O enlace {alvo} já tem um incidente ativo.")
                inc = Incidente(inc_id, tipo, alvo, {alvo}, agora)
                if tipo == "falha_enlace":
                    self.rede.definir_estado_enlace(alvo, False)
                    inc.descricao = f"Enlace {self._rotulo(alvo)} desligado (interfaces sem portadora)."
                else:
                    inc.extra = {"perda": 0.0, "atraso": 0.0}
                    inc.descricao = f"Perda no enlace {self._rotulo(alvo)} sobe ~0,1 ponto/s até 6% e o atraso até +20 ms."
            elif tipo == "congestionamento":
                nomes = []
                for k, d in enumerate(self.topo.congestionamento):
                    nome = f"cong{inc_id}_{k}"
                    self.trafego.adicionar(nome, d.src, d.dst, d.mbps, variavel=False)
                    nomes.append(nome)
                inc = Incidente(inc_id, tipo, "núcleo", set(), agora, extra={"fluxos": nomes})
                total = sum(d.mbps for d in self.topo.congestionamento)
                inc.descricao = f"{len(nomes)} fluxos extras ({total:.1f} Mbit/s) a partir de {self.topo.congestionamento[0].src}."
            elif tipo == "ddos":
                alvo = alvo or self.topo.alvo_ddos
                ip = self.topo.ip(alvo)
                bots = self.topo.atacantes()
                inc = Incidente(inc_id, tipo, alvo, set(bots) | {alvo}, agora)
                for b in bots:
                    inc.procs.append(self.rede.host(b).popen(
                        ["hping3", "-S", "-p", "80", "-i", "u1500", ip], stdout=DEVNULL, stderr=DEVNULL))
                inc.descricao = f"{len(bots)} bots enviando ~650 SYN/s cada para {alvo} ({ip}:80)."
            else:  # varredura
                servidores = [h.id for h in self.topo.hosts if h.papel == "servidor"]
                alvo = alvo or servidores[-1]
                bot = self.topo.atacantes()[0]
                inc = Incidente(inc_id, tipo, alvo, {bot, alvo}, agora)
                inc.procs.append(self.rede.host(bot).popen(
                    ["hping3", "-S", "-p", "++1", "-i", "u12000", "-c", "3000", self.topo.ip(alvo)],
                    stdout=DEVNULL, stderr=DEVNULL))
                inc.descricao = f"{bot} varre as portas 1–3000 de {alvo} (~80 sondas/s, ~40 s)."
            self.incidentes.append(inc)
            return inc

    # ---- evolução e fim ------------------------------------------------------------------
    def tick(self, agora: float) -> list[Incidente]:
        encerrados = []
        with self._lock:
            for inc in self.ativos():
                if inc.tipo == "degradacao":
                    dec = agora - inc.inicio
                    perda = min(6.0, 0.1 * dec)
                    atraso = min(20.0, dec / 3.0)
                    if perda - inc.extra["perda"] >= 0.4 or (perda >= 6.0 and inc.extra["perda"] < 6.0):
                        inc.extra.update(perda=perda, atraso=atraso)
                        self.rede.configurar_degradacao(inc.alvo, perda, atraso)
                elif inc.tipo == "varredura" and inc.procs and inc.procs[0].poll() is not None:
                    inc.fim = agora
                    encerrados.append(inc)
        return encerrados

    def encerrar(self, inc_id: int) -> Incidente:
        with self._lock:
            inc = next((i for i in self.incidentes if i.id == inc_id), None)
            if inc is None:
                raise ValueError(f"Incidente {inc_id} não existe")
            if inc.fim is not None:
                return inc
            if inc.tipo == "falha_enlace":
                self.rede.definir_estado_enlace(inc.alvo, True)
            elif inc.tipo == "degradacao":
                self.rede.configurar_degradacao(inc.alvo, 0.0, 0.0)
            elif inc.tipo == "congestionamento":
                for nome in inc.extra.get("fluxos", []):
                    self.trafego.remover(nome)
            for p in inc.procs:
                try:
                    p.terminate()
                    p.wait(timeout=2)
                except Exception:  # noqa: BLE001
                    p.kill()
            inc.fim = time.time()
            return inc

    def encerrar_todos(self) -> None:
        for inc in self.ativos():
            self.encerrar(inc.id)

    def _rotulo(self, link_id: str) -> str:
        e = self.topo.enlace(link_id)
        nomes = {s.id: s.rotulo for s in self.topo.switches}
        return f"{nomes.get(e.a, e.a)}–{nomes.get(e.b, e.b)}"
