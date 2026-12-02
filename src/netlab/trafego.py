"""Tráfego de fundo real com iperf3 (UDP com taxa controlada) entre namespaces Mininet.

A carga segue um "ciclo diário" comprimido (senoide de 3 minutos) multiplicado pelo controle de
carga global do painel, o que gera séries temporais com sazonalidade para os previsores.
"""

from __future__ import annotations

import math
import threading
import time
from dataclasses import dataclass, field
from subprocess import DEVNULL

PERIODO_CICLO_S = 180.0
AMPLITUDE_CICLO = 0.25


@dataclass
class Fluxo:
    nome: str
    src: str
    dst: str
    mbps_base: float
    porta: int
    variavel: bool = True
    mbps_atual: float = 0.0
    procs: list = field(default_factory=list)


def taxa_alvo(mbps_base: float, carga: float, t: float, variavel: bool) -> float:
    fator = 1.0 + AMPLITUDE_CICLO * math.sin(2 * math.pi * t / PERIODO_CICLO_S) if variavel else 1.0
    return max(0.05, mbps_base * carga * fator)


class GerenciadorTrafego:
    def __init__(self, rede) -> None:
        self.rede = rede
        self.topo = rede.topo
        self.carga = 1.0
        self.fluxos: dict[str, Fluxo] = {}
        self._lock = threading.RLock()
        self._proxima_porta = 5201
        self._t0 = time.time()
        self._rodando = False
        self._thread: threading.Thread | None = None

    # ---- controle -----------------------------------------------------------------
    def iniciar(self) -> None:
        for i, d in enumerate(self.topo.demandas):
            self.adicionar(f"base{i}", d.src, d.dst, d.mbps, variavel=True)
        self._rodando = True
        self._thread = threading.Thread(target=self._loop, daemon=True, name="trafego")
        self._thread.start()

    def adicionar(self, nome: str, src: str, dst: str, mbps: float, variavel: bool = False) -> None:
        with self._lock:
            if nome in self.fluxos:
                self.remover(nome)
            f = Fluxo(nome, src, dst, mbps, self._proxima_porta, variavel)
            self._proxima_porta += 1
            self.fluxos[nome] = f
            self._iniciar_fluxo(f, taxa_alvo(mbps, self.carga, time.time() - self._t0, variavel))

    def remover(self, nome: str) -> None:
        with self._lock:
            f = self.fluxos.pop(nome, None)
            if f:
                self._matar(f)

    def definir_carga(self, carga: float) -> None:
        self.carga = min(max(carga, 0.1), 3.0)
        self._ajustar(forcar=True)

    def parar(self) -> None:
        self._rodando = False
        with self._lock:
            for f in list(self.fluxos.values()):
                self._matar(f)
            self.fluxos.clear()

    def resumo(self) -> list[dict]:
        with self._lock:
            return [
                {"nome": f.nome, "src": f.src, "dst": f.dst, "mbps": round(f.mbps_atual, 2), "extra": not f.nome.startswith("base")}
                for f in self.fluxos.values()
            ]

    # ---- interno --------------------------------------------------------------------
    def _loop(self) -> None:
        while self._rodando:
            time.sleep(10)
            self._ajustar()

    def _ajustar(self, forcar: bool = False) -> None:
        t = time.time() - self._t0
        with self._lock:
            for f in list(self.fluxos.values()):
                alvo = taxa_alvo(f.mbps_base, self.carga, t, f.variavel)
                if forcar or abs(alvo - f.mbps_atual) / max(f.mbps_atual, 0.05) > 0.08:
                    self._matar(f)
                    self._iniciar_fluxo(f, alvo)

    def _iniciar_fluxo(self, f: Fluxo, mbps: float) -> None:
        dst = self.rede.host(f.dst)
        src = self.rede.host(f.src)
        servidor = dst.popen(["iperf3", "-s", "-p", str(f.porta)], stdout=DEVNULL, stderr=DEVNULL)
        time.sleep(0.15)
        cliente = src.popen(
            ["iperf3", "-c", self.topo.ip(f.dst), "-p", str(f.porta), "-u", "-b", f"{mbps:.2f}M", "-l", "1200", "-t", "86400"],
            stdout=DEVNULL, stderr=DEVNULL,
        )
        f.procs = [cliente, servidor]
        f.mbps_atual = mbps

    @staticmethod
    def _matar(f: Fluxo) -> None:
        for p in f.procs:
            try:
                p.terminate()
            except Exception:  # noqa: BLE001
                pass
        for p in f.procs:
            try:
                p.wait(timeout=2)
            except Exception:  # noqa: BLE001
                p.kill()
        f.procs = []
