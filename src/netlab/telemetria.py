"""Coleta de telemetria real da rede emulada, sem inspecionar conteúdo de pacotes.

Fontes (as mesmas famílias de sinais de uma rede de verdade, ver relatório §3.2):
- contadores de interface do kernel (`/sys/class/net/<if>/statistics`) -> vazão e pacotes por enlace;
- estatísticas de fila do `tc -s qdisc` -> descartes (congestionamento ou perda física simulada);
- contadores OpenFlow (`ovs-ofctl dump-flows`) -> matriz de tráfego por par e TCP SYN por porta;
- sondas ICMP contínuas entre hosts (`ping -O`) -> RTT e perda fim a fim (SLA).
"""

from __future__ import annotations

import re
import subprocess
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from statistics import median
from subprocess import DEVNULL, PIPE

from netlab.roteamento import COOKIE_MITIGACAO, COOKIE_SYN, Par, PlanoRoteamento

_RE_QDISC = re.compile(r"^qdisc \S+ \S+ dev (\S+)")
_RE_DROP = re.compile(r"dropped (\d+)")
_RE_FLOW_CAMPO = re.compile(r"(cookie|table|n_packets|n_bytes)=(0x[0-9a-f]+|\d+)")
_RE_PING_OK = re.compile(r"icmp_seq=(\d+).*time=([\d.]+) ms")
_RE_PING_PERDA = re.compile(r"no answer yet for icmp_seq=(\d+)")


# ---- parsers puros (testáveis sem root) ------------------------------------------
def parse_tc_drops(texto: str) -> dict[str, int]:
    """Soma os descartes de todos os qdiscs de cada interface."""
    drops: dict[str, int] = {}
    dev = None
    for linha in texto.splitlines():
        m = _RE_QDISC.match(linha)
        if m:
            dev = m.group(1)
            continue
        if dev and "Sent" in linha:
            d = _RE_DROP.search(linha)
            if d:
                drops[dev] = drops.get(dev, 0) + int(d.group(1))
    return drops


def parse_fluxos(texto: str) -> list[dict[str, int]]:
    fluxos = []
    for linha in texto.splitlines():
        if "cookie=" not in linha:
            continue
        campos = {k: int(v, 16) if v.startswith("0x") else int(v) for k, v in _RE_FLOW_CAMPO.findall(linha)}
        campos.setdefault("table", 0)
        if "cookie" in campos:
            fluxos.append(campos)
    return fluxos


def parse_ping(linha: str) -> tuple[int, float | None] | None:
    m = _RE_PING_OK.search(linha)
    if m:
        return int(m.group(1)), float(m.group(2))
    m = _RE_PING_PERDA.search(linha)
    if m:
        return int(m.group(1)), None
    return None


# ---- sondas -----------------------------------------------------------------------
class SondaPing:
    """Ping contínuo (2 por segundo) de um host para outro, lido numa thread própria."""

    def __init__(self, rede, origem: str, destino: str, ip_destino: str) -> None:
        self.id = f"{origem}->{destino}"
        self.origem, self.destino = origem, destino
        self.amostras: deque[tuple[float, float | None]] = deque(maxlen=120)
        self._lock = threading.Lock()
        self._proc = rede.host(origem).popen(
            ["ping", "-n", "-O", "-i", "0.5", "-W", "1", ip_destino],
            stdout=PIPE, stderr=DEVNULL, universal_newlines=True, bufsize=1,
        )
        self._thread = threading.Thread(target=self._ler, daemon=True, name=f"sonda {self.id}")
        self._thread.start()

    def _ler(self) -> None:
        for linha in self._proc.stdout:
            r = parse_ping(linha)
            if r is not None:
                with self._lock:
                    self.amostras.append((time.time(), r[1]))

    def estatisticas(self, agora: float, janela_rtt: float = 4.0, janela_perda: float = 10.0) -> tuple[float | None, float, bool]:
        """(RTT mediano recente, % de perda na janela, respondeu no último ~1,5 s)."""
        with self._lock:
            dados = list(self.amostras)
        rtts = [r for t, r in dados if r is not None and agora - t <= janela_rtt]
        recentes = [r for t, r in dados if agora - t <= janela_perda]
        perda = 100.0 * sum(1 for r in recentes if r is None) / len(recentes) if recentes else 0.0
        respondeu = any(r is not None for t, r in dados if agora - t <= 1.5)
        if not rtts and recentes:
            return None, perda, respondeu
        return (median(rtts) if rtts else None), perda, respondeu

    def parar(self) -> None:
        try:
            self._proc.terminate()
            self._proc.wait(timeout=2)
        except Exception:  # noqa: BLE001
            self._proc.kill()


# ---- amostra ------------------------------------------------------------------------
@dataclass
class Amostra:
    t: float
    dt: float
    enlaces: dict[str, dict] = field(default_factory=dict)
    hosts: dict[str, dict] = field(default_factory=dict)
    pares_bps: dict[Par, float] = field(default_factory=dict)
    pares_pps: dict[Par, float] = field(default_factory=dict)
    sondas: dict[str, dict] = field(default_factory=dict)


def _ler_int(caminho: Path) -> int:
    try:
        return int(caminho.read_text().strip())
    except (OSError, ValueError):
        return 0


class Coletor:
    def __init__(self, rede, plano: PlanoRoteamento) -> None:
        self.rede = rede
        self.topo = rede.topo
        self.plano = plano
        self.sondas: list[SondaPing] = []
        self._anterior: dict[str, int] = {}
        self._t_anterior: float | None = None

    def iniciar_sondas(self) -> None:
        for origem, destino in self.topo.sondas:
            self.sondas.append(SondaPing(self.rede, origem, destino, self.topo.ip(destino)))

    def parar(self) -> None:
        for s in self.sondas:
            s.parar()

    def _delta(self, chave: str, valor: int) -> int:
        anterior = self._anterior.get(chave)
        self._anterior[chave] = valor
        if anterior is None or valor < anterior:
            return 0
        return valor - anterior

    def amostrar(self) -> Amostra:
        agora = time.time()
        dt = (agora - self._t_anterior) if self._t_anterior else 1.0
        dt = max(dt, 0.2)
        self._t_anterior = agora
        primeira = not self._anterior
        a = Amostra(t=agora, dt=dt)

        tc = subprocess.run(["tc", "-s", "qdisc", "show"], capture_output=True, text=True, timeout=5).stdout
        drops = parse_tc_drops(tc)

        # Enlaces de núcleo: direção ab = sai pela interface do lado `a`.
        for e in self.topo.enlaces_nucleo:
            reg = {"up": True}
            for direcao, (no, viz) in (("ab", (e.a, e.b)), ("ba", (e.b, e.a))):
                intf = self.rede.interfaces[(no, viz)]
                base = Path("/sys/class/net") / intf
                tx_b = self._delta(f"{intf}:txb", _ler_int(base / "statistics/tx_bytes"))
                tx_p = self._delta(f"{intf}:txp", _ler_int(base / "statistics/tx_packets"))
                dr = self._delta(f"{intf}:drop", drops.get(intf, 0))
                mbps = tx_b * 8 / dt / 1e6
                reg[f"mbps_{direcao}"] = mbps
                reg[f"util_{direcao}"] = mbps / e.bw_mbps if e.bw_mbps else 0.0
                reg[f"drops_{direcao}"] = dr / dt
                reg[f"perda_{direcao}"] = 100.0 * dr / (tx_p + dr) if (tx_p + dr) > 0 else 0.0
                try:
                    estado = (base / "operstate").read_text().strip()
                except OSError:
                    estado = "down"
                if estado == "down":
                    reg["up"] = False
            reg["util"] = max(reg["util_ab"], reg["util_ba"])
            reg["drops"] = reg["drops_ab"] + reg["drops_ba"]
            reg["perda"] = max(reg["perda_ab"], reg["perda_ba"])
            a.enlaces[e.id] = reg

        # Portas de acesso: rx na interface do switch = tráfego que sai do host.
        for h in self.topo.hosts:
            intf = self.rede.interfaces[(h.switch, h.id)]
            base = Path("/sys/class/net") / intf / "statistics"
            rx_b = self._delta(f"{intf}:rxb", _ler_int(base / "rx_bytes"))
            rx_p = self._delta(f"{intf}:rxp", _ler_int(base / "rx_packets"))
            tx_b = self._delta(f"{intf}:txb", _ler_int(base / "tx_bytes"))
            a.hosts[h.id] = {
                "mbps_out": rx_b * 8 / dt / 1e6,
                "mbps_in": tx_b * 8 / dt / 1e6,
                "pps_out": rx_p / dt,
                "bytes_por_pkt": (rx_b / rx_p) if rx_p else 0.0,
                "syn_s": 0.0,
                "syn_bloqueados_s": 0.0,
            }

        # Contadores OpenFlow: SYN por porta de acesso e bytes por par (no switch de origem).
        hosts = self.topo.host_ids()
        for sw in self.topo.switch_ids():
            for f in parse_fluxos(self.rede.dump_fluxos(sw)):
                c = f["cookie"]
                if f["table"] == 0 and COOKIE_SYN <= c < COOKIE_SYN + len(hosts):
                    a.hosts[hosts[c - COOKIE_SYN]]["syn_s"] += self._delta(f"syn:{c}", f.get("n_packets", 0)) / dt
                elif f["table"] == 0 and COOKIE_MITIGACAO <= c < COOKIE_MITIGACAO + len(hosts):
                    v = self._delta(f"mit:{c}", f.get("n_packets", 0)) / dt
                    a.hosts[hosts[c - COOKIE_MITIGACAO]]["syn_bloqueados_s"] += v
                    a.hosts[hosts[c - COOKIE_MITIGACAO]]["syn_s"] += v
                elif f["table"] == 1 and c in self.plano.par_por_cookie:
                    par = self.plano.par_por_cookie[c]
                    if self.topo.host(par[0]).switch != sw:
                        continue
                    a.pares_bps[par] = self._delta(f"par:{c}:b", f.get("n_bytes", 0)) * 8 / dt
                    a.pares_pps[par] = self._delta(f"par:{c}:p", f.get("n_packets", 0)) / dt

        for s in self.sondas:
            rtt, perda, respondeu = s.estatisticas(agora)
            a.sondas[s.id] = {"origem": s.origem, "destino": s.destino, "rtt_ms": rtt, "perda_pct": perda, "respondeu": respondeu}

        if primeira:  # primeira leitura só estabelece a base dos contadores
            for reg in a.enlaces.values():
                for k in list(reg):
                    if k.startswith(("mbps", "util", "drops", "perda")):
                        reg[k] = 0.0
        return a
