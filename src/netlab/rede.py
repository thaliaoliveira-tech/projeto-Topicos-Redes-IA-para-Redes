"""Rede emulada real: Mininet (namespaces Linux) + Open vSwitch + tc/netem.

Tudo aqui exige root. Cada host é um namespace de rede com pilha TCP/IP real; cada switch é uma
bridge OVS em modo `secure` (sem controlador externo: o motor instala as regras OpenFlow).
"""

from __future__ import annotations

import os
import subprocess
import tempfile
import threading
from pathlib import Path

from netlab.topologias import Topologia

OFCTL = ["ovs-ofctl", "-O", "OpenFlow13"]


class RedeMininet:
    def __init__(self, topo: Topologia) -> None:
        self.topo = topo
        self.net = None
        self.lock = threading.RLock()
        self.portas: dict[tuple[str, str], int] = {}
        self.interfaces: dict[tuple[str, str], str] = {}
        self._links: dict[str, object] = {}
        self._tc_params: dict[str, dict] = {}

    # ---- ciclo de vida --------------------------------------------------------
    def iniciar(self) -> None:
        if os.geteuid() != 0:
            raise PermissionError("O Mininet precisa de root. Use ./iniciar.sh (pede a senha pelo pkexec).")
        from mininet.clean import cleanup
        from mininet.link import Link, TCLink
        from mininet.log import setLogLevel
        from mininet.net import Mininet
        from mininet.node import OVSSwitch

        setLogLevel("error")
        cleanup()
        net = Mininet(switch=OVSSwitch, link=TCLink, controller=None, autoSetMacs=True, build=False, waitConnected=False)
        for s in self.topo.switches:
            net.addSwitch(s.id, failMode="secure", protocols="OpenFlow13")
        for h in self.topo.hosts:
            net.addHost(h.id, ip=f"{self.topo.ip(h.id)}/24")
        for e in self.topo.enlaces_nucleo:
            params = self._params_tc(e.bw_mbps, e.delay_ms, 0.0)
            self._tc_params[e.id] = params
            self._links[e.id] = net.addLink(e.a, e.b, cls=TCLink, **params)
        for e in self.topo.enlaces_acesso():
            self._links[e.id] = net.addLink(e.a, e.b, cls=Link)
        net.build()
        net.start()
        for h in net.hosts:
            h.cmd("sysctl -qw net.ipv6.conf.all.disable_ipv6=1 net.ipv6.conf.default.disable_ipv6=1")
        net.staticArp()
        self.net = net
        for link in net.links:
            i1, i2 = link.intf1, link.intf2
            for intf, viz in ((i1, i2.node.name), (i2, i1.node.name)):
                node = intf.node
                self.interfaces[(node.name, viz)] = intf.name
                if node.name in self.topo.switch_ids():
                    self.portas[(node.name, viz)] = node.ports[intf]

    def parar(self) -> None:
        with self.lock:
            if self.net is not None:
                try:
                    self.net.stop()
                finally:
                    self.net = None
            from mininet.clean import cleanup
            cleanup()

    # ---- acesso ---------------------------------------------------------------
    def host(self, host_id: str):
        return self.net.get(host_id)

    def _params_tc(self, bw: float | None, delay_ms: float | None, perda_pct: float) -> dict:
        params: dict = {"max_queue_size": self.topo.fila_pacotes}
        if bw:
            params["bw"] = bw
        if delay_ms:
            params["delay"] = f"{delay_ms:g}ms"
        if perda_pct > 0:
            params["loss"] = round(perda_pct, 2)
        return params

    # ---- OpenFlow ---------------------------------------------------------------
    def aplicar_tabela(self, switch: str, linhas: list[str]) -> None:
        with tempfile.NamedTemporaryFile("w", suffix=".flows", delete=False) as f:
            f.write("\n".join(linhas) + "\n")
            caminho = f.name
        try:
            r = subprocess.run([*OFCTL, "replace-flows", switch, caminho], capture_output=True, text=True, timeout=10)
            if r.returncode != 0:
                raise RuntimeError(f"replace-flows {switch}: {r.stderr.strip()}")
        finally:
            Path(caminho).unlink(missing_ok=True)

    @staticmethod
    def dump_fluxos(switch: str) -> str:
        r = subprocess.run([*OFCTL, "--no-names", "dump-flows", switch], capture_output=True, text=True, timeout=5)
        return r.stdout

    # ---- falhas e degradação ----------------------------------------------------
    def definir_estado_enlace(self, link_id: str, ativo: bool) -> None:
        e = self.topo.enlace(link_id)
        with self.lock:
            self.net.configLinkStatus(e.a, e.b, "up" if ativo else "down")
            if ativo and e.nucleo:
                # Ao religar a interface, o qdisc pode ser recriado vazio: reaplica bw/atraso/perda.
                self._reaplicar_tc(link_id)

    def configurar_degradacao(self, link_id: str, perda_pct: float, atraso_extra_ms: float) -> None:
        e = self.topo.enlace(link_id)
        params = self._params_tc(e.bw_mbps, (e.delay_ms or 0.0) + atraso_extra_ms, perda_pct)
        self._tc_params[link_id] = params
        self._reaplicar_tc(link_id)

    def _reaplicar_tc(self, link_id: str) -> None:
        link = self._links[link_id]
        params = self._tc_params.get(link_id, {})
        with self.lock:
            link.intf1.config(**params)
            link.intf2.config(**params)
