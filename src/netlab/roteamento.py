"""Plano de roteamento SDN proativo: caminhos por par de hosts -> tabelas OpenFlow 1.3.

O próprio motor faz o papel do controlador SDN: calcula o caminho de cada par (origem, destino)
e instala regras `ovs-ofctl` em cada switch. Pipeline por switch:

- tabela 0: contadores de TCP SYN por porta de acesso (sinal para detecção de intrusão) e
  regras de mitigação (descartar SYN de um host bloqueado); depois segue para a tabela 1.
- tabela 1: encaminhamento por par `nw_src,nw_dst -> output:porta`, com `cookie` igual ao
  índice do par, o que permite medir a matriz de tráfego pelos contadores do próprio switch.
"""

from __future__ import annotations

from typing import Callable

import networkx as nx

from netlab.topologias import Topologia

Par = tuple[str, str]
Rota = tuple[str, ...]
CustoAresta = Callable[[str, str], float]

COOKIE_SYN = 0x10000
COOKIE_MITIGACAO = 0x20000


class PlanoRoteamento:
    def __init__(self, topo: Topologia) -> None:
        self.topo = topo
        hosts = topo.host_ids()
        self.pares: list[Par] = [(s, d) for s in hosts for d in hosts if s != d]
        self.cookie: dict[Par, int] = {par: i + 1 for i, par in enumerate(self.pares)}
        self.par_por_cookie: dict[int, Par] = {c: p for p, c in self.cookie.items()}
        self.indice_host: dict[str, int] = {h: i for i, h in enumerate(hosts)}
        self.grafo = nx.Graph()
        self.grafo.add_nodes_from(topo.switch_ids())
        for e in topo.enlaces_nucleo:
            self.grafo.add_edge(e.a, e.b, id=e.id, delay=e.delay_ms or 1.0, bw=e.bw_mbps or 1000.0)

    # ---- caminhos -------------------------------------------------------------
    def caminho(self, par: Par, custo: CustoAresta | None = None, down: set[str] | frozenset[str] = frozenset()) -> Rota | None:
        src_sw = self.topo.host(par[0]).switch
        dst_sw = self.topo.host(par[1]).switch
        if src_sw == dst_sw:
            return (src_sw,)
        g = self.grafo
        visao = nx.subgraph_view(g, filter_edge=lambda u, v: g[u][v]["id"] not in down)
        if custo is None:
            peso = None
        else:
            def peso(u: str, v: str, _d: dict) -> float:  # noqa: ANN001
                return custo(u, v)
        try:
            return tuple(nx.shortest_path(visao, src_sw, dst_sw, weight=peso))
        except (nx.NetworkXNoPath, nx.NodeNotFound):
            return None

    def rotas_menor_salto(self, down: set[str] | frozenset[str] = frozenset()) -> dict[Par, Rota | None]:
        return {par: self.caminho(par, None, down) for par in self.pares}

    def enlaces_da_rota(self, rota: Rota | None) -> list[tuple[str, str]]:
        """Lista (link_id, direção) percorridos; direção 'ab' quando vai de enlace.a para enlace.b."""
        if not rota:
            return []
        saida = []
        for u, v in zip(rota, rota[1:]):
            e = self.topo.enlace_entre(u, v)
            if e is None:
                raise ValueError(f"Não há enlace entre {u} e {v}")
            saida.append((e.id, "ab" if e.a == u else "ba"))
        return saida

    def rota_valida(self, rota: Rota | None, down: set[str] | frozenset[str]) -> bool:
        if rota is None:
            return False
        return all(lid not in down for lid, _ in self.enlaces_da_rota(rota))

    # ---- tabelas OpenFlow -----------------------------------------------------
    def gerar_tabelas(
        self,
        rotas: dict[Par, Rota | None],
        portas: dict[tuple[str, str], int],
        mitigados: set[str] | frozenset[str] = frozenset(),
    ) -> dict[str, list[str]]:
        tabelas: dict[str, list[str]] = {sw: [] for sw in self.topo.switch_ids()}
        for h in self.topo.hosts:
            idx = self.indice_host[h.id]
            porta = portas[(h.switch, h.id)]
            if h.id in mitigados:
                tabelas[h.switch].append(
                    f"table=0,priority=200,cookie={COOKIE_MITIGACAO + idx:#x},in_port={porta},tcp,tcp_flags=+syn-ack,actions=drop"
                )
            tabelas[h.switch].append(
                f"table=0,priority=100,cookie={COOKIE_SYN + idx:#x},in_port={porta},tcp,tcp_flags=+syn-ack,actions=goto_table:1"
            )
        for sw in tabelas:
            tabelas[sw].append("table=0,priority=0,actions=goto_table:1")

        for par, rota in rotas.items():
            if not rota:
                continue
            ip_s, ip_d = self.topo.ip(par[0]), self.topo.ip(par[1])
            cookie = self.cookie[par]
            for i, sw in enumerate(rota):
                proximo = rota[i + 1] if i + 1 < len(rota) else par[1]
                porta = portas[(sw, proximo)]
                tabelas[sw].append(
                    f"table=1,priority=100,cookie={cookie:#x},ip,nw_src={ip_s},nw_dst={ip_d},actions=output:{porta}"
                )
        return {sw: sorted(linhas) for sw, linhas in tabelas.items()}
