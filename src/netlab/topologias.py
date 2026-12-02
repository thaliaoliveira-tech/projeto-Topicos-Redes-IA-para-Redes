"""Topologias de laboratório descritas como dados puros (sem dependência do Mininet).

Cada topologia define switches (PoPs), hosts com papéis (cliente, servidor, atacante),
enlaces de núcleo com capacidade/atraso, a matriz de demanda de tráfego de fundo,
as sondas de latência (SLA) e os fluxos usados no cenário de congestionamento.
"""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class Switch:
    id: str
    rotulo: str
    x: float
    y: float


@dataclass(frozen=True)
class Host:
    id: str
    rotulo: str
    switch: str
    papel: str  # "cliente" | "servidor" | "atacante"
    dx: float = 0.0
    dy: float = 45.0


@dataclass(frozen=True)
class Enlace:
    id: str
    a: str
    b: str
    bw_mbps: float | None
    delay_ms: float | None
    nucleo: bool = True


@dataclass(frozen=True)
class Demanda:
    src: str
    dst: str
    mbps: float


@dataclass(frozen=True)
class Topologia:
    nome: str
    descricao: str
    switches: tuple[Switch, ...]
    hosts: tuple[Host, ...]
    enlaces_nucleo: tuple[Enlace, ...]
    demandas: tuple[Demanda, ...]
    sondas: tuple[tuple[str, str], ...]
    congestionamento: tuple[Demanda, ...]
    alvo_ddos: str
    sla_rtt_ms: float = 120.0
    sla_perda_pct: float = 2.0
    fila_pacotes: int = 100
    escala_x: float = 1.0
    _cache: dict = field(default_factory=dict, compare=False, hash=False, repr=False)

    # ---- consultas derivadas -------------------------------------------------
    def ip(self, host_id: str) -> str:
        for i, h in enumerate(self.hosts, start=1):
            if h.id == host_id:
                return f"10.0.0.{i}"
        raise KeyError(host_id)

    def host(self, host_id: str) -> Host:
        for h in self.hosts:
            if h.id == host_id:
                return h
        raise KeyError(host_id)

    def switch_ids(self) -> list[str]:
        return [s.id for s in self.switches]

    def host_ids(self) -> list[str]:
        return [h.id for h in self.hosts]

    def atacantes(self) -> list[str]:
        return [h.id for h in self.hosts if h.papel == "atacante"]

    def enlaces_acesso(self) -> list[Enlace]:
        return [Enlace(id=f"{h.id}-{h.switch}", a=h.id, b=h.switch, bw_mbps=None, delay_ms=None, nucleo=False) for h in self.hosts]

    def todos_enlaces(self) -> list[Enlace]:
        return list(self.enlaces_nucleo) + self.enlaces_acesso()

    def enlace(self, link_id: str) -> Enlace:
        for e in self.todos_enlaces():
            if e.id == link_id:
                return e
        raise KeyError(link_id)

    def enlace_entre(self, u: str, v: str) -> Enlace | None:
        for e in self.enlaces_nucleo:
            if {e.a, e.b} == {u, v}:
                return e
        return None

    def para_json(self) -> dict:
        nos = [{"id": s.id, "rotulo": s.rotulo, "tipo": "switch", "papel": "switch", "x": s.x * self.escala_x, "y": s.y} for s in self.switches]
        pos = {s.id: (s.x * self.escala_x, s.y) for s in self.switches}
        for h in self.hosts:
            sx, sy = pos[h.switch]
            nos.append({
                "id": h.id, "rotulo": h.rotulo, "tipo": "host", "papel": h.papel,
                "x": sx + h.dx, "y": sy + h.dy, "ip": self.ip(h.id), "switch": h.switch,
            })
        enlaces = [
            {"id": e.id, "a": e.a, "b": e.b, "bw_mbps": e.bw_mbps, "delay_ms": e.delay_ms, "nucleo": e.nucleo}
            for e in self.todos_enlaces()
        ]
        return {
            "nome": self.nome, "descricao": self.descricao, "nos": nos, "enlaces": enlaces,
            "sla_rtt_ms": self.sla_rtt_ms, "sla_perda_pct": self.sla_perda_pct,
        }


def _backbone_br() -> Topologia:
    sw = (
        Switch("s1", "POA", 300, 900), Switch("s2", "FLN", 420, 800), Switch("s3", "CWB", 300, 700),
        Switch("s4", "SPO", 470, 600), Switch("s5", "RJO", 640, 620), Switch("s6", "BHZ", 640, 470),
        Switch("s7", "BSB", 470, 380), Switch("s8", "SSA", 800, 330), Switch("s9", "REC", 900, 170),
    )
    hosts = (
        Host("h1", "Cliente POA", "s1", "cliente", -60, 40), Host("h2", "Cliente FLN", "s2", "cliente", 60, 40),
        Host("h3", "Cliente CWB", "s3", "cliente", -70, 0), Host("h4", "Cliente SPO", "s4", "cliente", -70, 30),
        Host("h5", "Cliente RJO", "s5", "cliente", 70, 40), Host("h6", "Cliente BHZ", "s6", "cliente", 75, 0),
        Host("h7", "Cliente BSB", "s7", "cliente", -70, -20), Host("h8", "Cliente SSA", "s8", "cliente", 75, 30),
        Host("h9", "Cliente REC", "s9", "cliente", 70, -20),
        Host("srv1", "Servidor Vídeo SPO", "s4", "servidor", 0, 75), Host("srv2", "Servidor Web RJO", "s5", "servidor", 0, 80),
        Host("atk1", "Bot REC", "s9", "atacante", -60, -45), Host("atk2", "Bot POA", "s1", "atacante", 60, 45),
        Host("atk3", "Bot BSB", "s7", "atacante", -40, -60),
    )
    e = Enlace
    nucleo = (
        e("s1-s2", "s1", "s2", 10, 3), e("s1-s3", "s1", "s3", 10, 4), e("s2-s3", "s2", "s3", 10, 2),
        e("s2-s4", "s2", "s4", 10, 4), e("s3-s4", "s3", "s4", 10, 3), e("s4-s5", "s4", "s5", 10, 3),
        e("s4-s6", "s4", "s6", 10, 4), e("s5-s6", "s5", "s6", 10, 3), e("s4-s7", "s4", "s7", 10, 7),
        e("s6-s7", "s6", "s7", 10, 5), e("s5-s8", "s5", "s8", 10, 9), e("s7-s8", "s7", "s8", 10, 8),
        e("s8-s9", "s8", "s9", 10, 5), e("s7-s9", "s7", "s9", 10, 11),
    )
    d = Demanda
    demandas = (
        d("srv1", "h1", 1.5), d("srv1", "h3", 1.5), d("srv1", "h7", 2.0), d("srv1", "h9", 1.5),
        d("srv2", "h5", 1.0), d("srv2", "h6", 1.5), d("srv2", "h8", 2.0), d("h2", "srv2", 1.0),
    )
    sondas = (("h1", "h9"), ("h2", "h7"), ("h3", "h8"), ("h4", "h9"), ("h6", "h1"), ("h7", "h5"))
    congest = (d("srv1", "h7", 3.5), d("srv1", "h9", 3.5), d("srv1", "h8", 3.0))
    return Topologia(
        nome="backbone_br",
        descricao="Backbone nacional fictício com 9 PoPs, 14 enlaces de 10 Mbit/s, 2 servidores e 3 bots",
        switches=sw, hosts=hosts, enlaces_nucleo=nucleo, demandas=demandas, sondas=sondas,
        congestionamento=congest, alvo_ddos="srv1", escala_x=1.5,
    )


def _campus() -> Topologia:
    sw = (
        Switch("s1", "Núcleo A", 380, 300), Switch("s2", "Núcleo B", 620, 300), Switch("s3", "Datacenter", 500, 130),
        Switch("s4", "Bloco 1", 200, 520), Switch("s5", "Bloco 2", 400, 560), Switch("s6", "Bloco 3", 600, 560),
        Switch("s7", "Bloco 4", 800, 520),
    )
    hosts = (
        Host("h1", "Lab 1", "s4", "cliente", -45, 60), Host("h2", "Lab 2", "s4", "cliente", 45, 60),
        Host("h3", "Biblioteca", "s5", "cliente", -40, 65), Host("h4", "Secretaria", "s5", "cliente", 40, 65),
        Host("h5", "Sala 301", "s6", "cliente", -40, 65), Host("h6", "Sala 302", "s6", "cliente", 40, 65),
        Host("h7", "Wi-Fi Pátio", "s7", "cliente", -45, 60), Host("h8", "Auditório", "s7", "cliente", 45, 60),
        Host("srv1", "Servidor Moodle", "s3", "servidor", -60, -45), Host("srv2", "Servidor Arquivos", "s3", "servidor", 60, -45),
        Host("atk1", "PC infectado Lab", "s4", "atacante", -80, 0), Host("atk2", "Notebook visitante", "s7", "atacante", 80, 0),
    )
    e = Enlace
    nucleo = (
        e("s1-s2", "s1", "s2", 10, 1), e("s1-s3", "s1", "s3", 10, 1), e("s2-s3", "s2", "s3", 10, 1),
        e("s1-s4", "s1", "s4", 10, 1), e("s2-s4", "s2", "s4", 10, 1), e("s1-s5", "s1", "s5", 10, 1),
        e("s2-s5", "s2", "s5", 10, 1), e("s1-s6", "s1", "s6", 10, 1), e("s2-s6", "s2", "s6", 10, 1),
        e("s1-s7", "s1", "s7", 10, 1), e("s2-s7", "s2", "s7", 10, 1),
    )
    d = Demanda
    demandas = (
        d("srv1", "h1", 1.5), d("srv1", "h3", 1.5), d("srv1", "h5", 1.5), d("srv1", "h7", 2.0),
        d("srv2", "h2", 1.5), d("srv2", "h4", 1.5), d("srv2", "h8", 1.5),
    )
    sondas = (("h1", "srv1"), ("h3", "srv2"), ("h5", "srv1"), ("h8", "srv1"), ("h2", "h7"))
    congest = (d("srv1", "h2", 4.0), d("srv1", "h4", 4.0), d("srv1", "h6", 3.5))
    return Topologia(
        nome="campus",
        descricao="Campus universitário com núcleo redundante, datacenter e 4 blocos (enlaces de 10 Mbit/s)",
        switches=sw, hosts=hosts, enlaces_nucleo=nucleo, demandas=demandas, sondas=sondas,
        congestionamento=congest, alvo_ddos="srv1", sla_rtt_ms=60.0,
    )


TOPOLOGIAS = {"backbone_br": _backbone_br, "campus": _campus}


def carregar(nome: str) -> Topologia:
    try:
        return TOPOLOGIAS[nome]()
    except KeyError as exc:
        raise ValueError(f"Topologia desconhecida: {nome}. Opções: {', '.join(TOPOLOGIAS)}") from exc
