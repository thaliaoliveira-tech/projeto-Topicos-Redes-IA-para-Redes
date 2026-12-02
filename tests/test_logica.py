"""Testes da lógica pura (sem root): topologia, roteamento, parsers, previsão, detecção, controle e avaliação."""

from __future__ import annotations

import networkx as nx
import pytest

from netlab.cenarios import Incidente
from netlab.ia.avaliacao import avaliar
from netlab.ia.controle import Contexto, Controlador
from netlab.ia.deteccao import DetectorIA, GerenciadorAlertas
from netlab.ia.previsao import PrevisorHolt
from netlab.roteamento import PlanoRoteamento
from netlab.telemetria import Amostra, parse_fluxos, parse_ping, parse_tc_drops
from netlab.topologias import TOPOLOGIAS, carregar


@pytest.fixture(params=sorted(TOPOLOGIAS))
def topo(request):
    return carregar(request.param)


def portas_falsas(topo):
    """Numeração de portas como o Mininet faria: ordem de addLink, começando em 1 por switch."""
    contagem, portas = {}, {}
    for e in topo.todos_enlaces():
        for no, viz in ((e.a, e.b), (e.b, e.a)):
            if no in topo.switch_ids():
                contagem[no] = contagem.get(no, 0) + 1
                portas[(no, viz)] = contagem[no]
    return portas


def amostra_base(topo, t=0.0, util=0.3, syn=0.0):
    a = Amostra(t=t, dt=1.0)
    for e in topo.enlaces_nucleo:
        a.enlaces[e.id] = {"up": True, "util_ab": util, "util_ba": util * 0.5, "util": util, "mbps_ab": util * 10,
                           "mbps_ba": util * 5, "drops": 0.0, "drops_ab": 0.0, "drops_ba": 0.0, "perda": 0.0,
                           "perda_ab": 0.0, "perda_ba": 0.0}
    for h in topo.hosts:
        a.hosts[h.id] = {"mbps_out": 0.5, "mbps_in": 0.5, "pps_out": 50.0, "bytes_por_pkt": 1200.0, "syn_s": syn,
                         "syn_bloqueados_s": 0.0}
    return a


# ---- topologia --------------------------------------------------------------------------------
def test_topologia_consistente(topo):
    ids = topo.switch_ids() + topo.host_ids()
    assert len(ids) == len(set(ids))
    g = nx.Graph([(e.a, e.b) for e in topo.enlaces_nucleo])
    assert nx.is_connected(g) and set(g.nodes) == set(topo.switch_ids())
    assert nx.edge_connectivity(g) >= 2, "toda topologia precisa de caminho alternativo para auto-healing"
    for d in (*topo.demandas, *topo.congestionamento):
        assert d.src in topo.host_ids() and d.dst in topo.host_ids()
    for a, b in topo.sondas:
        assert a in topo.host_ids() and b in topo.host_ids()
    assert len(topo.atacantes()) >= 2
    assert len({topo.ip(h) for h in topo.host_ids()}) == len(topo.hosts)


# ---- roteamento -------------------------------------------------------------------------------
def test_rotas_e_tabelas(topo):
    plano = PlanoRoteamento(topo)
    rotas = plano.rotas_menor_salto()
    assert all(r is not None for r in rotas.values())
    tabelas = plano.gerar_tabelas(rotas, portas_falsas(topo), {"atk1"})
    linhas = [l for ls in tabelas.values() for l in ls]
    assert any("actions=drop" in l for l in linhas), "regra de mitigação do host bloqueado"
    n_entradas_t1 = sum(len(r) for r in rotas.values())
    assert sum(1 for l in linhas if l.startswith("table=1")) == n_entradas_t1
    assert all(l.rsplit("output:", 1)[1].isdigit() for l in linhas if l.startswith("table=1"))


def test_falha_desvia_rota():
    topo = carregar("backbone_br")
    plano = PlanoRoteamento(topo)
    par = ("srv1", "h7")
    assert plano.caminho(par) == ("s4", "s7")
    alternativa = plano.caminho(par, down={"s4-s7"})
    assert alternativa and "s4-s7" not in [lid for lid, _ in plano.enlaces_da_rota(alternativa)]
    assert plano.enlaces_da_rota(("s7", "s4")) == [("s4-s7", "ba")]


# ---- parsers ----------------------------------------------------------------------------------
def test_parsers():
    tc = """qdisc htb 5: dev s1-eth2 root refcnt 2 r2q 10 default 1 direct_packets_stat 0
 Sent 2860815 bytes 1951 pkt (dropped 12, overlimits 30 requeues 0)
qdisc netem 10: dev s1-eth2 parent 5:1 limit 100 delay 3.0ms
 Sent 2860815 bytes 1951 pkt (dropped 3, overlimits 0 requeues 0)
qdisc noqueue 0: dev lo root refcnt 2
 Sent 0 bytes 0 pkt (dropped 0, overlimits 0 requeues 0)"""
    assert parse_tc_drops(tc) == {"s1-eth2": 15, "lo": 0}
    fl = """OFPST_FLOW reply (OF1.3) (xid=0x2):
 cookie=0x10002, duration=4.0s, table=0, n_packets=130, n_bytes=7060, priority=100,tcp,in_port=3,tcp_flags=+syn-ack actions=goto_table:1
 cookie=0x5, duration=4.0s, table=1, n_packets=2053, n_bytes=2916938, priority=100,ip,nw_src=10.0.0.1,nw_dst=10.0.0.2 actions=output:2"""
    f = parse_fluxos(fl)
    assert f[0] == {"cookie": 0x10002, "table": 0, "n_packets": 130, "n_bytes": 7060}
    assert f[1]["cookie"] == 5 and f[1]["table"] == 1 and f[1]["n_bytes"] == 2916938
    assert parse_ping("64 bytes from 10.0.0.9: icmp_seq=7 ttl=64 time=48.2 ms") == (7, 48.2)
    assert parse_ping("no answer yet for icmp_seq=8") == (8, None)
    assert parse_ping("PING 10.0.0.9 (10.0.0.9) 56(84) bytes of data.") is None


# ---- previsão ---------------------------------------------------------------------------------
def test_previsao_tendencia_e_cobertura():
    p = PrevisorHolt(horizonte=10)
    for i in range(80):
        p50, p90 = p.atualizar(i, 0.2 + 0.005 * i)
    assert p50 > 0.2 + 0.005 * 79, "com tendência de alta a previsão deve ficar acima do valor atual"
    assert p90 >= p50
    assert p.mae_modelo is not None and p.mae_modelo < p.mae_ingenuo, "Holt deve vencer a persistência numa rampa"
    assert p.cobertura_p90 is not None


# ---- detecção ---------------------------------------------------------------------------------
def _treinado(topo):
    det = DetectorIA(topo, amostras_linha_base=20)
    for i in range(25):
        det.aprender(amostra_base(topo, t=i, util=0.3 + 0.01 * (i % 5)), incidente_ativo=False)
    assert det.treinado
    return det


def test_detecta_ddos_e_varredura():
    topo = carregar("backbone_br")
    det, al = _treinado(topo), GerenciadorAlertas()
    for t in range(100, 104):
        a = amostra_base(topo, t=t)
        for b in ("atk1", "atk2", "atk3"):
            a.hosts[b]["syn_s"] = 600.0
            a.pares_pps[(b, "srv1")] = 600.0
        det.avaliar(a, {}, al, 10)
    ddos = [x for x in al.ativos.values() if x.tipo == "ddos"]
    assert ddos and ddos[0].dados["destino"] == "srv1" and ddos[0].acao_sugerida["tipo"] == "bloquear_syn"

    det2, al2 = _treinado(topo), GerenciadorAlertas()
    for t in range(100, 104):
        a = amostra_base(topo, t=t)
        a.hosts["atk1"]["syn_s"] = 80.0
        det2.avaliar(a, {}, al2, 10)
    assert [x.tipo for x in al2.ativos.values() if x.tipo in ("ddos", "varredura")] == ["varredura"]


def test_detecta_falha_degradacao_e_previsao():
    topo = carregar("backbone_br")
    det, al = _treinado(topo), GerenciadorAlertas()
    for t in range(200, 205):
        a = amostra_base(topo, t=t)
        a.enlaces["s4-s7"]["up"] = False
        a.enlaces["s1-s2"].update(perda=3.0, util=0.2, drops=5.0)
        det.avaliar(a, {("s4-s5", "ab"): (0.9, 0.99)}, al, 10)
    tipos = {(x.tipo, x.alvo) for x in al.ativos.values()}
    assert ("falha_enlace", "s4-s7") in tipos
    assert ("degradacao", "s1-s2") in tipos
    assert ("previsao_congestionamento", "s4-s5") in tipos


def test_trafego_normal_nao_gera_alerta_de_regra():
    topo = carregar("backbone_br")
    det, al = _treinado(topo), GerenciadorAlertas()
    for t in range(300, 320):
        det.avaliar(amostra_base(topo, t=t, util=0.32), {}, al, 10)
    assert not [x for x in al.historico if x.origem != "ml"]


# ---- controle ---------------------------------------------------------------------------------
def _ctx(topo, down=(), util=0.2, quentes=None, pares=None, **kw):
    u = {(e.id, d): util for e in topo.enlaces_nucleo for d in ("ab", "ba")}
    for k, v in (quentes or {}).items():
        u[k] = v
    return Contexto(down=set(down), util=u, p90=dict(u), pares_bps=pares or {}, **kw)


def test_auto_healing_e_modo_estatico():
    topo = carregar("backbone_br")
    plano = PlanoRoteamento(topo)
    c = Controlador(plano, topo)
    assert c.passo(10.0, _ctx(topo, down={"s4-s7"}))
    assert all(plano.rota_valida(r, {"s4-s7"}) for r in c.rotas.values())
    assert c.acoes[-1].tipo == "auto_healing"
    c.definir_modo("estatico", 11.0, {"s4-s7"})
    assert not c.passo(12.0, _ctx(topo, down={"s4-s7"}))
    assert not plano.rota_valida(c.rotas[("srv1", "h7")], {"s4-s7"}), "estático não reage a falhas"


def test_engenharia_de_trafego_canario_e_rollback():
    topo = carregar("backbone_br")
    plano = PlanoRoteamento(topo)
    c = Controlador(plano, topo)
    pares = {("srv1", "h7"): 4e6, ("srv1", "h9"): 4e6, ("h4", "h7"): 1e6}
    ctx = _ctx(topo, quentes={("s4-s7", "ab"): 0.98}, pares=pares)
    assert c.passo(10.0, ctx)
    acao = c.acoes[-1]
    assert acao.tipo == "engenharia_trafego" and 1 <= len(acao.pares) <= c.k_canario
    movido = acao.pares[0]
    assert "s4-s7" not in [lid for lid, _ in plano.enlaces_da_rota(c.rotas[movido])]
    # depois da ação, os novos enlaces saturam: o escudo deve reverter
    novos = {a: 0.99 for a in plano.enlaces_da_rota(c.rotas[movido])}
    c.passo(17.0, _ctx(topo, quentes={("s4-s7", "ab"): 0.5, **novos}, pares=pares))
    assert any(a.tipo == "rollback" for a in c.acoes)
    assert c.rotas[movido] == c.rotas_base[movido]


def test_histerese_e_abstencao():
    topo = carregar("backbone_br")
    plano = PlanoRoteamento(topo)
    c = Controlador(plano, topo)
    # tudo igualmente carregado: mover não melhora o gargalo -> nenhuma mudança
    assert not c.passo(10.0, _ctx(topo, util=0.9, pares={("srv1", "h7"): 4e6}))
    c2 = Controlador(plano, topo)
    ctx = _ctx(topo, quentes={("s4-s7", "ab"): 0.98}, pares={("srv1", "h7"): 4e6}, intrusao=True)
    assert not c2.passo(10.0, ctx)
    assert c2.acoes[-1].tipo == "abstencao"


# ---- avaliação --------------------------------------------------------------------------------
def test_avaliacao_vp_fp_mttd():
    topo = carregar("backbone_br")
    al = GerenciadorAlertas()
    incs = [Incidente(1, "falha_enlace", "s4-s7", {"s4-s7"}, inicio=100.0, fim=160.0),
            Incidente(2, "ddos", "srv1", {"atk1", "atk2", "atk3", "srv1"}, inicio=200.0)]
    al.sinalizar("falha:s4-s7", "falha_enlace", "s4-s7", 101.5, "critico", "", "regra", {"enlace": "s4-s7"})
    al.sinalizar("intrusao:ddos", "ddos", "atk1,atk2", 204.0, "critico", "", "regra", {"hosts": ["atk1", "atk2"], "destino": "srv1"})
    al.sinalizar("ml:s1-s2", "anomalia", "s1-s2", 50.0, "baixo", "", "ml", {"enlace": "s1-s2"})
    r = avaliar(incs, al.historico, agora=230.0, inicio_sessao=0.0)
    assert r["vp"] == 2 and r["fp"] == 1 and r["detectados"] == 2
    assert r["precisao"] == pytest.approx(2 / 3)
    assert r["mttd_medio_s"] == pytest.approx((1.5 + 4.0) / 2)
    assert topo.enlace("s4-s7").nucleo


def test_retorno_em_lote_respeita_canario_para_pares_com_trafego():
    topo = carregar("backbone_br")
    plano = PlanoRoteamento(topo)
    c = Controlador(plano, topo)
    c.passo(10.0, _ctx(topo, down={"s4-s7"}))
    desviados = [p for p, r in c.rotas.items() if r != c.rotas_base[p]]
    pares = {desviados[0]: 2e6, desviados[1]: 2e6, desviados[2]: 2e6}
    c.passo(40.0, _ctx(topo, pares=pares))  # enlace voltou, cooldown passou
    ainda_fora = [p for p, r in c.rotas.items() if r != c.rotas_base[p]]
    assert len(ainda_fora) == 1 and ainda_fora[0] in pares, "ociosos voltam juntos; com tráfego, no máx. 2 por ciclo"
    assert c.acoes[-1].tipo == "retorno"
