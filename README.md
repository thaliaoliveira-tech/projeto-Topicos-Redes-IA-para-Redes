# NetLab-IA — laboratório de redes emuladas com IA e painel web

Rede **emulada de verdade** (Mininet + Open vSwitch + `tc/netem`) rodando no próprio notebook, com
tráfego real (iperf3, ping, hping3), um controlador SDN feito em Python e uma camada de IA que
**observa → prevê → detecta → decide → age → verifica** em malha fechada, tudo visível num painel Flask.

Nasceu da limitação da rede doméstica (um roteador só, sem escala nem como provocar falhas). Aqui
dá para derrubar fibras, saturar enlaces, simular DDoS e degradação óptica, **com verdade-terreno**:
como sabemos quando e onde cada incidente começou, a IA é medida de forma objetiva.

## Instalar e rodar

```bash
cd netlab_ia
./instalar.sh        # apt (Open vSwitch, iperf3, hping3) + Mininet 2.3.1b4 + .venv  (pede senha via pkexec)
./iniciar.sh         # sobe a rede como root (janela de senha do sistema) e o painel
# abra http://127.0.0.1:5000
./iniciar.sh --topologia campus      # outra topologia
```

`Ctrl+C` no terminal (ou `curl -X POST http://127.0.0.1:5000/api/desligar`) encerra a rede e limpa o Mininet.
Testes da lógica (sem root): `.venv/bin/python -m pytest -q`.

## Roteiro de demonstração (≈10 min)

1. Abra o painel e espere o selo **"IA ativa"** (60 s aprendendo o tráfego normal; não injete nada antes).
2. **Falha de enlace:** escolha *SPO–BSB (s4-s7)* → *Injetar*. O enlace fica pontilhado "✕ FALHA", o alerta
   aparece em < 1 s e o controlador registra *auto-healing* desviando os pares. Encerre e veja o *retorno*.
3. **Comparação justa:** clique em *zerar comparativo*. Para cada modo (Estático → Reativo → IA), injete
   *falha s4-s7* + *congestionamento* juntos, espere 40 s, encerre, espere 15 s. Compare a tabela de SLA.
4. **DDoS:** a IA detecta, **se abstém** de otimizar rotas (tráfego fora da distribuição) e pede
   **aprovação humana** para bloquear SYN na borda. Aprove e veja os bots ficarem com borda tracejada amarela.
5. **Degradação gradual** num enlace: a perda sobe 0,1 ponto/s. A IA distingue de congestionamento
   (perda alta com uso baixo) e faz *dreno preventivo* do enlace antes da falha total.
6. Clique num enlace para ver o gráfico **medido vs. previsto (p50 e banda p90 deslocadas +10 s)**, e num host
   para destacar o caminho do tráfego dele.

## Como cada tópico do tema aparece

| Tópico | Onde está | Como funciona |
|---|---|---|
| Detecção de anomalias | `ia/deteccao.py` | IsolationForest treinado na linha de base + regras explicáveis, com persistência para reduzir FP |
| Detecção de intrusão | `ia/deteccao.py` | TCP SYN por porta de acesso contado pelo próprio OpenFlow (sem DPI); várias origens = DDoS, uma = varredura |
| Previsão de congestionamento | `ia/previsao.py` | Holt amortecido, banda p90 **conformal** (dos erros reais), sempre comparado ao baseline ingênuo |
| Manutenção preditiva | `deteccao.py` + `controle.py` | "perda alta com uso baixo" = falha física → dreno preventivo antes do rompimento |
| Roteamento adaptativo | `ia/controle.py` | TE por par origem-destino usando risco p90, matriz de tráfego medida nos contadores OVS |
| Auto-healing | `ia/controle.py` | pares em enlace caído são desviados no próximo ciclo (≤ 2 s) |
| Redes autônomas / AIOps | `motor.py` | malha fechada de 1 s (ETSI ZSM); humano no circuito para ações de segurança |
| Falsos positivos | `ia/avaliacao.py` | precisão, recall, MTTD e FP/h contra a verdade-terreno dos incidentes injetados |
| Segurança de modelos | `controle.py` | escudo: histerese, cooldown, canário (≤ 2 pares/ciclo), verificação pós-ação + rollback, disjuntor, abstenção sob ataque |
| Desafios de dados | painel | a linha de base envelhece (mude a carga e veja os FP do ML subirem → *reaprender*) |

## Arquitetura

```
Navegador ──HTTP──► Flask (app.py) ──► Motor (motor.py, ciclo de 1 s)
                                          ├─ Coletor: /sys/class/net, tc -s qdisc, ovs-ofctl dump-flows, ping -O
                                          ├─ PrevisorHolt por enlace e direção
                                          ├─ DetectorIA + GerenciadorAlertas
                                          ├─ Controlador (estático | reativo | IA + escudo)
                                          ├─ PlanoRoteamento ──► ovs-ofctl replace-flows (OpenFlow 1.3)
                                          ├─ GerenciadorTrafego (iperf3 UDP, ciclo "diário" de 3 min)
                                          └─ GerenciadorCenarios (falha, degradação, congestão, DDoS, varredura)
Mininet: 9 switches OVS (modo secure, sem controlador externo), 14 hosts em namespaces,
         14 enlaces TCLink de 10 Mbit/s com atraso geográfico e fila de 100 pacotes.
```

O motor **é** o controlador SDN: calcula o caminho de cada par de hosts e instala regras proativas
(`table=1, nw_src, nw_dst → output`). A tabela 0 conta SYN por porta de acesso e aplica bloqueios.

## Resultados medidos (28/11/2026, topologia backbone_br, 1 execução)

Mesmo incidente (queda de SPO–BSB + 10 Mbit/s extras de demanda) por ~60 s em cada modo, contadores zerados antes:

| Controlador | SLA violado | Perda média nas sondas |
|---|---:|---:|
| Estático (sem reação) | 67,2% | 45,1% |
| Reativo (estilo OSPF) | 3,3% | 3,4% |
| IA + escudo | 1,6% | 1,7% |

Bateria de 4 incidentes (falha, congestionamento, DDoS, degradação): recall 4/4, precisão 89% (os FP
vieram do IsolationForest), MTTD de 0,1 s (falha) a 16 s (degradação gradual).

Leitura honesta:
- É **uma execução**; a diferença IA × reativo é pequena e precisa de repetições (sementes, ordens de modo
  diferentes) e intervalo de confiança antes de qualquer conclusão.
- A previsão Holt teve **erro maior que o baseline ingênuo** (≈3,7 vs 3,2 pontos percentuais na última execução): com tráfego UDP
  quase constante por degraus, "amanhã igual a hoje" é difícil de bater. A cobertura da banda p90 ficou em ~95%
  (calibrada). O painel mostra isso de propósito, como o relatório recomenda (§6.2).
- A rede é emulada num único computador: as taxas são pequenas (10 Mbit/s) para caber na CPU, e o
  comportamento de fila do `netem` não é idêntico ao de um roteador real.

## Estrutura

```
netlab_ia/
├── iniciar.sh / instalar.sh
├── bin/mnexec                 # binário auxiliar do Mininet (compilado do vendor)
├── vendor/mininet/            # código-fonte do Mininet 2.3.1b4
├── src/netlab/
│   ├── topologias.py          # backbone_br e campus como dados puros
│   ├── rede.py                # Mininet/OVS/tc (root)
│   ├── roteamento.py          # caminhos + tabelas OpenFlow
│   ├── telemetria.py          # coleta e parsers
│   ├── trafego.py  cenarios.py
│   ├── ia/{previsao,deteccao,controle,avaliacao}.py
│   ├── motor.py  app.py
│   └── templates/ static/     # painel (Cytoscape.js + Chart.js locais, funciona offline)
└── tests/test_logica.py       # 15 testes sem root
```

## Próximos passos sugeridos

- Repetir a comparação de modos N vezes e gerar relatório com média e IC (vira resultado de seminário/dissertação).
- Trocar o Holt por GBDT quantílico (já existe no `stableflow_safeops`) e comparar no mesmo protocolo.
- Copiloto LLM que lê eventos e explica incidentes, com o firewall contra prompt injection do StableFlow.
- Containerlab + FRRouting para OSPF/BGP reais e logs de roteador (análise de logs/Drain).
