# PLANO-V6: receita executável dos datasets emulados Wi-Fi (D2-wifi, D3-wifi, NetSecBed-wifi)

10/12/2026. Plano de trabalho. **Nada foi executado.** Nenhum arquivo do repositório foi alterado (este é o único arquivo novo), nenhuma captura foi lançada, nada foi parado nas VMs, nada foi para o Drive e nada foi commitado. As VMs foram só lidas por `ssh -o BatchMode=yes`. A única computação feita foi uma medição curta de RTT de handshake em pcaps que já estavam na Linode (seção 9.1).

Entradas: memórias do projeto (d2-wifi-emulacao, d2-wifi-v5, d2-wifi-churn-calibracao, d2-wifi-pad-dos-fix, analise-d2-wifi-resultado, regen-d3-netsecbed-wifi, linode-congelamentos-v5, reuniao-0712-decisoes, run6-recoleta-zenoh-fisico, feedback-vps-compartilhada, panorama-datasets-wifi), o código local (`d2-emulation/wifi/`, `d2-emulation/images/attacker/orchestrator_emu.py`, `d2-emulation/gen_campaign_emu.sh`, `processing/`), `docs/problemas-v5/RELATORIO.md`, `docs/analise-d2-wifi-v5/QUALIDADE-v5.md`, `paper/validacao-scientisttwo-2026-12-10/VALIDACAO.md` (V03, V04, V05, V06, V20, V21, V23, V25, V91) e os scripts e logs nas VMs.

Pré-condição de gestão: a reunião de 07/12 congelou a v5 e disse que a v6 só sai depois do relatório de problemas. O relatório existe (`docs/problemas-v5/RELATORIO.md`). Este plano não dispensa o aval do Silvio/Douglas para lançar.

---

## 0. Resumo e pontos de decisão

**O que é a v6.** Para cada um dos três datasets emulados, uma rodada nova e completa, capturada fora da Linode, com todas as correções da v2 à v5 já embutidas na campanha (sem recapturas emendadas depois) e com as correções novas dos itens 1 a 7. As únicas emendas que continuam são as **passagens de inundação pré-declaradas** (janelas que o meio emulado não comporta), feitas na mesma rodada, com a mesma configuração para as classes que se comparam entre si.

**Pontos de decisão (a resolver antes da Fase 0):**

| # | Decisão | Opções | Recomendação |
|---|---|---|---|
| D1 | Hosts de captura | S1: só Vultr (~45 h de captura). S2: Vultr + OVH com hwsim instalado (~28–30 h) | S2, com protocolo inteiro por host (D2 e D3 do mesmo protocolo no mesmo host) e uma fatia de controle cruzado |
| D2 | Modelo de atraso do DoS do Zenoh (item 2) | A: meio desligado e atraso comum, sem dependência da carga. B: meio desligado e uma curva carga→atraso com jitter. C: broker cabeado (como no D1) com o meio ligado | Pilotar C e B. Ficar com C se passar nos critérios. Senão, B. A fica como reserva conservadora |
| D3 | Topologia do broker | manter estação Wi-Fi (v5) × cabear o broker no AP (como o Pi no D1) | Decidir pelo piloto P6. Afeta o DoS, o Scan do D3 e talvez a contenção no DiscoveryFlood |
| D4 | Ataques Zenoh do NetSecBed (item 6) | (i) manter os 6 binários UDP crus na v6, que têm par físico, e corrigir o texto (V03). (ii) fazer versões com sessão real **e** recoletar o físico (placas). (iii) fazer versões com sessão real só no emulado | (i) na v6. (ii) como trilha separada "NetSecBed-v2", se o grupo quiser defender "fala o protocolo" no artigo |
| D5 | Alvo independente da avaliação (item 7) | D1-r2 cego (já existe) × nova coleta física D1-r3 (placas, ~3 dias) | D1-r2 cego como alvo principal. D1-r3 só se o revisor exigir |
| D6 | D1 Zenoh (item 3) | só relimpar (551 → ~827 Scan) × reprocessar rótulos com o `label_flows.py` atual | Só relimpar. Gerar o diff do reprocessamento como relatório, sem adotar |
| D7 | Uso das VMs pelo ScientistTwo (Vultr com contêiner `d2/xai` rodando agora; Linode e OVH também na fila) | parar a fila durante as capturas × capturar em paralelo | Nenhuma análise no host de captura durante a captura. Análise pode ir para a Linode, onde o congelamento não importa |
| D8 | Disco da Vultr (221 GB livres; v6 inteira ≈ 105 GB brutos + cópias) | apagar `runs/d3-xrce` (21 GB) e `runs/ns-xrce` (4,3 GB) × manter | Manter e apagar só os `.v.pcap` intermediários da v6 depois do padding. Apagar dados antigos só com OK do Douglas |

**Tempo total estimado (relógio).** Fase 0, código: ~1 dia de trabalho. Fases 1–3, provisionamento, pilotos e congelamento: ~8–10 h. Fase 4, captura: ~28–30 h em S2 ou ~45 h em S1. Fases 5–6, montagem, conferência e análise: ~8–10 h. **Total: ~3,5 dias em S2 ou ~4,3 dias em S1**, sem contar a trilha física opcional (NetSecBed-v2 ≈ +2 dias; D1-r3 ≈ +3,5 dias).

---

## 1. (a) Árvore de proveniência: como cada parte foi produzida

Convenções. "Linode" = `ssh linode-d2` (AMD EPYC 7713, 6 vCPU, 16 GB, kernel 6.8.0-149; **congela 100–500 ms**). "Vultr" = `root@<vultr-host>`, acessada a partir da Linode (6 vCPU Intel Broadwell, hipervisor reportado "Microsoft", 15 GB, kernel 6.8.0-151, hwsim presente). Caminho do repositório nas VMs: `/root/testbed-d2wifi` (sem git). Todas as capturas são `topo_wifi.py` (Mininet-WiFi 2.7 + Containernet + mac80211_hwsim + wmediumd, 802.11g canal 1) chamado por `run_wifi.sh`. A extração é `d2-emulation/process_emu.sh` (reescala para o tempo virtual → `pad_frames.py` com `PAD_FRAMES=1` → nfstream `extract_features.py` → `label_flows.py`, no contêiner `d2/processing`).

### 1.1 D2-wifi v5, XRCE-DDS (a parte "v5" só muda o Fuzzing)

| Peça | Classes que vêm dela | Host | Data (UTC) | Como foi produzida |
|---|---|---|---|---|
| Captura principal **v3** | Benign, DoS-Heavy, DoS-Light, MitM, RoguePublisher, Recon e o fundo de todas | **Linode** | 03/12 11:06→17:16 (lotes 1–2, 6 fatias por lote) | `/root/d2wifi_v3_run.sh` → `set -a; . /root/runs/d2-wifi-v3.env` (`DF_DOWNLINK=2700,500,15`, `BROKER_IP2_OCT=110`, `BROKER_MACHINE_ID=fd3a44…21df`, `BROKER_MIN_PID=1000`) → `SLICES_PARALLEL=6 d2_wifi_full.sh 36 12 /root/runs/d2-wifi-v3`. Padrões: `ZENOH_UDP=0 DHCP=1 WIFI_RTT_MS=0.33 BASE_CAMPAIGN_DIR=configs/frozen` (campanha `campanha-xrce-36h-classic.yaml`, sha256 `8a6c6c9d…5222`). Imagens: `d2/attacker:latest` a473fc85 (01/12), `d2/node_xrce` d604094d (03/12, `g_session_alive` em `mirror_xrce.c`), `d2/broker_xrce_wifi`. wmediumd padrão (buffer netlink de 32 KB). MANIFEST em `/root/runs/d2-wifi-v3/MANIFEST.json` |
| Padding e rerrotulagem do MitM | todas | Linode | 03–04/12 | `v3_pad_reprocess.sh` (`process_emu.sh` com `PAD_FRAMES=1 DATA_SUB=data-pad`) → `relabel_mitm.py --attacker 10.0.0.102` (0 rerrotulados) |
| Scan **scanfix3-xrce** | Scan (9 janelas) | Linode | 04/12, depois da v3 | `v3_recapturas.sh` → `v3_scan_recapture.sh xrce 2350 9` (1 BSS, imagem `d2/attacker:scanrate`, `nmap --min-rate 2350`) → `splice_windows.py --tipo port_scan` |
| DiscoveryFlood com cauda | DiscoveryFlood (60 janelas) e o Benign dentro delas | **Vultr** | 04/12 18:35→20:05 | `recap.sh xrce 36/24 dftailV36/dftailV24 d2/attacker:dftail <fatia>` (variante B: cauda no mesmo socket), com o env da v3. Montagem `v4_finalize.sh` na Linode (`concat_recap.py`, `splice-df-xrce.json`) |
| Fuzzing **fzbigV** (v5) | Fuzzing (12 janelas) e o Benign dentro delas | **Vultr** | 07/12 17:26→17:51 | `/root/runs/d2-wifi-v5/recap_v5.sh`: `WMEDIUMD_BIN=/opt/wmediumd-bigbuf/wmediumd` (sem `WMD_NL_RCVBUF`, logo **8 MB**, o padrão do binário) `recap_extra.sh scenarios/d2v5-xrce.env /root/runs/d2-wifi-v5 recapfz ATTACK-Fuzzing`. 0 descartes no netlink |
| Montagem v5 | — | Linode | 07/12 18:06 | `/root/analise/v5_fz_finalize.sh`: refaz o splice de Scan e de DF da v4 (contagens idênticas), emenda o Fuzzing (`--tipo fuzzing --rotulo-janela ATTACK-Fuzzing`) e roda `clean_dataset.py --scenario D2` nos modos protocolo e sem-ruído. Rótulos finais em `d2-emulation/runs/d2-wifi-final5`. Conferência `QUALIDADE-v5.md` (20/20 + 6/6) |

### 1.2 D2-wifi v5, Zenoh (= v4, byte a byte)

| Peça | Classes | Host | Data | Como |
|---|---|---|---|---|
| Captura principal v3 | Benign, DoS-Light, MitM, Rogue, Recon e o fundo | **Linode** | 03/12 17:19→23:30 (lotes 3–4) | o mesmo comando de 1.1. **O broker Zenoh também recebeu o 2º IPv4 .110** (env da v3 vale para as 24 fatias; o `run.log` da fatia 1 mostra `broker com segundo IPv4 10.0.1.110`) |
| Scan scanfix3-zenoh | Scan | Linode | 04/12 | `v3_scan_recapture.sh zenoh 2900 9` |
| DoS-Heavy **dosfix3-zenoh** | DoS-Heavy (9 janelas) | Linode | 04/12 | `SPACER=rogue_publisher WIFI_MEDIUM=none RTT_MS=3.0 dos_pilot.sh dosfix3-zenoh zenoh 9`. **Meio desligado e 3,0 ms fixos só no Heavy.** O DoS-Light ficou na captura principal (meio ligado, 0,33 ms) |
| DF com cauda zdftailL1/L2 | DiscoveryFlood | Linode | 04/12 18:35→20:05 | `recap.sh zenoh 30 … d2/attacker:dftail2 101/102` (cauda do run5: 57/61 janelas) |
| Montagem | — | Linode | 04/12 | `v3_finalize.sh` (Scan → DoS-Heavy com `--vizinho RoguePublisher`) + `v4_finalize.sh` (DF) → `d2-wifi-final4`. A v5 copia esse Zenoh sem mudança |

### 1.3 D3-wifi (10 nós; "o D2-wifi com 10 dispositivos")

| Parte | Host | Datas | Comando e ambiente |
|---|---|---|---|
| XRCE principal | **Vultr** | 05/12 22:37 → 06/12 08:01 (3 lotes de 4 fatias) | `wifi_round.sh scenarios/d3-xrce.env /root/runs/d3-xrce` (NNODES=10, `BROKER_IP2_OCT=110`, `DF_DOWNLINK`, `SCAN_MIN_RATE=2350,2900`, `DF_TAIL=1`, `DOS_PPS_*`, `FLOOD_ROTULOS=ATTACK-DoS-Heavy`, imagem `d2/attacker:unified` 3034153b) |
| XRCE inundação | Vultr | 06/12 | passagem compacta, meio desligado, 0,33 ms, janelas coladas. Fluxos fundidos (6,97 %) corrigidos em 07/12 com `split_pcap_windows.py --atacante` + `reextract_split.sh` |
| XRCE Scan "recap" | Vultr | 06/12 12:39 | `RECAP_ROTULOS=ATTACK-Scan`, 1 BSS, wmediumd padrão (0,81× do D1) |
| XRCE Fuzzing "recapfz" | Vultr | 07/12 12:20 | `recap_extra.sh … recapfz` com wmediumd-bigbuf de 8 MB |
| XRCE final | Vultr | 07/12 13:43→13:55 | `final_d3.sh`: `EXTRA_SPLICE_SPECS='port_scan|Scan|ATTACK-Scan|||recap⏎fuzzing|Fuzzing|ATTACK-Fuzzing|||recapfz' wifi_finalize.sh` |
| Zenoh principal | **Linode** | 06/12 02:20→11:45 (3 lotes de 4) | `wifi_round.sh scenarios/d3-zenoh.env /root/runs/d3-zenoh`. **`ZENOH_UDP=1`** (V23) e **`BROKER_IP2_OCT=` vazio** (o D2-wifi v5 Zenoh tem .110: mais uma diferença D2×D3, não registrada até aqui) |
| Zenoh Scan, Fuzzing | Linode | 06/12 e 07/12 | `recap` (06/12) e `recapfz` (bigbuf de 8 MB) |
| Zenoh DoS-Heavy "floodrtt" | Linode | 07/12 ~14:30→15:03 | `dosrtt_d3.sh`: env `d3-zenoh-dosrtt.env` (cópia do cenário com `WIFI_RTT_MS=3.0`) + `WIFI_MEDIUM=none recap_extra.sh … floodrtt ATTACK-DoS-Heavy` + `reextract_split.sh`. O DoS-Light ficou na principal (0,33 ms) |

### 1.4 NetSecBed-wifi

| Parte | Host | Datas | Comando |
|---|---|---|---|
| XRCE principal (4 fatias, 2 nós .103/.105) | **Vultr** | 05/12 15:52→18:55 | `wifi_round.sh scenarios/netsecbed-xrce.env /root/runs/ns-xrce` (`ONLY_PROTO=1`, `12h-proto`, `PROTO_EGRESS_RATES={"attack_udp_dos":"3729kbit"}`) |
| XRCE UdpDos (inundação) | Vultr | 05/12 21:14 | passagem compacta, meio desligado, 0,33 ms. A ferramenta manda 1 tentativa por socket em vez de 5 (RTT < timeout de 1 ms) → fluxos 0,49× |
| XRCE DiscoveryPoison | Vultr | 05/12 21:39 | `RECAP_ROTULOS=ATTACK-XRCE-DiscoveryPoison` (sonda corrigida). Depois, filtro pós-captura que deixa só a 1ª janela (49 fluxos), porque o físico só teve a janela dirigida do run6-dp. O pacote emulado (47 B, com resposta de 106 B) difere do físico (70 B, sem resposta) |
| Zenoh principal (3ª tentativa) | **Linode** | 05/12 21:16 → 06/12 00:18 | `wifi_round.sh scenarios/netsecbed-zenoh.env /root/runs/ns-zenoh` (`ZENOH_UDP=1` = run6, taxas por classe) |
| Zenoh inundação (48 janelas coladas, 4 classes) | Linode | 06/12 00:18→01:55 | meio desligado. Bordas rotuladas errado → corrigido sem recaptura por `fix_flood_labels.py` + `/root/runs/ns-zenoh/refinalize_fix.sh` (07/12 ~00:00) |

### 1.5 Referências físicas (não mudam na v6)

| Dataset | Rodada | Período | Observação |
|---|---|---|---|
| D1 XRCE | run4 | 01/11 12:10 → 03/11 00:10 BRT | 3 nós |
| D1 Zenoh | run5 | 04/11 18:00 → 06/11 06:00 BRT | zenohd só TCP. Limpo em **17/11** por `regen_mitm_v2.sh`, antes da regra UDP 7447 de 19/11 (item 3) |
| D1-r2 | run7 | XRCE até 28/11; Zenoh até 30/11 | zenohd só TCP; limpo por `JOBS_FILE=processing/jobs-replicas.txt` |
| NetSecBed-D1 | run6 (+ run6-dp) | Zenoh 17/11 20:30 → 18/11 08:30; XRCE 18/11 13:58 → 19/11 01:57 BRT | zenohd TCP+UDP 7447; DP numa rodada dirigida (19/11) |

O broker físico (Raspberry Pi) é **cabeado** ao roteador, e a captura é na `eth0`. No emulado, o broker é uma estação Wi-Fi: cada pacote atacante→broker cruza o ar duas vezes (atacante→AP→broker).

### 1.6 O que o congelamento da Linode contaminou

| Conjunto | Gravado na Linode | Silêncios ≥200 ms/h fora de ataque (RELATORIO §2b) |
|---|---|---|
| D2-wifi v5 XRCE | tudo menos DF (Vultr) e Fuzzing (Vultr) | 28,4 |
| D2-wifi v5 Zenoh | tudo | 36,0 |
| D3-wifi Zenoh | tudo | 23,5 |
| NetSecBed-wifi Zenoh | tudo | 12,6 |
| D3-wifi XRCE, NetSecBed-wifi XRCE | não (Vultr) | 0 em 36 h; 1–2 por fatia |
| Físico D1 | — | XRCE 0,0; Zenoh 1,4 |

---

## 2. (b) A receita da v6

### 2.1 Princípios

1. **Nenhuma captura na Linode.** A Linode pode fazer análise e extração, onde o congelamento não importa.
2. **Uma rodada por dataset e protocolo** (`wifi_round.sh <cenário> <base>`), com tudo que era recaptura emendada agora dentro da campanha: Scan com `--min-rate`, cauda do DF, buffer do wmediumd, anúncio do broker, DHCP e reconexões.
3. **Passagem de inundação só quando o meio não comporta, e com a mesma configuração nas classes que o modelo compara.** No Zenoh, DoS-Heavy e DoS-Light vão juntos. A regra vale igual no D2 e no D3 do mesmo protocolo.
4. **Parâmetros congelados antes da captura** (Fase 3), escolhidos só por estatísticas de rede das janelas de calibração do D1. Nenhuma métrica de classificador entra na escolha (item 7).
5. **Saídas em pastas novas** (`D2-wifi-v6`, `D3-wifi-v6`, `NetSecBed-wifi-v6`; base `/root/runs/v6/...`). A v5 não é tocada. Nada vai ao Drive enquanto o Douglas não liberar, e nada é commitado.

### 2.2 Matriz de correções

| Correção | Origem | Como entra na v6 |
|---|---|---|
| DHCP real (ACK de 310 B do roteador .1) | v2 (02/12) | `DHCP=1` (`dhcp_router.py`) |
| Sem timestamp TCP nos nós | v2 | `NODE_SYSCTLS=net.ipv4.tcp_timestamps=0` (padrão do `run_wifi.sh`) |
| Padding de 60 B nos quadros recebidos | 03/12 | `process_emu.sh PAD_FRAMES=1 DATA_SUB=data-pad` no `wifi_finalize.sh` |
| Scan na taxa do físico | 02/12 (recaptura) | dentro da campanha: `SCAN_MIN_RATE=2350,2900` (`taxa_min` no `port_scan`) |
| DoS na taxa efetiva do D1 | D2 bridge | `DOS_PPS_HEAVY/LIGHT` (XRCE 1770/476, Zenoh 1797/477) |
| DiscoveryFlood a 407/385 pps e cauda | v4 (04/12) | `DFLOOD_PPS` padrão do gerador + `DF_TAIL=1` (orquestrador unificado = B2) |
| Atraso de descida no DF (reconexões XRCE) | v3 | `DF_DOWNLINK=2700,500,15`, `DF_DOWNLINK_NODES=all` |
| Anúncio RTPS do Agent = D1 (592 B, 2 IPs) | v3 | `BROKER_IP2_OCT=110`, `BROKER_MACHINE_ID`, `BROKER_MIN_PID=1000` |
| Nó XRCE como o firmware quando a sessão cai | v3 | imagem `d2/node_xrce` d604094d (`g_session_alive`) |
| Rajadas do Fuzzing inteiras | v5 (07/12) | `WMEDIUMD_BIN=/opt/wmediumd-bigbuf/wmediumd` com **`WMD_NL_RCVBUF=262144` em todas as fatias** (lição do D3: 8 MB cria fila e estraga o Scan; 256 KB cabe a rajada) |
| Reassociação automática | 05/12 | `REASSOC=1` (padrão) |
| Supervisor de Agent e zenohd | 05/12 | padrão do `topo_wifi.py` |
| Fluxos fundidos entre janelas coladas | 03/12 e 07/12 | passagem compacta com folga ≥ 20 s entre janelas (`pilot_gap_s`) **e** extração cortada por janela (`reextract_split.sh`) |
| Bordas rotuladas como a janela vizinha | 06/12 | `fix_flood_labels.py` sempre que a passagem compacta tiver mais de uma classe; conferir "inseridos" por rótulo no `splice-*.json` |
| Fuso dos rótulos `.v.csv` | 05/12 | `tz_of()` do `wifi_finalize.sh` (já corrigido) |
| **Item 1: congelamento** | novo | captura na Vultr (e na OVH, se D1=S2). Sentinela de congelamento durante a captura e detector de silêncio no aceite de cada fatia (2.5, P0; 3.3) |
| **Item 2: DoS-Heavy × DoS-Light do Zenoh** | novo | as duas classes na mesma passagem e com o mesmo modelo de atraso (D2), em D2 e D3 |
| **Item 3: D1 Zenoh sem as sondas UDP 7447** | novo | relimpeza do D1 Zenoh (3.5) |
| **Item 4: RTT do handshake** | novo | medir no piloto P1 por tipo de janela e ajustar `WIFI_RTT_MS` (medição prévia na 9.1) |
| **Item 5: D3 com `ZENOH_UDP=1`** | novo | `ZENOH_UDP=0` no D3 Zenoh. Também `BROKER_IP2_OCT=110` no D3 Zenoh, para ficar igual ao D2 |
| **Item 6: ataques Zenoh do NetSecBed** | novo | D4: trilha separada (seção 4.2) |
| **Item 7: calibração circular** | novo | protocolo cego (seção 3.6) |
| **Item 8: DoS-H/DoS-L/Scan = um vetor no XRCE** | constatação | sem recaptura. Métrica com DoS+Scan unidos (teto 1,00) e com as 5 classes separáveis, mais o teto de Bayes por cenário |
| UdpDos do NetSecBed com 1 tentativa por socket | 07/12 | `FLOOD_RTT_MS` da passagem XRCE ≥ RTT físico, para que o timeout de 1 ms da ferramenta dispare como no físico (P5) |
| DiscoveryPoison emulado ≠ físico (47 B com resposta × 70 B sem resposta) | 11/12 (ScientistTwo) | `discpoison_prober.py` manda os bytes da sonda do run6-dp e o atacante não responde (P5) |
| Taxas dos ataques do NetSecBed (Memory 0,41×, ProtoFuzz 0,51×, FragBomb 0,73×, Keepalive 1,43×, Sequence 1,27×) | 06–07/12 | recalibrar `PROTO_EGRESS_RATES` por pacotes por janela no piloto P5. Memory depende de o zenohd emulado responder (719 × 251 mil pacotes): investigar no P5 |

### 2.3 Mudanças de código necessárias (Fase 0, ainda não feitas)

Todas aditivas e sem efeito quando a variável não é definida, como nas versões anteriores. O md5 de cada arquivo vai para o manifesto.

1. `d2-emulation/images/attacker/orchestrator_emu.py`: `egress_root(rate, rtt, jitter=0, dist="")` aceita jitter e distribuição do netem (`delay Xms Yms distribution paretonormal`). Campanha ganha `wifi_rtt_jitter_ms` e `wifi_rtt_dist`, aplicados **só durante as janelas de `dos_flood`** (no benigno, o netem sem jitter evita reordenar o TCP do atacante). Para a opção B do item 2: chave `dos_delay_curve` (lista de pares pps→atraso médio), consultada com `taxa_pps_efetiva`. Nova imagem `d2/attacker:v6`.
2. `d2-emulation/gen_campaign_emu.sh`: emite `wifi_rtt_jitter_ms`, `wifi_rtt_dist`, `dos_delay_curve` e `pilot_gap_s` a partir de `DOS_RTT_JITTER_MS`, `DOS_RTT_DIST`, `DOS_DELAY_CURVE` e `FLOOD_GAP_S`.
3. `d2-emulation/wifi/wifi_round.sh` (`compact_capture`) e `recap_extra.sh`: `WIFI_RTT_MS=${FLOOD_RTT_MS:-$WIFI_RTT_MS}` antes de gerar a campanha da passagem (hoje isso exige um `.env` paralelo, como o `d3-zenoh-dosrtt.env`); `FLOOD_GAP_S` (padrão 20); depois da captura, `reextract_split.sh` automático e `fix_flood_labels.py` quando `FLOOD_ROTULOS` casar mais de uma classe.
4. `d2-emulation/wifi/wifi_finalize.sh`: (a) passo de `relabel_mitm.py` antes do splice, como no `v3_finalize.sh`, com conferência "rerrotulados = 0"; (b) apagar `<proto>.v.pcap` depois que `data-pad` existir (`KEEP_VPCAP=0`), por causa do disco; (c) gravar no manifesto o host, o kernel, o modelo de CPU, o hipervisor, o resultado do `stall.py` e o md5 do código.
5. `d2-emulation/wifi/accept_slice.sh`: dois critérios novos, descritos em 3.3: (a) sentinela de congelamento do host durante a fatia; (b) `silence2.py` no pcap da fatia. Mais uma verificação: a linha `netlink rcvbuf pedido=262144` no log do wmediumd.
6. `d2-emulation/wifi/sentinel_stall.sh` (novo): roda `docs/problemas-v5/diag-0812/stall.py` em laço (blocos de 5 min) enquanto houver fatia, gravando `<base>/stall.jsonl`.
7. `d2-emulation/wifi/discpoison_prober.py`: sonda com os bytes extraídos de `d1-physical/run6-xrce-dp/` (70 B); o atacante emulado não responde, como no físico.
8. `d2-emulation/wifi/topo_wifi.py`, só se a D3 for "cabeado": `BROKER_WIRED=1` cria o broker como host Docker ligado ao AP por enlace com fio (veth/OVS), captura na `eth0` dele, e mantém DHCP, multicast e o 2º IP. É a mudança grande: ~0,5 dia, e passa por todos os estágios do `sanity_wifi.py`.
9. `processing/transfer_xai.py`: `XAI_SPLIT_SEED` (hoje a semente do split é fixa em 20261123; `XAI_MODEL_SEED` só muda o modelo) e `XAI_TEST_SCENARIO_WHOLE=1` (o cenário-alvo entra inteiro como teste, para o D1-r2 cego).
10. `processing/verify_v6.py` (novo): a conferência da seção 3.3, com os critérios lidos de `docs/v6/PREREG.md`.
11. `processing/clean_dataset.py`: só o comentário da regra UDP 7447 (dizia "inócuo para os antigos", e está errado). A lógica não muda.
12. Cenários novos em `d2-emulation/wifi/scenarios/v6/` (seção 2.7).

### 2.4 Hosts e capacidade

**Medido nas rodadas anteriores** (`vps_stats.sh`, amostras de 10 s; "RAM" = `free -m` usada, sem cache):

| Rodada | Host | Fatias × nós | CPU mediana / p95 / máx | steal máx | RAM máx |
|---|---|---|---|---|---|
| D2-wifi v3 | Linode | 6 × 3 | 5 / 16 / 42 % | 1 % | 2,3 GB |
| D3-wifi Zenoh | Linode | 4 × 10 | 12 / 19 / 56 % | 2 % | 2,2 GB |
| D3-wifi XRCE | Vultr | 4 × 10 | 18 / 25 / 74 % | **12 %** | 2,4 GB |

Pela conta do pedido (1,8 GB e 1,4 vCPU de pico por fatia, picos somados), a Vultr comporta 7 fatias por RAM e 4 por CPU. Os picos medidos não coincidem: 6 fatias com 3 nós chegaram a 2,5 vCPU no total, e a RAM usada ficou em 2,3 GB. Proposta:

| Host | 3 nós (D2) | 10 nós (D3) | 2–3 nós (NetSecBed) | Regra de recuo |
|---|---|---|---|---|
| Vultr (6 vCPU, 15 GB, 221 GB livres) | **P=6** (como a v3) | **P=4** (como o D3) | P=4 | se o p95 de CPU passar de 50 %, o steal p95 de 5 % ou houver um evento ≥ 100 ms na sentinela, o lote seguinte cai para P−2 |
| OVH (4 vCPU EPYC Milan, 15 GB, 86 GB livres) | P=4 | P=3 (P=2 se a regra de recuo disparar) | P=4 | idem |

**Viabilidade do hwsim na OVH (verificado em 10/12, só leitura):** kernel em execução `6.8.0-106-generic`, sem `mac80211_hwsim` (`modinfo` não encontra; não há `drivers/net/wireless`). `apt-cache policy` mostra os candidatos `linux-modules-extra-6.8.0-106-generic` (113 MB) e `linux-modules-extra-6.8.0-155-generic`. O `linux-image-6.8.0-155` já está instalado e entra no próximo boot, então é preciso instalar **os dois** extras. O usuário `ubuntu` tem sudo sem senha. O Docker está instalado, mas o `ubuntu` não está no grupo `docker` (usar sudo). O stall ocioso medido em 08/12 foi de 3,7 ms no máximo. Conclusão: **viável sem reboot**: instalar o extra do kernel atual, `modprobe mac80211_hwsim`, rodar o `setup_vps.sh` e compilar o wmediumd-bigbuf. Ainda não testado: se o espelho de pacotes da OVH baixa sem bloqueio (`apt-get download` no P0) e como a OVH se comporta com 4 BSS simultâneas (P0).

**Alocação S2 (recomendada):** Vultr = Zenoh (D2, D3, NetSecBed; o maior pcap, o da inundação do NetSecBed Zenoh, ~13 GB × 3 cópias, precisa do disco da Vultr) + NetSecBed XRCE. OVH = D2 XRCE + D3 XRCE (~30 GB). D2 e D3 de cada protocolo ficam no mesmo host, o que resolve a confusão host × escala da V20. **Controle cruzado:** uma fatia do D2 de cada protocolo é repetida no outro host (fatia 1, 3 h). Compara-se o Benign por KS dos tempos, a taxa de silêncio e o RTT. Se divergir além do piso D1×D1-r2, o host entra como fator no artigo.

**Alocação S1:** tudo na Vultr, em sequência.

### 2.5 Fase 1: provisionamento (~3 h; em paralelo com o P0)

```bash
# 1) código da v6 (depois da Fase 0): WSL -> Linode -> Vultr / OVH (agente encaminhado; as VMs não usam git)
rsync -a --exclude datasets-* --exclude runs ./ linode-d2:/root/testbed-d2wifi/
ssh linode-d2 'rsync -a /root/testbed-d2wifi/ root@<vultr-host>:/root/testbed-d2wifi/'
ssh -A linode-d2 'rsync -a /root/testbed-d2wifi/ ubuntu@<ovh-host>:/home/ubuntu/testbed-d2wifi/'

# 2) imagens que a Vultr não tem (hoje ela só tem as do XRCE): a partir da Linode
ssh linode-d2 'for im in d2/broker_zenoh_wifi d2/node_zenohpico eclipse/zenoh:1.10.1; do
  docker save $im | ssh root@<vultr-host> docker load; done'
# imagem do atacante v6 (Fase 0) construída uma vez e copiada para todos os hosts
ssh linode-d2 'cd /root/testbed-d2wifi/d2-emulation && docker build -t d2/attacker:v6 -f images/attacker/Dockerfile.v6 images/attacker &&
  docker save d2/attacker:v6 | ssh root@<vultr-host> docker load'

# 3) OVH (só em S2): hwsim + ambiente
ssh -i ~/.ssh/id_ed25519_safegrid-ai ubuntu@<ovh-host> 'sudo apt-get update &&
  sudo apt-get install -y linux-modules-extra-$(uname -r) linux-modules-extra-6.8.0-155-generic &&
  sudo modprobe mac80211_hwsim radios=2 && lsmod | grep hwsim && sudo rmmod mac80211_hwsim'
ssh -i ~/.ssh/id_ed25519_safegrid-ai ubuntu@<ovh-host> \
  'cd ~/testbed-d2wifi && sudo DEV_USER=ubuntu bash d2-emulation/wifi/setup_vps.sh'      # etapas 1–7
ssh -A linode-d2 'scp /root/build_wmd_bigbuf.sh ubuntu@<ovh-host>: && ssh ubuntu@<ovh-host> \
  "sudo bash build_wmd_bigbuf.sh && sudo install -D -m755 /root/wmediumd-bigbuf/wmediumd/wmediumd /opt/wmediumd-bigbuf/wmediumd"'
ssh -A linode-d2 'for im in d2/broker_xrce_wifi d2/node_xrce d2/attacker:v6 d2/processing d2/analysis; do
  docker save $im | ssh ubuntu@<ovh-host> sudo docker load; done'

# 4) conferência por checksum em cada host e cenário (precisa dar PRONTO e md5 iguais)
bash d2-emulation/wifi/preflight.sh d2-emulation/wifi/scenarios/v6/<cenario>.env
```

Cuidados herdados: `wifi_cleanup_all.sh` só com o host sem fatia; não digitar o nome do daemon de AP em linha de comando remota durante uma rodada (o `net.stop()` faz `pkill -f` nele); `pkill -f "nome[.]sh"`, nunca `pkill -f nome.sh` dentro de `ssh`; jobs longos sempre destacados (`nohup setsid … &`).

### 2.6 Fase 2: pilotos (~7–8 h; cada um com critério escrito antes)

Todos rodam no host de destino, com a imagem e o código da v6, comparados só com as **janelas de calibração do D1** (as do treino do split novo da seção 3.6). Nenhum usa o D1-r2.

| Piloto | O que mede | Como | Critério para seguir | Congela |
|---|---|---|---|---|
| **P0 saúde do host** (30 + 30 min) | congelamento e steal | `python3 stall.py` 6× (ocioso); depois 6 fatias benignas (`make_pilot_campaign.py` só com `benign`) e `stall.py` ao lado; `vps_stats.sh` | máx < 50 ms e nenhum evento ≥ 100 ms nos dois modos; steal p95 ≤ 5 %; `silence2.py` = 0 silêncio ≥ 200 ms fora de ataque | o host e o P por lote |
| **P1 RTT** (item 4; 2 × 25 min por protocolo) | RTT SYN-ACK→ACK no broker, por tipo de janela (Fuzzing, Rogue, Scan) | piloto de 1 janela por classe com `WIFI_RTT_MS=0`, medir; fixar `WIFI_RTT_MS = alvo − medido` (arredondado a 0,05); repetir para confirmar | p50 por tipo de janela a ±0,2 ms do D1 de calibração, p10 a ±0,3 ms | `WIFI_RTT_MS` |
| **P2 DoS Zenoh** (item 2; ~1,5 h) | SYN→RST por classe e separabilidade Heavy×Light | 3 janelas Heavy + 3 Light, intercaladas, com `FLOOD_GAP_S=20`, para cada opção da D2 (A, B e C se houver) → `docs/problemas-v5/q1b_janelas.py` adaptado | Heavy e Light: SYN/s ≥ 0,97× o D1; SYN-ACK retransmitido ≤ 1 %; p10/p50/p90 de cada classe dentro de [mín(D1, D1-cal) − 0,5; máx + 0,5] ms; acurácia balanceada do limiar único em **[0,60; 0,90]** (físico 0,76/0,85; v5 0,998) | opção e parâmetros do atraso |
| **P3 buffer de 256 KB** (~1 h) | Fuzzing, Scan e DoS-Heavy XRCE com o buffer novo, com 3 e 10 nós | 1 janela de Fuzzing, 1 de Scan e 1 de DoS-Heavy XRCE, `WMD_NL_RCVBUF=262144`; N=3 com 6 BSS simultâneas e N=10 com 4 | Fuzzing ≥ 99 % das rajadas com 50 pacotes e 0 descarte no netlink; Scan por janela ≥ 0,88× (XRCE) e ≥ 0,95× (Zenoh) do D1 com N=3; DoS-Heavy XRCE in-band ≥ 0,97× com N=3 **e** N=10 (se falhar em N=10, o DoS-Heavy XRCE vai para a passagem de inundação no D2 **e** no D3) | `WMD_NL_RCVBUF`; DoS-Heavy XRCE in-band ou na inundação |
| **P4 paridade de configuração** (~30 min) | HELLO do zenohd, anúncio do Agent, Scan UDP 7447:7446 | 1 janela de Scan Zenoh com `ZENOH_UDP=0` e `BROKER_IP2_OCT=110` (D2 e D3); comparar com o run5 | HELLO com o mesmo nº de locators do D1; razão de sondas UDP 7447:7446 ≈ 1:1 (D1-cal); anúncio XRCE 634 B | `ZENOH_UDP`, `BROKER_IP2_OCT` por cenário |
| **P5 NetSecBed** (~1,5 h) | UdpDos, DiscoveryPoison e taxas | (a) 2 janelas de UdpDos com `FLOOD_RTT_MS` ∈ {0,33; P1; 2,0}; (b) 1 janela de DP com a sonda nova; (c) 1 janela por classe Zenoh com as taxas atuais, medindo pacotes/janela; investigar a resposta do zenohd ao Memory | UdpDos: tentativas por socket a ±1 do físico e fluxos/janela 0,8–1,25×; DP: 70 B, sem resposta; pacotes/janela por classe 0,85–1,15× do físico (classes que não chegarem ficam documentadas com causa) | `FLOOD_RTT_MS` do XRCE e `PROTO_EGRESS_RATES` |
| **P6 broker cabeado** (só se a D3 = sim; ~2 h, depois da Fase 0-8) | se o broker no fio reproduz a carga sem truques | regressão curta: 1 janela de cada classe clássica com o meio ligado, Zenoh e XRCE | os critérios do P2 (opção C) **e** Scan ≥ 0,95×, DoS-Heavy ≥ 0,97× com o meio ligado, reconexões XRCE no DF 0,75–1,25×, padding ok, DHCP ok, RTT do P1 refeito | topologia |

Armadilha conhecida: janelas coladas no piloto fundem classes vizinhas. Os pilotos usam `pilot_gap_s` ≥ 20 s e medem por janela, não por contagem global.

### 2.7 Fase 3 (congelamento) e Fase 4 (rodadas)

**Congelamento (1 h).** Gravar `docs/v6/PREREG.md` com: os valores escolhidos nos pilotos, os 6 arquivos de cenário, o md5 de todo o código (a lista do `preflight.sh` + orquestrador + `verify_v6.py`), os IDs das imagens, os critérios da seção 3.3 e as regras da seção 3.6. SHA-256 desse arquivo no manifesto de cada rodada. A partir daí, **nenhum parâmetro muda**. Qualquer mudança vira v6.1, rotulada como pós-hoc.

**Cenários** (`d2-emulation/wifi/scenarios/v6/`; `<P*>` = valor congelado no piloto). Linhas comuns aos seis:

```
CLEAN_SCENARIO=D2
DHCP=1
WIFI_RTT_MS=<P1>                       # hoje 0.33
WMEDIUMD_BIN=/opt/wmediumd-bigbuf/wmediumd
WMD_NL_RCVBUF=262144
ATTACKER_IMAGE=d2/attacker:v6
FLOOD_GAP_S=20
REASSOC=1
```

`d2v6-xrce.env`
```
PROTO=xrce  DATASET_NAME=D2-wifi-v6  NNODES=3  SPAN=36  NSLICES=12  BASE_CAMPAIGN_KIND=36h-classic
ZENOH_UDP=0  BROKER_IP2_OCT=110  BROKER_MACHINE_ID=fd3a44272fc74ff04ceffddc963021df  BROKER_MIN_PID=1000
DF_DOWNLINK=2700,500,15  DF_DOWNLINK_NODES=all  SCAN_MIN_RATE=2350,2900  DF_TAIL=1
DOS_PPS_HEAVY=1770  DOS_PPS_LIGHT=476
FLOOD_ROTULOS=<P3: vazio (DoS in-band) ou 'ATTACK-DoS-Heavy'>   SPLICE_SPECS=<idem>
```
`d3v6-xrce.env` = `d2v6-xrce.env` com `DATASET_NAME=D3-wifi-v6 NNODES=10` e **o mesmo** `FLOOD_ROTULOS`.

`d2v6-zenoh.env`
```
PROTO=zenoh  DATASET_NAME=D2-wifi-v6  NNODES=3  SPAN=36  NSLICES=12  BASE_CAMPAIGN_KIND=36h-classic
ZENOH_UDP=0  BROKER_IP2_OCT=110
DF_DOWNLINK=2700,500,15  DF_DOWNLINK_NODES=all  SCAN_MIN_RATE=2350,2900  DF_TAIL=1
DOS_PPS_HEAVY=1797  DOS_PPS_LIGHT=477
FLOOD_ROTULOS='ATTACK-DoS-(Heavy|Light)'            # as duas classes, mesma configuração (item 2)
FLOOD_RTT_MS=<P2>  DOS_RTT_JITTER_MS=<P2>  DOS_RTT_DIST=<P2>  DOS_DELAY_CURVE=<P2, só na opção B>
SPLICE_SPECS='dos_flood|DoS-Heavy|ATTACK-DoS-Heavy||
dos_flood|DoS-Light|ATTACK-DoS-Light||'
```
(Na opção C, broker cabeado: `BROKER_WIRED=1`, `FLOOD_ROTULOS=` vazio e sem `SPLICE_SPECS`. O DoS fica in-band.)

`d3v6-zenoh.env` = `d2v6-zenoh.env` com `DATASET_NAME=D3-wifi-v6 NNODES=10` (**`ZENOH_UDP=0`**, item 5; **`BROKER_IP2_OCT=110`**, igual ao D2).

`nsv6-xrce.env` = `netsecbed-xrce.env` + linhas comuns + `DATASET_NAME=NetSecBed-wifi-v6`, `FLOOD_RTT_MS=<P5>`, `PROTO_EGRESS_RATES=<P5>`. `RECAP` do DP não é mais necessário: a sonda corrigida roda na passagem principal. O filtro "só a 1ª janela de DP" continua como regra pré-declarada.

`nsv6-zenoh.env` = `netsecbed-zenoh.env` (`ZENOH_UDP=1`, como o run6; `BROKER_IP2_OCT` conforme o P4) + linhas comuns + `DATASET_NAME=NetSecBed-wifi-v6`, `PROTO_EGRESS_RATES=<P5>`, `FLOOD_RTT_MS=<P1>`. `fix_flood_labels.py` é automático, porque a inundação tem 4 classes.

**Lançamento** (em cada host, destacado, uma rodada por vez; `wifi_round.sh` sempre chama `wifi_cleanup_all.sh` e por isso **não pode** haver duas rodadas no mesmo host):

```bash
cd /root/testbed-d2wifi   # OVH: /home/ubuntu/testbed-d2wifi com sudo
S=d2-emulation/wifi/scenarios/v6; B=/root/runs/v6
nohup setsid bash -c "
  d2-emulation/wifi/sentinel_stall.sh $B/stall.jsonl &
  SLICES_PARALLEL=6 bash d2-emulation/wifi/wifi_round.sh $S/d2v6-zenoh.env $B/d2-zenoh &&
  SLICES_PARALLEL=4 bash d2-emulation/wifi/wifi_round.sh $S/d3v6-zenoh.env $B/d3-zenoh &&
  SLICES_PARALLEL=4 bash d2-emulation/wifi/wifi_round.sh $S/nsv6-zenoh.env $B/ns-zenoh &&
  SLICES_PARALLEL=4 bash d2-emulation/wifi/wifi_round.sh $S/nsv6-xrce.env  $B/ns-xrce
" > $B/fila-vultr.log 2>&1 < /dev/null &        # Vultr (S2)
# OVH (S2): d2v6-xrce (P=4) e depois d3v6-xrce (P=3), mesmo formato
# S1: as seis rodadas em fila na Vultr (XRCE: D2 P=6, D3 P=4)
```

Retomada: cada passagem tem os seus `DONE`; repetir o mesmo comando refaz só o que faltou. Fim de cada rodada: `### fim da rodada (finalize rc=0)` no `round.log` e `WIFI_FINALIZE_FIM 0`.

**Estimativa de relógio** (lote = 3 h de captura + ~5 min para subir e descer, medido nas rodadas de 03–06/12; extração de 12 fatias ~17 min com `PROC_JOBS=3`):

| Rodada | Fatias / P | Lotes | Captura principal | Passagem de inundação | Montagem | Total |
|---|---|---|---|---|---|---|
| D2 Zenoh | 12 / 6 | 2 | 6 h 10 | DoS H+L: 18 × 2 min + folgas ≈ 45 min | ~40 min | **~7 h 35** |
| D3 Zenoh | 12 / 4 | 3 | 9 h 20 | ≈ 45 min | ~45 min | **~10 h 50** |
| NetSecBed Zenoh | 4 / 4 | 1 | 3 h 05 | 48 × 2 min + folgas ≈ 1 h 55 | ~30 min | **~5 h 30** |
| NetSecBed XRCE | 4 / 4 | 1 | 3 h 05 | UdpDos 12 × 2 min ≈ 30 min | ~20 min | **~4 h** |
| D2 XRCE | 12 / 6 (Vultr) ou 4 (OVH) | 2 ou 3 | 6 h 10 ou 9 h 20 | (só se o P3 mandar) ~25 min | ~30 min | **~6 h 40 / ~10 h 15** |
| D3 XRCE | 12 / 4 (Vultr) ou 3 (OVH) | 3 ou 4 | 9 h 20 ou 12 h 25 | DoS-Heavy ~25 min | ~40 min | **~10 h 25 / ~13 h 30** |
| Controle cruzado (S2) | 1 + 1 fatia | — | 3 h 05 em cada host, no fim da fila | — | — | +3 h |

- **S2:** Vultr ≈ 7,6 + 10,8 + 5,5 + 4,0 + 3 = **~31 h**; OVH ≈ 10,3 + 13,5 + 3 = **~27 h**. Relógio ≈ **31 h**, ou ~28 h sem o controle cruzado.
- **S1:** Vultr ≈ 7,6 + 10,8 + 5,5 + 4,0 + 6,7 + 10,4 = **~45 h**.

Disco (pcap bruto + `.v` + `.v.pad`, medido na v3/D3/NetSecBed): D2 ~29 GB, D3 ~31 GB, NetSecBed ~45 GB → ~105 GB. Com `KEEP_VPCAP=0`, ~70 GB. Cabe na Vultr (221 GB). Na OVH (86 GB) só cabe o XRCE (~30 GB).

---

## 3. (c) Pós-processamento e aceite

### 3.1 Cadeia por rodada (automática no `wifi_round.sh` → `wifi_finalize.sh`)

1. Por fatia: `accept_slice.sh` (critérios de 3.3, nível fatia); fatias reprovadas voltam à fila (`MAX_TRIES=2`).
2. `process_emu.sh` com `PAD_FRAMES=1 DATA_SUB=data-pad`: reescala para o tempo virtual (`rescale_time.py`), padding de 60 B (`pad_frames.py --local-ip <IPB>.101`), nfstream (`extract_features.py`), rótulos (`label_flows.py --attacker <IPB>.102 --broker <IPB>.101 --label-tz-hours -3`).
3. `merge_slices.py` → `work/orig-<p>.csv`; `relabel_mitm.py` (passo novo; esperado 0).
4. Passagem de inundação: `process_emu.sh` com padding → `reextract_split.sh` (corte por janela) → `fix_flood_labels.py` (se houver mais de uma classe) → `splice_windows.py` por linha de `SPLICE_SPECS` (falha se inserir 0 ou se o número de janelas divergir; conferir "inseridos" por rótulo).
5. `clean_dataset.py --scenario D2` nos modos `protocolo` → `datasets-limpos/<DATASET_NAME>/` e `sem-ruido` → `datasets-sem-ruido/<DATASET_NAME>/`, com `report.json` e `splice-*.json`.
6. `processing/verify_v6.py --root <repo> --new <DATASET_NAME> --ref D1 --cal-windows docs/v6/janelas-calibracao.csv --out docs/v6/QUALIDADE-<dataset>.md` (3.3).

### 3.2 Montagem do pacote

Como na v5: `make_release_zips.py` → `limpo_<ds>.zip`, `sem-ruido_<ds>.zip`, `rodada_<ds>.tgz` (rótulos, campanhas, `SCENARIO.env`, MANIFEST, `stall.jsonl`, `splice-*.json`, logs), LEIA-ME, EXPLICACOES, SHA256SUMS. **Não subir ao Drive** antes de o Douglas liberar.

### 3.3 Critérios de aceite (pré-registrados; só estatística de rede, nenhum classificador)

Referência = **janelas de calibração do D1** (3.6). Faixas entre colchetes.

**Nível fatia (`accept_slice.sh`):** FATIA OK; 0 descarte no tcpdump; rótulos = janelas; nenhuma PULADA ou ERRO; isolamento de MAC; N nós no pcap; serviço de pé no fim; reassociação ≤ 2 amostras ruins; pcap até o fim; **novos:** (a) a sentinela não registrou evento ≥ 100 ms nem mais de 5 eventos ≥ 50 ms por hora durante a fatia; (b) `silence2.py` com silêncio ≥ 200 ms fora de ataque ≤ 2/h (físico: XRCE 0, Zenoh 1,4) e volta conjunta ≤ 50 % dos silêncios (Linode: 95–100 %); (c) wmediumd com `rcvbuf pedido=262144` e 0 descarte no netlink nas janelas de Fuzzing.

**Nível dataset (`verify_v6.py`):**

| Verificação | Critério |
|---|---|
| Contagem por classe (sem-ruído) | [0,90; 1,10]× o D1, exceto Scan XRCE ≥ 0,88× (D2) e D3 Scan ≥ 0,75× (teto do meio com 10 nós; ≥ 0,90× se o broker for cabeado) |
| Fuzzing XRCE | ≥ 99 % dos fluxos com ≥ 50 pacotes; duração mediana reportada (v5: 11 ms × D1: 5 ms) |
| DoS Zenoh (item 2) | o critério do P2 por classe, sobre o dataset inteiro; SYN-ACK retransmitido ≤ 1 %; **acurácia balanceada Heavy×Light em [0,60; 0,90]** |
| DoS XRCE | contagem [0,97; 1,03]× |
| RTT de handshake (item 4) | p50 por tipo de janela a ±0,2 ms do D1 |
| Benign Zenoh, tempo (congelamento) | fração de fluxos com maior pausa em 250–500 ms ≤ 10 % (físico 1–6 %; v5 76 %); mediana de `dst2src_max_piat_ms` em [130; 230] ms (D1 177); fluxos com segmento > 200 B ≤ 1 % (v5 12,6 %) |
| Benign XRCE, reconexões | anúncios de vida curta [0,75; 1,25]× o D1 (v5 1,08×); maior pacote do anúncio = 634 B |
| DiscoveryFlood | fração de janelas com cauda a ±0,15 do D1; mediana de pacotes da cauda [0,5; 2]× |
| Padding | fluxos para o broker com menor pacote de ida < 60 B ≤ 0,5 % |
| Scan Zenoh (itens 3 e 5) | razão de sondas UDP 7447:7446 em [0,8; 1,25] (D1-r2 275:275) |
| Fluxos fundidos | DoS-Heavy/Light com > 3 pacotes (Zenoh) ou > 1 (XRCE) ≤ 0,1 % |
| NetSecBed | pacotes/janela por classe [0,85; 1,15]× o físico; UdpDos fluxos/janela [0,8; 1,25]×; DP = 70 B sem resposta, 1 janela |
| MitM | não entra no aceite: é o ataque original (decisão de 04/12), registrado como limite |

Reprovação em qualquer linha = a rodada não é a v6. Ou se corrige e recaptura o que for preciso (gerando v6.1 pós-hoc, com o motivo), ou a linha vira limite documentado, com decisão escrita do Douglas.

### 3.4 Reprocessar a v5 para comparar (opcional, barato)

Rodar `verify_v6.py` também sobre a v5 (com os mesmos critérios) dá a tabela "v5 × v6 × D1" para o artigo, sem recapturar nada.

### 3.5 Item 3: relimpeza do D1 Zenoh (sem placas, ~20 min na Linode ou OVH)

```bash
# jobs só do D1 Zenoh, saída numa pasta NOVA (não regrava datasets-*/D1)
cat > /root/analise/jobs-d1z-v6.txt <<'J'
D1|d1-physical/run5/dataset-zenoh.csv|192.168.0.102|labels/run5/labels-zenoh-3d.validas.csv|D1-v6|zenoh
J
JOBS_FILE=/root/analise/jobs-d1z-v6.txt bash processing/regen_mitm_v2.sh /root/mitm-work-d1v6
# conferir: Scan limpo 551 -> ~827; demais classes iguais ao D1 de 17/11 (diff dos report.json)
```

`datasets-*/D1-v6` = `D1` com `dataset-xrce.*` copiado sem mudança e `dataset-zenoh.*` relimpo. Na v6 todas as análises usam `D1-v6`, inclusive o piso D1×D1-r2, que deve ser refeito. D6: o diff do reprocessamento completo de rótulos (regra Watchdog, bugs de infra) sai só como relatório.

### 3.6 Item 7: protocolo de avaliação não circular

**O problema (V05).** A v3→v5 foi aceita olhando a transferência contra o mesmo split 70/30 (semente 20261123) e as mesmas janelas de teste do D1 da avaliação final (ex.: grupo XGB 0,884 → 0,928 contra o piso 0,935). O teste foi usado para decidir a calibração.

**Regras da v6 (vão para o `PREREG.md` antes da captura):**

1. **Separação das janelas do D1.** Sortear um split novo por janela, `XAI_SPLIT_SEED=20261210` (GroupShuffleSplit, 70/30, mesmos grupos de janela; `XAI_WIN_GAP_MS` = 60000 no clássico e 150000 no NetSecBed). As janelas do treino são as **janelas de calibração**; a lista sai em `docs/v6/janelas-calibracao.csv`. Pilotos e aceite (seções 2.6 e 3.3) só leem essas janelas do pcap e dos fluxos do D1.
   - Ressalva honesta: as janelas de teste novas se sobrepõem às da v5, e muitos parâmetros herdados (DF_DOWNLINK, SCAN_MIN_RATE, DOS_PPS, cauda do DF) foram medidos em todo o D1, embora por estatística de rede e não pelo classificador. Por isso o D1 não é o alvo principal.
2. **Alvo principal cego: o D1-r2 inteiro.** Até o congelamento e o aceite da v6, ninguém calcula número nenhum de v6 × D1-r2 (nem estatística de rede). O piso deixa de ser "D1→D1-r2 no split" e passa a ser **D1-cal→D1-r2 inteiro**, com o mesmo modelo de treino dos cenários emulados. Avaliações: `D2-wifi-v6 → D1-r2`, `D3-wifi-v6 → D1-r2`, `D1-cal → D1-r2` (piso) e o sentido inverso, `D1-r2 → D2-wifi-v6` × `D1-r2 → D1-teste` (`XAI_TEST_SCENARIO_WHOLE=1`).
3. **Secundário:** D1 com o split novo (teste = janelas nunca usadas nos pilotos da v6), com a ressalva do item 1.
4. **Uma única abertura.** Depois do aceite de rede, roda-se a avaliação uma vez e publica-se tudo. Qualquer ajuste posterior vira v6.1, rotulada como pós-hoc, e o resultado dela não pode ser chamado de validação, a não ser contra um alvo novo (D1-r3).
5. **Variância declarada:** 5 sementes de modelo (`XAI_MODEL_SEED`), XGBoost e RF, versão do xgboost fixada (3.2.0 foi a da v5; a 3.4.1 muda o 1º lugar do SHAP no XRCE), IC 95 % por bootstrap de 500 reamostragens das janelas de teste.
6. **Métricas fixadas antes:** Zenoh com DoS unido (e 8 classes só como apêndice, com a separabilidade Heavy×Light ao lado); XRCE com DoS+Scan unidos (teto 1,00) e com as 5 classes separáveis (item 8); teto de Bayes por cenário (`q4_vetores_identicos.py`); SHAP só nos primeiros lugares, com features equivalentes agrupadas (ex.: `{bidirectional_duration_ms, src2dst_duration_ms, src2dst_min_piat_ms}` nos fluxos de 3 pacotes) e nunca nas classes de vetor único.
7. **Opcional, só com placas (D5):** D1-r3, o alvo de fato cego (seção 4).

Comandos (depois da Fase 0-9; no host de análise, nunca no host de captura durante uma rodada):

```bash
export XAI_SPLIT_SEED=20261210 XAI_MERGE_DOS=1
python processing/transfer_xai.py prep  --scenarios D1-v6 D1-r2 D2-wifi-v6 D3-wifi-v6
for s in 1 2 3 4 5; do XAI_MODEL_SEED=$s python processing/transfer_xai.py train \
   --scenarios D1-v6 D1-r2 D2-wifi-v6 D3-wifi-v6 --models xgb rf --fsets A A-C --out docs/v6/transferencia/s$s; done
XAI_TEST_SCENARIO_WHOLE=1 python processing/transfer_xai.py train --scenarios D1-v6 D1-r2 D2-wifi-v6 D3-wifi-v6 ... --out docs/v6/transferencia/cego-d1r2
python processing/transfer_xai.py shap ...;  python processing/report_transfer_xai.py --ref D1-v6 --new D2-wifi-v6 --others D3-wifi-v6 ...
# NetSecBed: idem com NetSecBed-D1 (par×ímpar como piso) e NetSecBed-wifi-v6; processing/report_netsecbed_wifi.py
```

Tempo: ~6–8 h divididas entre Linode, OVH e Vultr depois das capturas (na v5, o XRCE levou ~2 h na Vultr; a rodada completa da v3, ~4 h). Resultado de outra máquina só entra depois de as células sem dado novo baterem com a referência (lição da v5: o empate DoS×Scan depende de máquina e threads).

---

## 4. (d) O que exige as placas físicas ligadas

As placas estão desligadas desde 30/11 22:55.

| Item | Precisa de placa? | Por quê |
|---|---|---|
| 1 congelamento, 2 DoS, 4 RTT, 5 D3, 8 vetor XRCE | **não** | tudo é emulado; os alvos físicos já estão nos pcaps (D: local e cópias de 3 h na Linode, `/root/analise/diag-0812/d1-run5`, `fis/run4`, `fis/run7x`, `fis/run7z`) |
| 3 relimpeza do D1 Zenoh | **não** | reprocessamento do CSV existente |
| 7 protocolo não circular | **não** no essencial (D1-r2 cego) | **sim** só para o D1-r3 opcional |
| 6 ataques Zenoh com sessão real | **sim, para ter par físico** | sem recoleta, o NetSecBed-wifi-v2 não tem com quem ser comparado |

### 4.1 Diagnóstico do item 6 (confirmado no código)

Os seis `.c` de `ataques/attackers/zenoh-pico-*` abrem `socket(AF_INET, SOCK_DGRAM)` e mandam datagramas sem nenhum INIT/OPEN, com IDs da codificação antiga: `Z_MSG_KEEP_ALIVE 0x02` (no 1.x, 0x02 é OPEN), `Z_MSG_FRAME 0x00` (0x00 é OAM), `Z_MSG_FRAGMENT 0x01` (0x01 é INIT). No zenoh-pico 1.10.1 (`include/zenoh-pico/protocol/definitions/transport.h:32-39`): OAM 0x00, INIT 0x01, OPEN 0x02, CLOSE 0x03, KEEP_ALIVE 0x04, FRAME 0x05, FRAGMENT 0x06, JOIN 0x07; `Z_PROTO_VERSION 0x09`. O zenohd 1.10.1 nunca entra em estado de sessão, e o benigno é TCP 7447 enquanto o ataque é UDP 7447 (atalho de transporte).

### 4.2 Versões com sessão de verdade ("NetSecBed-v2", trilha separada)

**Desenho.** Um binário `zenoh_session_attack` (modos `keepalive`, `sequence`, `fragment`, `timestamp`, `memory`, `protofuzz`), ligado estaticamente ao **zenoh-pico 1.10.1** deste repositório (`zenoh-pico/`, tag 1.10.1):

1. Abre TCP para `<broker>:7447`, o mesmo transporte do benigno.
2. Handshake real com o codec da biblioteca: `_z_t_msg_make_init_syn(Z_WHATAMI_CLIENT, zid)` → `_z_transport_message_encode` → envio com o prefixo de 2 B de tamanho (TCP); lê e decodifica o INIT-ack (cookie); `_z_t_msg_make_open_syn(lease, initial_sn, cookie)`; lê o OPEN-ack. Dentro da sessão aberta:
   - `keepalive`: rajadas de `_z_t_msg_make_keep_alive()` (0x04) acima do lease;
   - `sequence`: `_z_t_msg_make_frame(sn, …)` com SN saltando e dando a volta na resolução negociada;
   - `fragment`: `_z_t_msg_make_fragment(sn, …, more=1)` sem nunca fechar, ou passando do tamanho máximo de remontagem;
   - `timestamp`: PUSH com a extensão de timestamp no passado e no futuro (`z_put` com `z_put_options_t.timestamp`, pela API pública);
   - `memory`: muitos `declare` de keyexpr e subscriber, mais publicações grandes fragmentadas;
   - `protofuzz`: FRAMEs válidos com bytes mutados depois do handshake.
3. Quando o zenohd fecha a sessão (CLOSE, ou queda do TCP), o binário reabre, e cada reconexão vira um fluxo novo, como o `proto_attack` do orquestrador já faz (re-spawn até o fim da janela).

Alternativa mais simples para `timestamp`/`memory`: só a API pública (`z_open` + `z_declare_*` + `z_put`). Para KEEP_ALIVE, FRAME e FRAGMENT com campos inválidos é preciso o codec interno (`_z_transport_tx_send_t_msg` ou o encode direto acima).

**Validação (emulada primeiro):** no pcap, os primeiros bytes de payload de cada conexão são INIT (id 0x01 & 0x1f) e OPEN (0x02) seguidos do ataque; o log do zenohd mostra a sessão aceita; taxa por classe medida.

**Física (precisa das placas; ~1,5–2 dias):**
1. Ligar o Pi (broker; `zenohd.service` com `-l tcp/0.0.0.0:7447`; manter `-l udp/…` só se a v2 continuar comparável ao run6), a Orange (atacante .102) e 3 placas Zenoh com o firmware do run5/run7 (mapa COM↔placa↔IP na memória run7-d1r2-launch). Conferir pelo watchdog e pelo sink.
2. Compilar no Pi (gcc 14, aarch64, sem internet): copiar `zenoh-pico/` do WSL, `cmake -DBUILD_SHARED_LIBS=OFF` e o binário estático; copiar para `~/attacks/bin/` na Orange.
3. `configs/gen_campaign_3d.py`: `ZENOH_PROTO_COUNTS` com os binários novos (mesmas 88 janelas e contagens do run6).
4. `ONLY_PROTO=1 arm_campaign.sh "<T0>" 12 zenoh` (12 h; lembrar que o `arm_campaign.sh` não reenvia o `orchestrator.py`).
5. Copiar os pcaps e os rótulos → `processing/run_pipeline.sh zenoh` → `clean_dataset.py --scenario D1` (TCP 7447 já é "Zenoh (TCP 7447)").
6. Gêmeo emulado: `nsv6-zenoh.env` com os binários novos em `d2/attacker:v6` e as taxas calibradas contra o físico novo (P5 repetido) → `NetSecBed-wifi-v2`.

**Sem as placas:** opção (i) da D4. A v6 mantém os ataques atuais (o par físico existe), e o artigo usa a redação corrigida da V03 ("raw UDP senders … no INIT/OPEN … State targeted = intenção do NetSecBed"). A versão com sessão pode existir só no emulado como extensão, sem nenhuma afirmação de fidelidade.

### 4.3 D1-r3 (opcional, item 7)

A mesma campanha congelada de 36 h por protocolo (`configs/frozen/campanha-*-36h-classic.yaml`), como o run7: ~3,5 dias com a preparação, a troca de fase XRCE→Zenoh e a extração. Dá um alvo nunca visto por nenhuma versão, a única forma de validar uma v6.1 pós-hoc.

---

## 5. (e) Riscos

| Risco | Efeito | Mitigação |
|---|---|---|
| A Vultr também tem pausa ou steal (steal máx. 12 % no D3; o hipervisor se apresenta como "Microsoft") | o artefato do item 1 reaparece, menor | P0 com carga; sentinela em todas as fatias; critério de silêncio no aceite; regra de recuo do P |
| Hosts ocupados pelo ScientistTwo (10/12: contêiner `d2/xai` com o `harness.py` rodando na Vultr) | CPU disputada → atraso no tempo dos pacotes | D7: fila de análise parada nos hosts de captura; `docker ps` vazio como pré-condição no `preflight` |
| OVH: espelho apt bloqueado, ou reboot para o kernel 155 sem o extra | sem hwsim | instalar os dois `linux-modules-extra`; se falhar, cair para S1 (+15 h) |
| Host como fator de confusão (S2) | XRCE e Zenoh em hosts diferentes | D2 e D3 do mesmo protocolo no mesmo host; fatias de controle cruzado; declarar no artigo |
| Opção C (broker cabeado) quebra calibrações herdadas | DF_DOWNLINK, RTT e reconexões mudam | só adotar se o P6 passar em todos os critérios; senão, B |
| Opção B "ajusta demais" a separabilidade | crítica de calibração por classe | a curva depende da taxa oferecida, não do rótulo; ajustada só nas janelas de calibração; separabilidade aceita numa faixa larga [0,60; 0,90] |
| Opção A dá separabilidade ~0,5, abaixo do físico | Heavy mais rápido que no físico | aceitável com DoS unido; registrar como limite |
| Buffer de 256 KB mexe no Scan ou no DoS | regressão | P3 com 3 e 10 nós antes de congelar |
| Emendas (fuso, bordas, fluxos fundidos) | contagens erradas silenciosas | folga ≥ 20 s + corte por janela + `fix_flood_labels.py` + "inseridos" por rótulo + `verify_v6.py` |
| Disco (inundação do NetSecBed Zenoh ~13 GB × 3) | rodada parada no meio | `KEEP_VPCAP=0`; o Zenoh na Vultr; `preflight` exige ≥ 60 GB livres |
| Deriva de código entre hosts (nada commitado, VMs sem git) | rodadas com código diferente | md5 no `preflight` e no manifesto; tarball do código congelado com SHA-256 em `rodada_*.tgz` |
| A v6 transferir pior que a v5 | "regressão" aparente | é o custo do protocolo cego; o PREREG obriga a publicar; a comparação v5×v6 de rede (3.4) explica as diferenças |
| MitM continua o original | MitM D2-wifi→D1 fica perto de 0 | decisão de 04/12; julgar pela assinatura; fora do aceite |
| Diferenças do ESP32 (lwIP) que o Linux não imita (pausas longas, sessões refeitas em ~10 % no Zenoh físico) | `max_piat` do Benign ainda difere | fora do escopo 1–7; critério de 3.3 só exige que o artefato da VM some; calibrar reconexões do Zenoh fica como v7 |
| Item 6 sem placas | NetSecBed Zenoh continua sem sessão | D4 (i) com o texto corrigido; trilha v2 quando as placas voltarem |
| Erros de operação conhecidos (pkill no próprio shell; nome do daemon de AP na linha de comando; `rclone move` de pasta) | rodada morta ou arquivo perdido | lista de cuidados em 2.5; jobs destacados; nada de Drive |

---

## 6. Cronograma (relógio, S2)

| Etapa | Duração | Onde |
|---|---|---|
| Fase 0: código (2.3) + revisão + testes locais (`py_compile`, `bash -n`, campanha gerada) | ~1 dia | local |
| Fase 1: provisionamento (Vultr imagens Zenoh; OVH hwsim + setup) | ~3 h | Vultr, OVH (em paralelo com o P0) |
| Fase 2: pilotos P0–P5 (+ P6 se a D3 for sim) | ~7–8 h (+2 h) | Vultr (P2 e P5 Zenoh), OVH (P3 XRCE) em paralelo |
| Fase 3: congelamento (`PREREG.md`, md5, imagens) | ~1 h | local |
| Item 3: relimpeza do D1 Zenoh | ~20 min | Linode (em paralelo) |
| Fase 4: capturas | ~28–31 h | Vultr ∥ OVH |
| Montagem + `verify_v6.py` | incluída na Fase 4 (~40 min por rodada) | nos hosts |
| Fase 6: análise cega (transferência, SHAP, teto de Bayes, relatório) | ~6–8 h | Linode + OVH + Vultr, depois das capturas |
| **Total** | **~3,5 dias** (S1: ~4,3 dias) | |

---

## 7. O que entra no texto do artigo a partir da v6 (para não repetir a V04/V05/V20/V21/V23/V25)

- Host de captura, kernel, hipervisor e o resultado do teste de congelamento de cada host (dos manifestos).
- O modelo de atraso do DoS do Zenoh, igual para Heavy e Light, e a separabilidade medida contra a física.
- O RTT de handshake medido (P1), por tipo de janela, no lugar de "1,16 + 0,33".
- `ZENOH_UDP` e `BROKER_IP2_OCT` iguais em D2 e D3; o NetSecBed com `ZENOH_UDP=1`, como no run6.
- O protocolo de avaliação cego (3.6) e a frase da V05.
- O XRCE com DoS+Scan unidos e o teto de Bayes (V06).

---

## 8. Arquivos citados

- Este plano: `docs/v6/PLANO-V6.md`. A criar na execução: `docs/v6/PREREG.md`, `docs/v6/janelas-calibracao.csv`, `docs/v6/QUALIDADE-*.md`, `d2-emulation/wifi/scenarios/v6/*.env`, `d2-emulation/wifi/sentinel_stall.sh`, `processing/verify_v6.py`, `d2-emulation/images/attacker/Dockerfile.v6` (= imagem `unified` + orquestrador v6).
- Código: `d2-emulation/wifi/{wifi_round.sh,wifi_finalize.sh,recap_extra.sh,run_wifi.sh,d2_wifi_full.sh,topo_wifi.py,accept_slice.sh,preflight.sh,reextract_split.sh,discpoison_prober.py}`, `d2-emulation/{gen_campaign_emu.sh,process_emu.sh,merge_slices.py}`, `d2-emulation/images/attacker/orchestrator_emu.py`, `processing/{splice_windows.py,clean_dataset.py,label_flows.py,relabel_mitm.py,fix_flood_labels.py,split_pcap_windows.py,pad_frames.py,transfer_xai.py,regen_mitm_v2.sh,verify_v3.py}`, `docs/problemas-v5/{q1b_janelas.py,q4_vetores_identicos.py,diag-0812/stall.py,diag-0812/silence2.py}`.
- Linode: `/root/runs/d2-wifi-v3/` (+ `rodada.env`, `MANIFEST.json`, `tempos.log`), `/root/analise/{v3_recapturas.sh,v3_finalize.sh,v4_finalize.sh,v5_fz_finalize.sh,recap.sh,dos_pilot.sh}`, `/root/runs/d3-zenoh/{final_d3.sh,dosrtt_d3.sh,d3-zenoh-dosrtt.env}`, `/root/runs/ns-zenoh/refinalize_fix.sh`, `/root/build_wmd_bigbuf.sh`.
- Vultr: `/root/runs/d2-wifi-v5/recap_v5.sh`, `/root/testbed-d2wifi/d2-emulation/wifi/scenarios/d2v5-xrce.env` (só existe na Vultr), `/root/runs/{d3-xrce,ns-xrce}`, `/opt/wmediumd-bigbuf/wmediumd`.

---

## 9. Medições feitas para este plano (10/12/2026, só leitura)

### 9.1 RTT de handshake (item 4)

SYN-ACK do broker → primeiro ACK puro do atacante, mesma porta, medido no pcap do broker (`tcpdump` + `awk`, com `nice` na Linode):

| Captura | n | p10 | p50 | p90 |
|---|---|---|---|---|
| Físico run5, 19:00–20:00 de 04/11 (janela de Fuzzing às 19:17 + Scan) | 2.054 | 1,61 ms | **2,61 ms** | 15,26 ms |
| Emulado v3/v5 Zenoh, fatia 1 (`WIFI_RTT_MS=0.33`, Linode) | 2.283 | 1,21 | **1,87** | 2,47 |
| Emulado v3/v5 Zenoh, fatia 2 | 2.284 | 1,24 | **1,77** | 2,40 |
| Referência do código (`gen_campaign_emu.sh`): run5 inteiro, 6.470 conexões | — | 1,57 | 1,69 | 5,77 |

Leitura: o RTT emulado com 0,33 ms fica em ~1,8 ms, não em 1,16 + 0,33 = 1,49 ms (V25). Portanto o meio emulado contribui ~1,45–1,55 ms, e não 1,16. O físico depende muito do tipo de janela (1,69 no geral; 2,61 na hora com Fuzzing) e tem cauda longa, que o emulado não tem. Por isso o P1 compara **por tipo de janela**. A medição emulada é da Linode: o congelamento pode inflar a cauda, mas não deve mudar muito o p50.

### 9.2 Hosts

- Linode: 85 GB livres; kernel 6.8.0-149; sem rodada em curso.
- Vultr: 221 GB livres; hwsim presente (`/lib/modules/6.8.0-151-generic/…/mac80211_hwsim.ko.zst`, módulo carregado); `/opt/wmediumd-bigbuf/wmediumd` presente; imagens só do XRCE + `attacker:unified`, `analysis`, `processing`, `xai`; **um contêiner `d2/xai` do ScientistTwo rodando**; md5 de `topo_wifi.py` (076e1c2a…) e do orquestrador (6c3d0454…) iguais aos locais.
- OVH: 86 GB livres; kernel 6.8.0-106 sem hwsim; `linux-modules-extra` disponível para o 106 e para o 155; sudo sem senha; o Docker exige sudo.

### 9.3 Custo das fatias

Na seção 2.4 (`vps_stats.sh` das rodadas v3, D3 Zenoh e D3 XRCE).
