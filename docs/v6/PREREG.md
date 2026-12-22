# PREREG da v6: CONGELADO em 11/12/2026

**Estado: CONGELADO. As 6 rodadas estão prontas para captura (preflight 12 de 12 PRONTO, impressão digital `125fede4af55`).**

Congelado em 2026-12-11T21:15Z. Papel: congelamento (PLANO-V6 §2.7, Fase 3). A partir daqui **nenhum parâmetro muda**: cenários, código, imagens e critérios são os desta página. Mudar qualquer um deles depois deste ponto exige um PREREG novo e invalida as rodadas já capturadas com o antigo.

**Como ler a versão congelada.** Este arquivo guarda duas camadas:
1. **O que vale:** a §0 (quadro), a **§0A (valores finais)**, a §8 (decisões do portão), a §8A (limites), a §9 (aceite), a §10 (avaliação) e o bloco `json criterios-v6` da §11, que é o único trecho lido pelo `processing/verify_v6.py`. O bloco sai com **`"congelado": true`**.
2. **O registro de como se chegou aqui:** a §3 (pilotos P0–P7), as tabelas da §6 e da §7 (estado de antes da fase 2) e a §8.4 (tabela de pendências de antes do portão) ficam como foram escritas. Onde esse registro ainda descrever algo como "PENDENTE", "reprova", "não aplicado" ou "falta", **prevalece a §0A**: o item foi fechado por uma decisão da §8 ou pela refação R1–R4 (`pilotos/P7-vultr.md`, seção "Resultado da refação").

Nada foi capturado antes deste congelamento (nenhuma rodada de 3 h; só pilotos curtos). O **D1-r2 não foi lido** por nenhum piloto, por nenhuma calibração e por nenhuma etapa desta página. Nada foi para o git nem para o Drive. A versão anterior, não congelada, está em `docs/v6/PREREG.md.pre-congelamento` (SHA-256 `80cf97568c7abedb17e419b883aa9cd6a959160c57f91874c30aa6f8efac7141`). O SHA-256 desta versão é o que entra no manifesto de cada rodada (`manifest_v6.py` lê `docs/v6/PREREG.md`).

---

## 0. Quadro: rodadas, host e estado

| Rodada (cenário) | Host (S2) | P por lote | Pronta? | Como os bloqueios fecharam (§8 e §0A) |
|---|---|---|---|---|
| D2-wifi-v6 Zenoh (`d2v6-zenoh.env`) | Vultr | 6 | **SIM** | B1, B2 (0,95 ms; L1, L2), B3 (opção C; L5, L6), B4 (cabo; L7), B5 (2790), B7 (hold), B9 (150000) |
| D3-wifi-v6 Zenoh (`d3v6-zenoh.env`) | Vultr | 4 | **SIM** | os mesmos do D2 Zenoh |
| NetSecBed-wifi-v6 Zenoh (`nsv6-zenoh.env`) | Vultr | 4 | **SIM** | B1, B2, B8 (taxas p5b, cabo, 2º IP 110; L10) |
| NetSecBed-wifi-v6 XRCE (`nsv6-xrce.env`) | Vultr | 4 | **SIM** | B1, B2, B8 (cabo; L8, L9) |
| D2-wifi-v6 XRCE (`d2v6-xrce.env`) | OVH | 4 | **SIM** | B2 (3,65 ms; L3), B4 (`DF_DOWNLINK=3400,500,15`; L7), B5 (2710), B6 (laço), B7 (hold), B9 |
| D3-wifi-v6 XRCE (`d3v6-xrce.env`) | OVH | 3 | **SIM** | os mesmos do D2 XRCE |

A Linode fica como host de **análise** (o hipervisor dela congela 100–500 ms; decisão do Douglas de 10/12, §2) e não captura.

---

## 0A. Congelamento: valores finais (prevalece sobre o texto anterior ao portão)

### 0A.1 O que foi feito entre o portão e o congelamento (refação R1–R4, 11/12 20:20–21:10 UTC)

Relatório completo: `pilotos/P7-vultr.md`, seção "Resultado da refação". Os critérios de cada item foram escritos antes da execução.

| Item | O que mediu | Resultado | Decisão |
|---|---|---|---|
| **R1** (B7) | listener "hold" nas portas 22 e 8080 dos brokers emulados (lê até o outro lado fechar; não manda FIN) | aplicado no `topo_wifi.py` (`3290f708…`), igual nos 4 lugares | **aplicado** |
| **R2** Vultr | Scan Zenoh pelo gerador, `SCAN_MAX_RATE=2790` | 310.337 fluxos por janela (1,0001× o D1-cal); UDP 7447:7446 31:31; portas 22, 8080 e 7447 com 100 % 3×1 e 0 FIN do broker | **passa** |
| **R2** OVH | Scan XRCE, `SCAN_MAX_RATE=2710`, portas 22 e 8080 | 100 % 3×1, 0 FIN; 239.962,5 TCP por janela (0,960× pela referência por fluxos, 0,973× pela referência por sondas no pcap) | **passa** |
| **R3** Linode | reconexões do XRCE no D1-cal, medidas no pcap nas 42 janelas de DiscoveryFlood do treino | **27,95 por janela** (mediana 28; desvio 2,46; 22–33) | referência secundária do R4 |
| **R4** OVH | `DF_DOWNLINK` do XRCE com o broker no cabo: 2700, 3200, 3400 | razão primária (anúncios curtos por nó ÷ 18,42) e secundária (reconexões no pcap ÷ 27,95): 2700 → 1,149 e 1,127; 3200 → 1,032 e 1,020; **3400 → 0,986 e 0,966** | **`DF_DOWNLINK=3400,500,15`** (regra escrita antes: OVH decide; entre os que passam [0,90; 1,10] nos dois, a primária mais perto de 1,00) |

Antes disso, na Fase 2: `pilotos/P7-ovh.md` confirmou na OVH o laço novo do `hping3` (B6: 1.769 pps para o alvo de 1.770; antes 2.046) e o teto do Scan do XRCE (B5).

### 0A.2 Decisões tomadas no congelamento, onde o portão deixou em aberto (Claude, 11/12; §8.3 itens 2 e 6)

O Douglas autorizou destravar a v6 em 11/12 à noite ("destravar a v6 com as correções"). As escolhas abaixo foram feitas por mim, sem ler o D1-r2 e sem classificador, e ficam registradas aqui para revisão:

1. **`PROTO_EGRESS_RATES` do `nsv6-zenoh` = taxas do `nsv6-zenoh-p5b.env`** (`proto_fuzzer` 3163, `attack_memory` 1271, `attack_fragbomb` 76300, `attack_keepalive` 4509, `attack_sequence` 3677, `attack_timestamp` 2299 kbit). É a variante pilotada (P5) mais próxima do D1-cal. O Memory segue como limite L10.
2. **`FLOOD_RTT_MS=0.95` nos dois `nsv6-*`.** No Zenoh é o `WIFI_RTT_MS` do protocolo (B2). No XRCE o P5 mostrou que este parâmetro não é a alavanca do UdpDos; 0,95 é a variante pilotada mais próxima, e o UdpDos segue como limite L8.
3. **Scan em ritmo fixo:** `SCAN_MIN_RATE = SCAN_MAX_RATE = 2710,2790` nos quatro cenários clássicos (XRCE usa 2710, Zenoh 2790), como nos pilotos R2.
4. **`BROKER_LISTEN_TCP=1` só nos quatro cenários clássicos.** As campanhas do NetSecBed não têm Scan.
5. **B10 item 19:** o critério (c) do aceite por fatia fica com a amostragem do socket pela sentinela, que é o que o código faz e o que os pilotos usaram.
6. **Como a rodada trata uma linha que é limite (§8.3 item 2):** campo aditivo `limites` no JSON da §11. O `verify_v6.py` marca **"LIMITE Ln"** em vez de "REPROVOU" só nas linhas que casam com um item da lista (perfil, protocolo e expressão). Uma linha reprovada que não casa com nenhum limite continua "REPROVOU". O relatório conta os limites à parte; `vale_como_aceite` continua exigindo 0 reprovação e 0 não avaliada. L4 e L11 são limites de texto (sem linha no verify).

### 0A.3 Cenários congelados (`d2-emulation/wifi/scenarios/v6/`)

Gravados por `docs/v6/congelamento/congela_cenarios.py`; originais em `<cenário>.env.orig-v6fase2`. Nenhum marcador `<Pn>` sobra. md5 iguais no WSL, na Linode, na Vultr e na OVH.

| Cenário | md5 de antes | md5 congelado |
|---|---|---|
| `d2v6-xrce.env` | `3a6641965b84edc67caaca6d6be5937d` | `ddf8bf8c6c03582257d8c26bfe3e3834` |
| `d3v6-xrce.env` | `909412564f4ea89a69fa5c86a7943afc` | `f3504a03d37f20fc1b0f49cefaba4f91` |
| `d2v6-zenoh.env` | `6b363be2bf313eed7d7d957474197c9d` | `49e32bdb51fb2b64bb689286a0acd2eb` |
| `d3v6-zenoh.env` | `de92a790c917157ed2c45b7951b603a1` | `1c334c0d9bf0eef625ad5cac6f06183b` |
| `nsv6-xrce.env` | `661e4137150648630085dd15db36313f` | `b57ce38d167e76a1ee90bdbfc7b09824` |
| `nsv6-zenoh.env` | `66317b78d793c0118818d118d081384f` | `760ed623542d0f0f14b7538b745f0330` |

| Parâmetro | `d2v6`/`d3v6-xrce` | `d2v6`/`d3v6-zenoh` | `nsv6-xrce` | `nsv6-zenoh` |
|---|---|---|---|---|
| `WIFI_RTT_MS` | 3.65 | 0.95 | 3.65 | 0.95 |
| `WMD_NL_RCVBUF` | 262144 | 262144 | 262144 | 262144 |
| `BROKER_WIRED` | 1 | 1 | 1 | 1 |
| `BROKER_IP2_OCT` | 110 | 110 | 110 | 110 |
| `ZENOH_UDP` | 0 | 0 | 0 | 1 |
| `BROKER_LISTEN_TCP` | 1 | 1 | ausente | ausente |
| `SCAN_MIN_RATE` = `SCAN_MAX_RATE` | 2710,2790 | 2710,2790 | — | — |
| `DF_DOWNLINK` | **3400,500,15** | 2700,500,15 | — | — |
| `DOS_PPS_HEAVY` / `DOS_PPS_LIGHT` | 1770 / 476 | 1797 / 477 | — | — |
| `FLOOD_ROTULOS` / `SPLICE_SPECS` | vazios (DoS in-band) | vazios (opção C, in-band) | UdpDos na inundação | FragBomb, Keepalive, Sequence e Timestamp na inundação |
| `PROTO_EGRESS_RATES` | — | — | `attack_udp_dos` 3729 kbit | taxas p5b (0A.2 item 1) |
| `FLOOD_RTT_MS` | — | — | 0.95 | 0.95 |
| `DISCPOISON_NO_RESPONDER` | — | — | 1 | — |
| `SIL_VOLTA_MIN_N` (aceite) | 3 | 3 | 3 | 3 |

### 0A.4 Código, imagem e hosts

Seis arquivos mudaram na fase 2 (aditivo; o anterior está em `<arquivo>.orig-v6fase2`). md5 iguais no WSL, na Linode, na Vultr e na OVH.

| Arquivo | Mudança | md5 de antes | md5 congelado |
|---|---|---|---|
| `d2-emulation/gen_campaign_emu.sh` | B5: `SCAN_MAX_RATE` (teto do Scan) | `36fef783a017a5433661a657dea8c6d3` | `4dd95e71ca649a125d5a47d0f66b31bf` |
| `d2-emulation/images/attacker/orchestrator_emu.py` | B6: laço do `hping3` no ritmo pedido (`_hping_paced`) | `f969d8d9da18696e5ab24c45a9e45fe6` | `fded2d8c544915e8f01982c8e0ea5df6` |
| `d2-emulation/wifi/topo_wifi.py` | B7: `BROKER_LISTEN_TCP=1`, listener "hold" em 22 e 8080 | `4dca60c2f8b076202d7df9e28e39840b` | `3290f7089a04af4eeeb66f6d130a3337` |
| `d2-emulation/wifi/preflight.sh` | B12 (a): `rmem_max` e traços conferidos no preflight | `148112dfb40b0aa1d40e3da8a4fd8696` | `32e21dc8819ea911c8dbc94786721033` |
| `processing/verify_v6.py` | B11 (faixa do DoS Zenoh só pela ref-cal) + lista `limites` | `164df0a64abbbe31376078e6ea568fe5` | `f057e4a8ad3984d570bf2494a5c2a6b0` |
| `d2-emulation/wifi/diag/accept_v6.py` | B10 item 17: cauda da sentinela vira aviso | `774391f0ce09f53366c73dec15ba4f73` | `afe1de5e022d2a02b575e1e32caa1d16` |

O `topo_wifi.py` passou ainda por um estado intermediário (`8a8700bb710c67ba168d028270ffbbfa`, listener que fechava com FIN; guardado em `topo_wifi.py.orig-v6fase2-p7hold`).

- **Impressão digital do código** (29 arquivos do `preflight.sh`): **`125fede4af55`**, igual na Vultr, na OVH e no WSL (antes da fase 2: `d9359d5e5145`).
- **Imagem `d2/attacker:v6`** (orquestrador `fded2d8c…` dentro): `sha256:29f2d226426be460b43726aff716fd9d7d0546689146e1726b4e551ca1ab9885`, igual na Linode, na Vultr e na OVH. As outras imagens não mudaram (§7).
- **Preflight com `PREFLIGHT_CONGELADO=1`:** **12 de 12 PRONTO** (6 cenários × Vultr e OVH). Saídas em `docs/v6/provisionamento/preflight-congelado/{vultr,ovh}/`.
- **Vultr:** kernel 6.8.0-151, `net.core.rmem_max=16777216` **só em tempo de execução** (conferir antes de cada lote; some no reboot), 211 GB livres. **OVH:** kernel 6.8.0-106 (**não reiniciar** até o fim da v6; o próximo boot traria o 6.8.0-155), `rmem_max` persistente, 79 GB livres.
- **Referências:** `docs/v6/janelas-calibracao.csv` md5 `c7a7cf8967cf5228325b37bd31ac34d7`, SHA-256 `93cf0cb4e0cbe43c88db92be9ec78d34cabe47442746f0c2809205963fc6f6eb`. Métrica do XRCE (B13): `research/contexto-temporal/dos-scan/RECOMENDACAO.md` SHA-256 `5caf981ecff8433746828034a1b204d967631c8816b77c9bb81e611e75a8d09f`; módulo `mods/ds_taxa_so_origem.py` SHA-256 `8cd8c9f9cbec2ee13fd534b25500906fdeda3fcd991be5274fed17881b819e32`.

### 0A.5 Limites lidos pelo verify (lista `limites` do JSON da §11; texto de cada um na §8A)

| Limite | Perfis | Protocolo | Linhas do relatório que viram "LIMITE" |
|---|---|---|---|
| L1 | D2, D3 | Zenoh | RTT do Scan: p10 e p50 |
| L2 | D2, D3 | Zenoh | RTT do RoguePublisher: p10 e p50 |
| L3 | D2, D3 | XRCE | RTT do Scan: p10 |
| L5 | D2, D3 | Zenoh | DoS-Heavy: SYN-ACK retransmitido; fluxos com mais de 3 pacotes |
| L6 | D2, D3 | Zenoh | SYN→RST: p90 do Heavy e do Light, p50 do Heavy |
| L7 | D2, D3 | XRCE e Zenoh | DiscoveryFlood: caudas por fluxo longo; mediana de pacotes da cauda |
| L8 | NetSecBed | XRCE | UdpDos: pacotes e fluxos por janela |
| L9 | NetSecBed | XRCE | EntityFlood: pacotes por janela |
| L10 | NetSecBed | Zenoh | Memory: pacotes por janela |

L4 e L11 não têm linha no verify e ficam só no texto do artigo (§8A).

### 0A.6 Lançamento (Fase 4)

Base `/root/runs/v6` em cada host; `wifi_round.sh <cenário> <base>`; `MAX_TRIES=2`; sentinela `sentinel_stall.sh`.

- **Vultr:** `d2v6-zenoh` (P = 6) → `d3v6-zenoh` (P = 4) → `nsv6-zenoh` (P = 4) → `nsv6-xrce` (P = 4).
- **OVH:** `d2v6-xrce` (P = 4) → `d3v6-xrce` (P = 3).

Depois de cada rodada: aceite por fatia, `wifi_finalize.sh`, `clean_dataset.py` e `verify_v6.py` com `--rtt-csv`. A avaliação com o D1-r2 (cego) só abre **uma vez**, depois do aceite das seis rodadas (§10). Nada vai para o Drive nem para o git.

---

## 1. Como ler este arquivo

- O `processing/verify_v6.py` lê só o primeiro bloco cercado por três crases com o rótulo `json criterios-v6` (§11). O resto é texto para gente.
- "D1-cal" = janelas de calibração do D1: split `train` do `GroupShuffleSplit` 70/30 por janela, `XAI_SPLIT_SEED=20261210`, família limpos, gap 150000 ms. Arquivo `docs/v6/janelas-calibracao.csv`, md5 `c7a7cf8967cf5228325b37bd31ac34d7` (gerador `docs/v6/calibracao/gera.sh`; a variante de 60000 ms está ao lado). **O D1-r2 não foi lido por nenhum piloto.**
- Cada valor desta página aponta para o relatório do piloto onde o critério foi escrito **antes** da execução. Esses relatórios estão em `docs/v6/pilotos/`. Os dados estão em `docs/v6/pilotos/dados/` (Vultr) e `docs/v6/pilotos/dados-ovh/` (OVH). As ferramentas e os md5 delas estão em `docs/v6/pilotos/ferramentas/MD5SUMS`.
- SHA-256: a última linha deste arquivo traz o SHA-256 de todas as linhas **antes** dela (`head -n -1 docs/v6/PREREG.md | sha256sum`). O SHA-256 do arquivo inteiro está em `docs/v6/PREREG.md.sha256`.

---

## 2. Decisões já tomadas (Douglas, 10/12) e desvios do plano

| Decisão | Origem | Efeito no plano |
|---|---|---|
| **Usar as 3 VMs, mas capturar só onde passa no P0.** Vultr (máx. 21 ms ocioso em 10/12) e OVH (2,6 ms) capturam. A **Linode congela** (131 ms medidos em 10/12, 3 eventos ≥ 100 ms) e é host de **análise**, nunca de captura | Douglas, 10/12 | Alocação **S2** (D1 do plano). O `preflight.sh` recusa a Linode (`PREFLIGHT_DENY_VENDOR=linode`) |
| **Alocação S2:** Vultr = Zenoh (D2, D3, NetSecBed) + NetSecBed XRCE; OVH = D2 XRCE + D3 XRCE | Douglas, 10/12 | §2.4 do plano, sem mudança |
| **Topologia: o broker físico liga ao AP por cabo.** O broker emulado é cabeado ao AP (`BROKER_WIRED=1`), com os nós e o atacante no Wi-Fi | Douglas, 10/12 (afirmação sobre o hardware; as placas estão desligadas, não deu para conferir ao vivo) | É a opção C do plano. O `configs/devices.yaml` (broker na `wlan0`, "cabo não usado") está **desatualizado** e contradiz isso; a correção do arquivo fica registrada como pendência de documentação, fora desta etapa |
| **Fix do DoS-Heavy × DoS-Light do Zenoh:** as duas classes capturadas com a **mesma** configuração e o **meio real** | Douglas, 10/12 | O 0,998 da v5 veio do Heavy capturado com `WIFI_MEDIUM=none` e do Light com o meio ligado |
| **Métrica do XRCE = contexto temporal, SEM fundir DoS+Scan** | Douglas, 10/12 ~22:30 | **Substitui** o §3.6 regra 6 e o item 8 do §2.2 do plano ("XRCE com DoS+Scan unidos"). A representação concreta sai de `research/contexto-temporal/dos-scan/RECOMENDACAO.md`, **criada em 11/12** (§8 B13; módulo `ds_taxa_so_origem`, SHA-256 do doc `5caf981e…`) |
| Nada de git, nada de Drive (nem a v6), não usar a safegrid-ai | Douglas, 08/12 e 11/12 | — |

Desvios do plano feitos pelos operadores, **todos decididos no portão de 11/12** (§8): gap de 150000 ms na lista de calibração, quando o §3.6 pede 60000 no clássico (B9, aprovado; §8.2); leitura do silêncio do P0 da Vultr só no intervalo útil (B1); fonte do critério (c) do aceite por fatia = amostragem do socket em vez da linha de log do wmediumd (B10 item 19; mantida, §0A.2 item 5).

---

## 3. Valores dos pilotos (medido × critério × decisão)

### P0, saúde do host

| Host | Medido | Critério | Decisão | Valor | Arquivo |
|---|---|---|---|---|---|
| **OVH** (`b3-16-2026-12-07-12-02`, KVM, EPYC-Milan 4 vCPU, kernel 6.8.0-106) | ocioso máx. 5,8 ms; 4 BSS × 3 nós benignos máx. 6,4 ms; 0 eventos ≥ 50 ms; steal p95 0 %; CPU p95 2 %; `silence2.py` 0 silêncio nas 4 fatias. Com o ataque do P3: máx. 15,2 ms, 0 eventos | máx. < 50 ms, 0 eventos ≥ 100 ms, steal p95 ≤ 5 %, 0 silêncio ≥ 200 ms | **PASSA** | **OVH apta.** P=4 (D2 XRCE), P=3 (D3 XRCE) | `pilotos/P0-ovh.md`; `dados-ovh/pilotos-ovh-resumo.tgz` (`p0-ovh/`, `p0-ovh-carga/`). A 1ª carga (sem os traços dos nós) é inválida e está separada como `p0-ovh-carga-INVALIDO-sem-traces` |
| **Vultr** (Broadwell 6 vCPU, hipervisor "microsoft", kernel 6.8.0-151) | ocioso máx. 29,8 ms; 6 fatias Zenoh cabeadas máx. 26,0 ms; 0 eventos ≥ 50 ms; steal p95 0 %; CPU p95 15 %. Silêncio: **9 lacunas de 0,51–1,69 s, todas 3,0–4,9 s antes do início da janela benigna** de cada fatia (subida da rede); 0 dentro do intervalo útil | o mesmo, com "todo silêncio conta" escrito antes | **pela letra, REPROVA no silêncio**; passa só com o recorte do intervalo útil, feito depois de ver os dados | **Vultr apta só se o Douglas aceitar o recorte (B1).** P=6 (D2), P=4 (D3, NetSecBed) | `pilotos/P0.md`; `pilotos/dados/P0/` |

Observação que sustenta o recorte, sem decidir por ele: o aceite por fatia da rodada (`accept_v6.py`) mede o silêncio só em `[t0_real, t_end_real]`, e as 6 fatias do P0 deram 0/h nele, com a sentinela sem pausa acima de 26 ms nos instantes das lacunas.

### P1, RTT do handshake (item 4)

| Protocolo | Referência D1-cal (p10/p50/p90 ms) | Medido | Critério (p50 ±0,2; p10 ±0,3) | Decisão | Arquivo |
|---|---|---|---|---|---|
| Zenoh, Fuzzing | 1,562 / 1,660 / 2,459 (n = 17.753) | com `WIFI_RTT_MS=0,95`: 1,563 / 1,758 (n = 2.263) | p50 +0,098; p10 +0,001 | passa | `pilotos/P1.md`; `dados/P1/A`, `dados/P1/B` |
| Zenoh, Rogue | 1,519 / 1,875 / 6,314 (n = 11) | n = 1 handshake na janela | — | **inconclusivo** | idem |
| Zenoh, Scan (só porta 7447; as portas 22 e 8080 estão fechadas no broker emulado) | 8,04 / 12,02 / 16,76 (n = 180) | nmap livre: 10,38 / 27,82 / 43,84; ritmo fixo (`--max-rate`, L6): 1,46 / 1,97 / 13,1 | fora nos dois sentidos | **REPROVA** | `dados/P1/porta-scan/rtt-scan-zenoh-por-porta.csv`, `L5-rtt-det.csv`, `L6-rtt-det.csv`, `portas-broker-zenoh.txt` |
| XRCE, Scan (portas 22/8080 abertas **só no piloto**) | 2,885 / 3,889 / 6,073 (n = 288) | `WIFI_RTT_MS=0`: 0,238 / 0,262 / 0,323; `WIFI_RTT_MS=3,65`: 3,894 / 3,936 / 4,043 | p50 +0,047 (ok); p10 **+1,009** | **REPROVA no p10** | `pilotos/P1-xrce-ovh.md`; `dados-ovh/d1cal-xrce.json`; tgz (`p1-xrce-rtt0`, `p1-xrce-rtt365`) |

**Nada congelado.** `WIFI_RTT_MS` precisa ser **por protocolo**: 0,95 é o valor provisório do Zenoh (só o Fuzzing confirma) e 3,65 é o valor medido do XRCE (o p50 acerta, o p10 erra, porque o RTT emulado é estreito e o netem fixo só o desloca). Nenhum valor único de `WIFI_RTT_MS` acerta o Scan do Zenoh sem estragar o Fuzzing, que usa a mesma porta 7447. Os cenários ainda têm 0,33, o valor da v5. Decisão: B2.

### P2, DoS do Zenoh (item 2), opção C (broker no cabo, meio ligado, Heavy e Light na mesma fatia e com a mesma configuração)

| Item | Medido | D1-cal (D1 inteiro) | Critério | Decisão |
|---|---|---|---|---|
| Taxa Heavy / Light | 0,986× / 0,997× | — | ≥ 0,97× | passa |
| SYN-ACK retransmitido, Heavy | **1,220 %** dos handshakes (7.780 / 637.771, conferido pelo ISN com `retx_seq.py`); Light 0,00 % | 0,04 % / 0,05 % | ≤ 1 % | **REPROVA** (Heavy) |
| SYN→RST p10/p50/p90 Heavy | 2 / 4 / **31** ms | 2/3/9 (2/4/18) | [1,5; 2,5] / [2,5; 4,5] / [8,5; 18,5] | **p90 reprova** |
| SYN→RST p10/p50/p90 Light | 1 / 2 / **2** ms | 1/2/7 (1/2/11) | [0,5; 1,5] / [1,5; 2,5] / [6,5; 11,5] | **p90 reprova** (cauda curta) |
| Separabilidade H×L (melhor limiar único) | **0,800** | 0,774 (0,757); físico 0,76/0,85; v5 0,998 | [0,60; 0,90] | passa, **mas por erros que se compensam**: Light ≤ 2 ms 98,7 % × 70,3 %; Heavy > 2 ms 61,3 % × 84,6 % |
| Fluxos com > 3 pacotes (linha "fundidos" do §3.3) | Heavy 1,22 % | 0,04 % | ≤ 0,1 % | reprova pela letra; a causa é a **mesma** retransmissão (fusões de verdade: 7, 0,001 %) |

Arquivos: `pilotos/P2.md`; `dados/P1/B/B-zenoh/` (`analise.json`, `rtt.csv`); `dados/P2/heavy-pacotes-por-fluxo.txt`; `dados/P1/porta-scan/retx_seq-B-zenoh.txt`. **A opção C reprova** em 2 dos 4 itens. Pelo §2.6/§5, cair para a B, que roda o DoS com o meio desligado e contraria a decisão de 10/12 (meio real). **Nada congelado.** Decisão: B3.

### P3, buffer de 256 KB do wmediumd e lugar do DoS-Heavy XRCE (OVH)

| Item | Medido | Critério | Decisão |
|---|---|---|---|
| Fuzzing XRCE, N=3 (4 BSS) e N=10 (3 BSS) | 100 % das rajadas com 50 pacotes; **0 descarte no netlink** nas 8 fatias; `pedido=262144`, `rb=524288` | ≥ 99 % e 0 descarte | **PASSA** |
| Scan XRCE com `SCAN_MIN_RATE=2350`, N=3 | 1,70–1,78× o D1-cal | ≥ 0,88× | passa o piso, mas **excede**; ver B5 |
| DoS-Heavy XRCE in-band, N=3 e N=10 | 2.036–2.064 pps (1,15–1,17×) | ≥ 0,97× | **PASSA** (o meio carrega mais que o alvo de 1.770) |

**Congelado:** `WMD_NL_RCVBUF=262144` em todas as fatias de todos os cenários. **Congelado:** DoS-Heavy XRCE **in-band** (`FLOOD_ROTULOS=` e `SPLICE_SPECS=` vazios) em `d2v6-xrce.env` **e** `d3v6-xrce.env`. Dois defeitos achados, que bloqueiam a Fase 4: o laço do `hping3` não converge na OVH (B6) e o Scan com o broker no cabo passa do físico (B5). Registro sem critério: com N=10, o wmediumd ainda descarta quadros no netlink nas janelas de **Scan** (400 a 7.850 por fatia); nas de Fuzzing, 0. Arquivos: `pilotos/P3-ovh.md`; tgz (`p3-n3-4bss`, `p3-n3-4bss-real`, `p3-n10-3bss`).

### P4, paridade de configuração (Vultr)

| Item | Medido | D1 | Critério | Decisão |
|---|---|---|---|---|
| HELLO do zenohd | 2 locators TCP (`.101`, `.110`) | 2 locators TCP | mesmo nº | **PASSA** |
| Scan Zenoh UDP 7447:7446 | 1,00 (37,5:37,5; 39:39) | 1,00 (31:31) | [0,8; 1,25] | **PASSA** |
| Anúncio do Agent XRCE | 634 B, de `.101` e `.110` | 634 B, 2 IPs | 634 B, 2 IPs | **PASSA** |

**Congelado:** D2 e D3 Zenoh com `ZENOH_UDP=0` e `BROKER_IP2_OCT=110`; XRCE (D2, D3, NetSecBed) com `BROKER_IP2_OCT=110`. **Pendente:** `BROKER_IP2_OCT` do NetSecBed Zenoh (recomendado 110 por evidência indireta, porque não há pcap Zenoh do run6; B8). Arquivos: `pilotos/P4.md`; `dados/P4/hello-piloto.txt`.

### P5, NetSecBed (Vultr, broker no cabo em todas as fatias)

| Item | Medido | Critério | Decisão |
|---|---|---|---|
| UdpDos XRCE (`FLOOD_RTT_MS` 0,33 / 0,95 / 2,0; e sem teto) | fluxos 0,65× / 0,85× / 0,65× / 0,83×; tentativas por socket 16,0 / 12,2 / 15,9 / 24,9 (físico 9,99) | tentativas ±1 **e** fluxos 0,8–1,25× | **REPROVA em todas**. Quem domina é o teto tbf de 3729 kbit, não o atraso |
| DiscoveryPoison (sonda física de 70 B, atacante mudo) | moda 70 B; 100 % sem resposta; 51 fluxos (1,00×); pacotes 0,885× | 70 B, sem resposta | **PASSA** |
| Taxas XRCE | FragmentAbuse, MalformedInject, SessionHijack, TimeDesync 0,99–1,00×; **EntityFlood 0,72×** (ida 0,94×, **volta 0,10×**) | 0,85–1,15× | EntityFlood **reprova** pela resposta do Agent, não pela taxa |
| Taxas Zenoh (total de pacotes, como pré-registrado) | taxas da v5: Memory 0,43×, ProtoFuzz 0,52×, FragBomb 0,59×, Sequence 1,25× reprovam; Keepalive 1,13× e Timestamp 0,96× passam. Taxas corrigidas (1 janela cada): ProtoFuzz 3163 kbit 0,86×, FragBomb 76300 1,10×, Sequence 3677 1,09× | 0,85–1,15× | passam no total, exceto Memory. **Separando ida e volta**, FragBomb (ida 1,44×, volta 0,74×), Keepalive (1,36×, 0,67×) e Sequence (0,96×, 1,35×) passam **por compensação**. Só ProtoFuzz e Timestamp acertam os dois sentidos |
| Memory (Zenoh) | ida 0,86–0,93×; volta **20 × 12.461** pacotes (0,002×) | investigar | o zenohd emulado não responde; **não corrigível por taxa** (causa provável: ataques sem INIT/OPEN, item 6 / trilha NetSecBed-v2) |

**Congelado:** `DISCPOISON_NO_RESPONDER=1` no `nsv6-xrce.env`, já presente no arquivo. **Nada mais congelado:** nem `FLOOD_RTT_MS` nem `PROTO_EGRESS_RATES`. As taxas candidatas do Zenoh estão em `pilotos/ferramentas/nsv6-zenoh-p5b.env` (md5 `8cba2ef3137e7eed9722d52093c54d50`). Arquivos: `pilotos/P5.md`; `dados/P5/` (`a/`, `L3/`, `L4/`, `voltaB-b-xrce/`, `voltaB-c-zenoh/`). O lote `L3/c-zenoh-r2` é inválido: o Memory sem teto vazou para a janela seguinte. Decisão: B8.

### P6, regressão com o broker no cabo (Vultr)

| Item | Medido | D1-cal | Critério | Decisão |
|---|---|---|---|---|
| DoS Zenoh | ver P2 | | critérios do P2 | **REPROVA** |
| Scan (fluxos/janela), `SCAN_MIN_RATE=2350,2900` | Zenoh 1,22–1,27×; XRCE 1,10–1,16× | | ≥ 0,95× (aceite do dataset: [0,90; 1,10]) | passa o piso, **fora do aceite** |
| Scan com ritmo fixo (`taxa_min = taxa_max`, só no piloto) | Zenoh a 2790: **1,000×**, UDP 31:31; XRCE a 2770: 0,92× (Vultr). Na OVH, XRCE a 2710: **0,973–0,974×** com N=3 e N=10 | | | contagem fecha; o RTT do Scan continua reprovando (P1) |
| DoS-Heavy in-band | Zenoh 0,986×; XRCE 1,0009× (N=3) | | ≥ 0,97× | **PASSA** |
| Reconexões XRCE no DF (anúncios curtos por nó e por janela) | 26,4 | 18,4 | [0,75; 1,25]× | **REPROVA (1,44×)**. O `DF_DOWNLINK` foi calibrado com o broker em estação Wi-Fi. **P7 (11/12): artefato da cauda; recalibrado no cabo a `3400,500,15` → 0,995× — ver addendum P7** |
| Padding | 0,0 % | 0,0 % | ≤ 0,5 % | **PASSA** |
| DHCP | ACK de 310 B do `.1` | 310 B | presente | **PASSA** |
| Cauda do DF (linha do §3.3; 2–3 janelas, só indicação) | Zenoh: mediana 21 × 99 pacotes (0,21×); XRCE: fração 0,67 × 0,90, mediana 173,5 × 39 (4,4×) | | ±0,15; [0,5; 2]× | reprovaria nos dois protocolos |

**O P6 reprova** em três critérios (DoS Zenoh, reconexões no DF, Scan fora do aceite sem o teto). Pelo §5 do plano, a C só seria adotada se o P6 passasse em tudo. Arquivos: `pilotos/P6.md`; `dados/P6/scan-maxrate/L5`, `L6`; `dados/P1/`. Decisão: B4.

### P7, pós-portão (Vultr, 11/12) — addendum ao congelamento P0–P6

Rodado **depois** do snapshot acima, que fechou negativo. Relatório `pilotos/P7-vultr.md`; dados `pilotos/dados/P7/`; ferramentas `pilotos/ferramentas-p7/`; Vultr `/root/runs/v6/pilotos/P7/` (pcaps, sombra em `shadow/`). Revê três pontos, **sem alterar cenário nem código**:

- **(a) Scan Zenoh `SCAN_MAX_RATE=2790` pelo gerador:** 1,0003× o D1-cal, UDP 31:31 — **confirma a B5** no caminho de produção, não só no ritmo fixo do piloto.
- **(b) O 1,44× de reconexões do P6 era artefato.** A cauda de +60 s pegava a janela de DF seguinte (o P6 deixava só 20 s de benigno entre janelas). Com 345 s de benigno entre janelas, como no D1, a recalibração do `DF_DOWNLINK` no cabo dá: 2700→1,122×, 3200→1,050×, **3400→0,995×**, 3500→0,977×, 3700→0,968×. Pela regra ([0,75; 1,25]×) escolhe-se **3400,500,15**; no pcap, 3400 dá 27,5 reconexões/janela contra ~31 do run4 (3200 é o meio-termo). A recalibração aqui é na Vultr. **Atualização do congelamento:** o piloto na OVH (R4) foi feito e a regra escrita antes escolheu **3400,500,15** (§0A.1); a referência do pcap passou a ser 27,95 reconexões por janela, medida no D1-cal (R3), no lugar do "~31 do run4 inteiro".
- **(c) B7, forma do fechamento.** Com `BROKER_LISTEN_TCP=1` (`topo_wifi` 8a8700bb) o handshake 22/8080 fecha, mas **42 % dos fluxos viram 4×2** (FIN do broker), contra 100 % 3×1 no D1. Um listener "hold" (lê até o outro lado fechar) testado **só na sombra** dá 100 % 3×1 — patch em `ferramentas-p7/patch_hold_shadow.py`. **Atualização do congelamento:** o listener "hold" foi **aplicado** no `topo_wifi.py` (`3290f708…`, R1) e confirmado nos dois hosts (R2: 100 % 3×1, 0 FIN).

P7 **não muda o veredito** do congelamento (P1, P2 e P5 seguem reprovados); resolve a reprovação (b) do P6 na Vultr. A forma do B7 e o piloto OVH da B4, que este addendum deixava em aberto, **fecharam na refação R1–R4** (§0A.1).

---

## 4. Topologia: confirmação do broker cabeado

- **Fonte da decisão:** o Douglas afirmou em 10/12 que o broker físico (Raspberry Pi `.101`) liga ao AP por cabo. É a palavra dele sobre o hardware. As placas estão desligadas desde 30/11, e não foi possível conferir ao vivo. O `configs/devices.yaml` diz o contrário e está desatualizado.
- **Implementação:** `BROKER_WIRED=1` no `topo_wifi.py` (frente c5, md5 `4dca60c2f8b076202d7df9e28e39840b`). Broker como host Docker ligado à bridge OVS do AP por veth, captura na `eth0` dele, e DHCP, multicast, 2º IP `.110`, `BROKER_MACHINE_ID` e `BROKER_MIN_PID` mantidos. Sanidade `wired` **PASS** na OVH e na Vultr (0 % de perda).
- **O que os pilotos mostram:** a topologia sobe e roda nos dois hosts e nos dois protocolos, com DHCP de 310 B, padding 0 %, anúncio do Agent de 634 B em 2 IPs, HELLO com 2 locators, DoS-Heavy in-band ≥ 0,97× e Fuzzing íntegro. **Mas o P6 reprova em três critérios** (§3), e duas calibrações herdadas do broker-estação deixam de valer: o `SCAN_MIN_RATE` (o nmap passa do físico) e o `DF_DOWNLINK` (reconexões a 1,44×).
- **Leitura honesta:** o cabo é fiel ao hardware, segundo o Douglas, e por isso não é tratado como parâmetro a pilotar. Manter o cabo, porém, contraria a regra escrita do §5 ("C só se o P6 passar em tudo"). Para valer, o PREREG final precisa registrar a decisão do Douglas de manter o cabo apesar do P6 e o destino de cada reprovação: correção ou limite documentado (B4).
- **NetSecBed:** os `nsv6-*.env` ainda descrevem o broker como estação, sem a linha `BROKER_WIRED`. Todas as fatias do P5 rodaram com o cabo. Incluir a linha é decisão do Douglas (B8).

## 5. Fix do DoS-Heavy × DoS-Light do Zenoh: confirmação

- **Configuração simétrica: confirmada.** `d2v6-zenoh.env` e `d3v6-zenoh.env` têm `FLOOD_ROTULOS=` e `SPLICE_SPECS=` vazios: Heavy e Light ficam **in-band**, na passagem principal, com o meio ligado (wmediumd) e o mesmo `WIFI_RTT_MS`, sem jitter e sem curva. Não há mais `WIFI_MEDIUM=none` só para o Heavy. O P2 rodou as duas classes intercaladas (H, L, H, L, H, L) na mesma fatia e com a mesma configuração.
- **Efeito medido:** a separabilidade Heavy×Light caiu de **0,998** (v5) para **0,800** (D1-cal 0,774; físico 0,76/0,85). O artefato da v5 (Heavy sem o meio) sumiu.
- **O que não está confirmado:** a forma. A separabilidade fica dentro da faixa **por compensação de erros**, e as caudas erram nos dois sentidos: Heavy com p90 de 31 ms e 1,22 % de SYN-ACK retransmitido, Light com p90 de 2 ms contra 7–11 no físico. O fix da assimetria de configuração está feito. A fidelidade da distribuição do DoS, não (B3).

---

## 6. Os 6 cenários (`d2-emulation/wifi/scenarios/v6/`)

**Os seis cenários estão congelados** (§0A.3): os valores decididos foram gravados por `docs/v6/congelamento/congela_cenarios.py` e nenhum marcador `<Pn>` sobra, então o `preflight.sh` com `PREFLIGHT_CONGELADO=1` aprova. As duas tabelas abaixo são o **registro de antes do congelamento** (11/12 ~15:40 UTC): md5 dos arquivos sobre os quais os pilotos P0–P6 rodaram e o estado de cada linha naquele momento. Os valores e md5 que valem estão na §0A.3.

md5 **de antes do congelamento**, iguais no WSL, na Linode, na Vultr e na OVH (conferido em 11/12 ~15:40 UTC):

| Cenário | md5 |
|---|---|
| `d2v6-xrce.env` | `3a6641965b84edc67caaca6d6be5937d` |
| `d3v6-xrce.env` | `909412564f4ea89a69fa5c86a7943afc` |
| `d2v6-zenoh.env` | `6b363be2bf313eed7d7d957474197c9d` |
| `d3v6-zenoh.env` | `de92a790c917157ed2c45b7951b603a1` |
| `nsv6-xrce.env` | `661e4137150648630085dd15db36313f` |
| `nsv6-zenoh.env` | `66317b78d793c0118818d118d081384f` |

Estado de cada linha que depende de piloto ou de decisão, **como estava antes do portão** (o estado final de cada uma está na §0A.3):

| Linha | `d2v6`/`d3v6-xrce` | `d2v6`/`d3v6-zenoh` | `nsv6-xrce` | `nsv6-zenoh` |
|---|---|---|---|---|
| `WIFI_RTT_MS` (`<P1>`) | **PENDENTE** (arquivo 0.33; medido 3.65, p10 reprova) | **PENDENTE** (arquivo 0.33; provisório 0.95) | **PENDENTE** | **PENDENTE** |
| `WMD_NL_RCVBUF=262144` (`<P3>`) | **CONGELADO** | **CONGELADO** | **CONGELADO** | **CONGELADO** |
| `BROKER_WIRED=1` (`<P6>`) | decisão do Douglas (hardware); P6 reprova (B4) | idem | **ausente** (B8) | **ausente** (B8) |
| `FLOOD_ROTULOS`/`SPLICE_SPECS` | vazios: **CONGELADO** (P3, DoS-Heavy in-band, iguais no D2 e no D3) | vazios: decisão de 10/12 (C in-band), mas o P2 reprova (B3) | UdpDos na inundação (como na v5) | 4 classes na inundação (como na v5) |
| `ZENOH_UDP` / `BROKER_IP2_OCT` | 0 / 110 **CONGELADO** (P4) | 0 / 110 **CONGELADO** (P4) | 0 / 110 **CONGELADO** | 1 **CONGELADO** / vazio **PENDENTE** (rec. 110) |
| `SCAN_MIN_RATE=2350,2900` | **precisa de `SCAN_MAX_RATE`** (B5): XRCE `taxa_min = taxa_max = 2710` | **precisa de `SCAN_MAX_RATE`** (B5): Zenoh 2790 | — (campanha só de protocolo) | — |
| `DF_DOWNLINK=2700,500,15` | **recalibrado no cabo p/ `3400,500,15`** (P7: 1,44× era artefato, 0,995×; falta piloto OVH, B4) | sem critério próprio no Zenoh | — | — |
| `DOS_PPS_HEAVY/LIGHT` | 1770/476; o valor não muda, o laço do `hping3` precisa da correção (B6) | 1797/477 | — | — |
| `DOS_RTT_JITTER_MS`/`DIST`/`CURVE` | — | comentados (C pura); dependem de B3 | — | — |
| `PROTO_EGRESS_RATES` (`<P5>`) | — | — | **PENDENTE** (UdpDos reprova) | **PENDENTE** (candidatos p5b; critério ida/volta) |
| `FLOOD_RTT_MS` | — | — | **PENDENTE** (não é a alavanca) | **PENDENTE** (`<P1>`) |
| `DISCPOISON_NO_RESPONDER=1` | — | — | **CONGELADO** (P5) | — |

---

## 7. Código, imagens e dados de referência (registro de 11/12 ~15:40 UTC, antes da fase 2)

**Esta tabela é o estado sobre o qual os pilotos P0–P6 rodaram.** Seis arquivos mudaram depois, na fase 2 (B5, B6, B7, B10, B11, B12): `gen_campaign_emu.sh`, `orchestrator_emu.py`, `topo_wifi.py`, `preflight.sh`, `verify_v6.py` e `accept_v6.py`. Os md5 congelados deles, a impressão digital nova (`125fede4af55`) e o ID novo da `d2/attacker:v6` estão na **§0A.4**; o md5 atual de todos os arquivos está no Apêndice A. As demais linhas desta tabela e as demais imagens não mudaram.

**Impressão digital do código (29 arquivos do `preflight.sh`): `d9359d5e5145`**, igual no WSL, na Linode, na Vultr e na OVH (conferido agora por md5 nos quatro).

| Arquivo | md5 | Frente | md5 de antes (`.orig-v6`) |
|---|---|---|---|
| `d2-emulation/wifi/topo_wifi.py` | `4dca60c2f8b076202d7df9e28e39840b` | c3 + c5 | `076e1c2aaf4b0ad4384b914e8ebe63b3` |
| `d2-emulation/wifi/run_wifi.sh` | `117915ada539bad01249883f97c041cc` | — | — |
| `d2-emulation/wifi/accept_slice.sh` | `f61f3226860afdc167a773c0dbf3024b` | c2 | `200ec4858759ca0322f19fba48ba94ce` |
| `d2-emulation/wifi/d2_wifi_full.sh` | `b59032ce6b1fb8449df62e79994267c3` | — | — |
| `d2-emulation/wifi/wifi_round.sh` | `d874a8608f1b80c5f9c937bc325337c3` | c2 | `06b2dce6a841e23989ddb0d78cc7c657` |
| `d2-emulation/wifi/wifi_finalize.sh` | `a299e89a80fe2cfea326ef77dcf91d90` | c2 | `f076f068151303bd2a788a2fbf8a2b83` |
| `d2-emulation/wifi/preflight.sh` | `148112dfb40b0aa1d40e3da8a4fd8696` | c6 | `6568d0fad098c43b8ea97496d0c1d6c0` |
| `d2-emulation/wifi/discpoison_prober.py` | `eb69dc9ba114a6ce326f14c4c4659911` | c3 | `e4cce75648478497a660c65c8e939da3` |
| `d2-emulation/images/attacker/orchestrator_emu.py` | `f969d8d9da18696e5ab24c45a9e45fe6` | c1 + c3 | `6c3d0454449fd8b8fefd1e1181dbf2b1` |
| `d2-emulation/gen_campaign_emu.sh` | `36fef783a017a5433661a657dea8c6d3` | c1 | `2652c9d86021100d95d8cca0f1a3013d` |
| `d2-emulation/process_emu.sh` | `dd05bf8673fcbb8139658b89de25a11c` | — | — |
| `d2-emulation/merge_slices.py` | `aa9c3c6ad82bd1bc2bc0080f2abefa34` | — | — |
| `processing/label_flows.py` | `a961d578d2a2083c22aad44b9085eb7f` | — | — |
| `processing/splice_windows.py` | `ccff6d6c638048d3fe88c447e882601e` | — | — |
| `processing/clean_dataset.py` | `4db20aa3fc158c813026b688f3870fc4` | c4 (só comentário) | `24aaffb26b26922ff5f44a64e09fd9d6` |
| `d2-emulation/wifi/post_compact.sh` | `2ea69b8341a221786a716fa67eddec98` | c2 (novo) | — |
| `d2-emulation/wifi/recap_extra.sh` | `e09fa52d2b6386c9ed5be36c4c017f94` | c2 | `a7fba54fc24add9cd7b7f2c2064f74a3` |
| `d2-emulation/wifi/reextract_split.sh` | `c50f33a70981f013d77830753cee23e7` | c2 | `d71c91fc7fec8d972b8e2b79617b75be` |
| `d2-emulation/wifi/sentinel_stall.sh` | `143cbb008942ae0a41d49bb088ba02cd` | c2 (novo) | — |
| `d2-emulation/wifi/diag/stall.py` | `3837c533df7476abe327345da637b675` | c2 | `cf8c4c67b7d81388328dd0a513a873d7` |
| `d2-emulation/wifi/diag/silence2.py` | `0f50cb854409c501ffd51fd77a2a3ebc` | c2 (cópia) | — |
| `d2-emulation/wifi/diag/accept_v6.py` | `774391f0ce09f53366c73dec15ba4f73` | c2 (novo) | — |
| `d2-emulation/wifi/diag/manifest_v6.py` | `f38d84dddd1eaee01d2fb62d312daf2c` | c2 (novo) | — |
| `d2-emulation/images/attacker/Dockerfile.v6` | `8775d7d9af9fa7abb312ad7d401d3e16` | c1 (novo) | — |
| `processing/pad_frames.py` | `ed2cdcf32dc6e64e5fab15cbaf8e8a30` | — | — |
| `processing/relabel_mitm.py` | `7dcf8958c428126d229a94323a546413` | — | — |
| `processing/fix_flood_labels.py` | `5cec39e61d7f65e415632b1353cd1b88` | — | — |
| `processing/split_pcap_windows.py` | `9c1be458b3f4d6fbde0375fdb05d9571` | — | — |
| `processing/verify_v6.py` | `164df0a64abbbe31376078e6ea568fe5` | c4 (novo) | — |

Fora dos 29: `sanity_wifi.py` `9f6a2e84b1fc86eb198da88a7de685cf` (c5), `processing/transfer_xai.py` `a8389a94fae4a9d0385da65dd11965c0` (c4), `d2-emulation/wifi/diag/infra_check.py` `6f7f6f58db274174209ed2ddda19b07b`, `d2-emulation/wifi/v4/linode/concat_recap.py` `ed1bc4f82aadb42ef3f28cb6c8ea8d0e`. A lista completa (99 arquivos) está no Apêndice A.

**Imagens** (IDs `sha256`, iguais na Linode, na Vultr e na OVH; conferido agora com `docker images --no-trunc`):

| Imagem | ID (`sha256:`) |
|---|---|
| `d2/attacker:v6` (orquestrador `f969d8d9` dentro) | `fb625250cf5cfc10dc62de822218198415c46251cbbb556113e886138a469bdd` |
| `d2/attacker:unified` (base da v6) | `3034153bc883a3e452b5b847d89a7eb20409c6560007e77803381fc71b0eddaa` |
| `d2/broker_zenoh_wifi` | `b7756c2de0f47cb986e14a4dcf017df8d08e8818bcb54fb682f9db81e4b2cdfb` |
| `d2/node_zenohpico` | `dde2f30ea3bd0b309ed80aab1fc80822251b7368c856af398ca2d557f8733806` |
| `eclipse/zenoh:1.10.1` | `23aa45584975e623c0a52ff086099d9b8fd7628f0dab9ae87b1c159480f2eaf9` |
| `d2/broker_xrce_wifi` | `c9c466b04b8f918bfc7d4a270418a48c84a71d1d8ff00690378ede01b54006bf` |
| `d2/node_xrce` | `d604094d2b7b330ed13065067cece078dbdbebf47aff7fc98ff5afe0da86fdc8` |
| `d2/processing` | `cde007a16c1346471e30a8ad17e87ee1b72cfd1439899d5a78ebf80e69b81b8a` |
| `d2/analysis` | `b6f03d38b05e71285c1dd11ad30cf31f1e602d41c1866d0695829e71db18f5aa` |

IDs completos lidos na Linode. Na Vultr e na OVH conferi os primeiros 60+ caracteres de cada um, e são iguais. A `d2/attacker:v6` **mudou** com a B6: o ID congelado é `29f2d226426b…` (§0A.4), conferido inteiro com `docker images --no-trunc` na Linode, na Vultr e na OVH.

**Binários por host** (compilados em cada host, então o md5 é **por host**):

| | Vultr | OVH |
|---|---|---|
| `/opt/wmediumd-bigbuf/wmediumd` | `46f541b619ee…` | `4edbd6ba042e…` (o fonte `wmediumd.c` `b0de37a0` e o `objdump -d` `fe26adb8` são iguais nos dois) |
| kernel | 6.8.0-151-generic | 6.8.0-106-generic (o 6.8.0-155 entra no próximo boot: **não reiniciar** até o fim da v6) |
| `net.core.rmem_max` | 16777216 (**só em tempo de execução**, B12) | 16777216 (`/etc/sysctl.d/90-v6-wmediumd-rmem.conf`) |
| disco livre | 215 GB | 80 GB |
| contêineres rodando agora | nenhum | nenhum |

**Campanhas congeladas** (`configs/frozen/`, SHA-256): `campanha-xrce-36h-classic.yaml` `8a6c6c9d8dbdcc751f41fc169981afea1f804298c9473a8460111c8693815222`; `campanha-zenoh-36h-classic.yaml` `1873f2bd31251d6279100ecca622cd4c31e21604ce2209079466da39d6057dc4`; `campanha-xrce-12h-proto.yaml` `5f7ca06192926c4dca2e02c6d33fe4298888e0a5eb3428514e1a2ab472630591`; `campanha-zenoh-12h-proto.yaml` `02dc05faa88cf00c11f658b4bd49e1f800d3085e16cea2d21c2f38cdd40a5d06`.

**Traços dos nós** (`firmware/traces_edge-iiotset/node1..4.csv`, md5 `a6783893…`, `d7ce5556…`, `56da5caf…`, `a4b637ac…`), iguais nos quatro lugares. Na OVH foram repostos à mão no P0 (B12).

**D1-v6 (item 3, relimpeza do D1 Zenoh): FEITO.** Na Linode, em `/root/analise/datasets-{limpos,sem-ruido}/D1-v6/`. Scan no limpo 551 → 827 (+276 sondas UDP 7447 do `.102` para o `.101`); as demais classes são iguais; o sem-ruído é byte a byte igual ao D1. md5: limpos `dataset-zenoh.csv` `aafa5e26ba081784b72a0857df08a4e2`, `dataset-xrce.csv` `288f8a275e5621876bfbb570299fd5da`; sem-ruído `dataset-zenoh.csv` `091215939700e059db738a226e7a0967`, `dataset-xrce.csv` `f745e433e5808f9782c575d942d16085`. Relatório: `docs/v6/PROVISIONAMENTO.md` §5; diff em `docs/v6/d1-v6/diff-D1-x-D1-v6.txt`.

---

## 8. Decisões do portão de congelamento (11/12/2026)

Esta seção **substitui** a tabela de pendências de 11/12 ~15:45 UTC. As decisões foram tomadas no portão de congelamento, em 11/12/2026, pelo Douglas ou, onde a coluna diz, pelo Claude (na B4, por escrito e com o aval que o Douglas já tinha dado sobre a topologia). A tabela antiga fica na §8.4, sem mudança, para que fique registrado o que estava aberto e quais opções ficaram de fora. **As decisões não congelam a v6 sozinhas.** O que cada uma obriga (código, cenário, piloto) ainda tem de ser feito e conferido, e o bloco `json criterios-v6` continua com `"congelado": false` até a última etapa (§8.3). Os limites que estas decisões mandam registrar estão na §8A.

### 8.1 Decisões

| # | Decisão | Quem decidiu | O que obriga (código, cenário, limite no texto) |
|---|---|---|---|
| **B1** | **Aceito.** No P0 da Vultr, as 9 lacunas de 0,51–1,69 s, todas 3,0–4,9 s **antes** da 1ª janela (subida da rede), não contam. Vale o intervalo `[t0_real, t_end_real]`, o mesmo que o aceite por fatia (`accept_v6.py`) já usa; nele, as 6 fatias do P0 deram 0 silêncio/h | Douglas | **Host:** Vultr apta, P=6 (D2 Zenoh) e P=4 (D3 Zenoh, NetSecBed). **Texto:** dizer que o recorte foi aceito depois de ver os dados do P0 (`pilotos/P0.md`, `pilotos/dados/P0/`). Nenhum código muda |
| **B2** | **Congelar `WIFI_RTT_MS` por protocolo: 0,95 no Zenoh e 3,65 no XRCE.** Entram como **limites medidos** no texto, sem correção: o Scan do Zenoh na porta 7447 (p50 12,0 ms no D1-cal × 27,8 com o nmap livre × 1,97 com o ritmo fixo), o Rogue do Zenoh (n = 1 handshake na janela) e o p10 do Scan XRCE (3,894 × 2,885 ms, +1,009). **Nada de piloto de jitter.** Ficaram de fora: jitter fora do DoS (reordena o TCP do atacante) e manter 0,33 (o valor da v5) | Douglas | **Cenário:** `WIFI_RTT_MS=0.95` em `d2v6-zenoh.env`, `d3v6-zenoh.env` e `nsv6-zenoh.env`; `WIFI_RTT_MS=3.65` em `d2v6-xrce.env`, `d3v6-xrce.env` e `nsv6-xrce.env` (os seis têm hoje 0.33). **Aceite:** a linha "RTT do handshake" da §9 continua medida na rodada; se reprovar no Scan Zenoh, no Rogue Zenoh ou no p10 do XRCE, é o limite L1, L2 ou L3, não reprovação da rodada. **Texto:** L1–L3 (§8A). O `FLOOD_RTT_MS` dos `nsv6-*` não está coberto por esta decisão (§8.3) |
| **B3** | **Aceita a opção C do DoS do Zenoh** (broker no cabo, meio ligado, Heavy e Light na mesma fatia e com a mesma configuração). Registrados como limites: a separabilidade H×L de 0,800 fecha **por compensação** (Light ≤ 2 ms 98,7 % × 70,3 % no físico; Heavy > 2 ms 61,3 % × 84,6 %); a retransmissão de SYN-ACK do Heavy de 1,22 % (físico 0,04 %), que é a mesma causa da linha de fluxos fundidos (1,22 % × ≤ 0,1 %; fusões de verdade 7, 0,001 %); e os p90 do SYN→RST (Heavy 31 ms × 9; Light 2 ms × 7). **Não voltar à B** (meio desligado no DoS). A opção de pilotar jitter só nas caudas não foi escolhida | Douglas | **Cenário:** `d2v6-zenoh.env` e `d3v6-zenoh.env` ficam como estão nesse ponto: `FLOOD_ROTULOS=` e `SPLICE_SPECS=` vazios, `DOS_RTT_JITTER_MS`/`DIST`/`CURVE` comentados, `DOS_PPS_HEAVY/LIGHT` 1797/477. **Aceite:** se as linhas "DoS Zenoh" (retransmissão, p90) e "Fluxos fundidos" (Heavy Zenoh) reprovarem na rodada, são os limites L4–L6. **Texto:** L4–L6. Nenhum código muda |
| **B4** | **O broker fica no cabo (`BROKER_WIRED=1`) em todos os cenários**, porque é a topologia do testbed físico confirmada pelo Douglas. Isto registra, por escrito, o desvio do §5 do plano ("C só se o P6 passar em tudo"). Destino de cada reprovação do P6: **(a)** reconexões XRCE no DiscoveryFlood 1,44× (26,4 × 18,4 anúncios curtos por nó e por janela) → **recalibrar o `DF_DOWNLINK` para o cabo, com piloto novo**; **(b)** cauda do DF (Zenoh: mediana 21 × 99 pacotes, 0,21×; XRCE: fração 0,67 × 0,90 e mediana 173,5 × 39, 4,4×; 2–3 janelas) → **limite registrado**; **(c)** DoS do Zenoh → coberto pela B3. O Scan fora do aceite sem teto (Zenoh 1,22–1,27×, XRCE 1,10–1,16×) fica com a B5 | Claude, por escrito, com o aval do Douglas sobre a topologia (10/12) | **Cenário:** `BROKER_WIRED=1` nos seis (nos `nsv6-*`, pela B8). **Piloto novo, antes do congelamento:** recalibrar o `DF_DOWNLINK` (hoje `2700,500,15`) do XRCE com o broker no cabo, na OVH, com o critério escrito antes (reconexões em [0,75; 1,25]× o D1-cal) e janelas de DF separadas por benigno longo, como no D1 (o P6 tinha só 20 s de benigno entre janelas). O valor novo entra em `d2v6-xrce.env` e `d3v6-xrce.env`. **P7 (11/12, Vultr):** o 1,44× era artefato da cauda; no cabo com 345 s de benigno entre janelas, `DF_DOWNLINK=3400,500,15` dá 0,995× (a recalibração é da Vultr). **Congelamento:** o piloto na OVH que esta linha exige foi feito (R4) e a regra escrita antes escolheu `3400,500,15` (§0A.1); `d2v6-xrce.env` e `d3v6-xrce.env` foram gravados com esse valor. **Texto:** L7 (§8A). **Documentação:** o `configs/devices.yaml` (broker na `wlan0`) continua desatualizado, fora desta etapa |
| **B5** | **Aprovado: implementar `SCAN_MAX_RATE`.** Valores medidos: XRCE **2710** (OVH, 0,973–0,974× com N=3 e N=10), Zenoh **2790** (Vultr, 1,000×, UDP 31:31). O RTT do Scan continua fora, e isso é limite da B2 (L1) | Douglas | **Código (aditivo, `.orig-v6fase2` e md5 de antes e de depois):** `SCAN_MAX_RATE` no `gen_campaign_emu.sh` (md5 hoje `36fef783a017a5433661a657dea8c6d3`), que emite `taxa_max` (o orquestrador já aceita) e garante `taxa_min ≤ taxa_max` (senão o nmap sai com "QUITTING!", como no lote L4). **Cenário:** ritmo fixo, `taxa_min = taxa_max`: 2710 em `d2v6-xrce`/`d3v6-xrce`, 2790 em `d2v6-zenoh`/`d3v6-zenoh`. **Piloto curto de confirmação** em cada host. Muda a impressão digital do código (`d9359d5e5145`) |
| **B6** | **Aprovado: corrigir o laço do `hping3`** (`_hping_paced` no `orchestrator_emu.py`) com a correção já testada em contêiner: trocar `nh <= 1.4 * exp` por `nh <= 1.05 * run / (iu / 1e6)` (`pilotos/scripts/paced_fix.py`, md5 `1cf4a9229c1c075f78b59812d5992ce3`). No contêiner deu 1.773/1.770 e 476/476 pps; sem ela, o DoS-Heavy XRCE sai a 2.046 pps na OVH (1,155×) contra 1.763 na Linode e na Vultr | Douglas | **Código:** a troca no `orchestrator_emu.py` (md5 hoje `f969d8d9da18696e5ab24c45a9e45fe6`), com `.orig-v6fase2` e md5 de antes e de depois; reconstruir a `d2/attacker:v6` (ID novo no PREREG final), recopiar para Linode, Vultr e OVH, refazer o preflight. **Piloto curto de confirmação:** DoS-Heavy e DoS-Light XRCE na OVH com o laço novo, critério da linha "DoS XRCE" ([0,97; 1,03]×) |
| **B7** | **Aprovado: abrir as portas TCP 22 e 8080 nos brokers emulados, XRCE e Zenoh**, para o Scan ter handshake completo nelas, como no Pi do D1. Hoje o broker XRCE emulado não tem porta TCP aberta e o Zenoh só a 7447; no piloto, 22 e 8080 respondem só com RST (39 RST em cada uma na volta B) | Douglas | **Código (aditivo):** no `topo_wifi.py` (md5 hoje `4dca60c2f8b076202d7df9e28e39840b`), o equivalente ao `LISTEN=1` do `pilot_multi.sh`, com `.orig-v6fase2` e md5. **Piloto curto de confirmação:** handshakes de Scan por janela (Zenoh: 28–39 no piloto, só na 7447, contra ~90 no D1, nas 3 portas) e RTT do Scan **porta a porta**, porque o L1 foi medido só na 7447. O P1 do XRCE (3,65 ms) já foi medido com 22/8080 abertas só no piloto, a mesma condição da B7. **P7 (11/12):** com o listener aberto (`topo_wifi` 8a8700bb) o handshake fecha, mas **42 % dos fluxos saem 4×2** (FIN do broker) contra 100 % 3×1 no D1; o listener "hold" corrige para 100 % 3×1 **só na sombra** (patch `ferramentas-p7/patch_hold_shadow.py`). **A B7 precisa do "hold", não só da porta aberta. Congelamento:** o "hold" foi aplicado no `topo_wifi.py` (`3290f708…`, R1) e confirmado na Vultr e na OVH (R2: 100 % 3×1, 0 FIN; §0A.1). |
| **B8** | **NetSecBed entra com limites registrados.** UdpDos reprova em todas as variantes (o teto tbf domina) → limite. EntityFlood (volta 0,10×) e Memory (volta 0,002×) → classes que **não chegam**, por falta de resposta do servidor emulado. Critério das taxas Zenoh = **total** (pré-registrado), anotando que FragBomb (ida 1,44×, volta 0,74×), Keepalive (1,36×, 0,67×) e Sequence (0,96×, 1,35×) só passam no total por compensação entre ida e volta. `BROKER_WIRED=1` e `BROKER_IP2_OCT=110` nos `nsv6-*` | Claude | **Cenário:** linha `BROKER_WIRED=1` em `nsv6-xrce.env` e `nsv6-zenoh.env`; `BROKER_IP2_OCT=110` no `nsv6-zenoh.env` (no `nsv6-xrce` já é 110; no Zenoh a evidência é indireta, sem pcap Zenoh do run6). **Aceite:** critério de taxa Zenoh pelo total (`bidirectional_packets`, B10 item 6); se UdpDos, EntityFlood e Memory reprovarem na rodada, são os limites L8–L10. **Texto:** L8–L11. **Fica para decidir (§8.3):** adotar as taxas candidatas do `pilotos/ferramentas/nsv6-zenoh-p5b.env` (md5 `8cba2ef3137e7eed9722d52093c54d50`), que são as que passam no total, e o `FLOOD_RTT_MS` dos dois `nsv6-*` |
| **B9** | **Gap da lista de calibração = 150000 ms**, o usado em todos os pilotos. O desvio em relação ao §3.6 do plano (60000 no clássico) está justificado na §8.2. Nenhum número precisa ser refeito | Douglas | **Dados:** `docs/v6/janelas-calibracao.csv` (md5 `c7a7cf8967cf5228325b37bd31ac34d7`) fica como está. **Avaliação:** `XAI_WIN_GAP_MS=150000` no clássico e no NetSecBed. **JSON (§11), na versão congelada:** `split.xai_win_gap_ms_classico` deixa de ser "[DECIDIR B9]" e passa a 150000 |
| **B10** | `[DECIDIR]` que sobraram: **(2)** Benign na contagem = só informativo; **(3)** piso do Scan do D3 com cabo = o mesmo do D2 com cabo (Zenoh ≥ 0,90×, XRCE ≥ 0,88×); **(4)** reconexões XRCE = por nó; **(5)** tempo do Benign Zenoh no NetSecBed = o do pré-registro (critério no D2 e no D3, só informação no NetSecBed); **(6)** pacotes do NetSecBed = `bidirectional_packets` (ligado à B8, critério total); **(14)** p90 do SYN→RST em ms inteiros; **(17)** cauda da sentinela = registrar, sem critério; **(18)** `SIL_VOLTA_MIN_N` = 3; **(19)** fonte do critério (c) = D1-cal (ver a ressalva ao lado). O 7 já estava resolvido pelo P5 (DP = 70 B) e o 13 é a B9 | Claude | **JSON (§11):** (2), (3), (4), (5) e (6) já estão no bloco como decidido (`informativo: ["Benign"]`, `D3-cabeado`, `normalizar_por_no: true`, `informativo_em: ["NetSecBed"]`, `campo_pacotes: "bidirectional_packets"`). **(14):** o `src2dst_min_piat_ms` do nfstream já sai em ms inteiros; com a B3, o p90 do Zenoh que reprovar é o limite L6. **(17):** hoje o `accept_v6.py` **reprova** com `sentinela-cauda-descoberta` (é o que a §9 (a) descreve); a decisão pede só registro → mudança aditiva no `accept_v6.py` (md5 hoje `774391f0ce09f53366c73dec15ba4f73`), com `.orig-v6fase2` e md5. **(18):** o padrão do código é `SIL_VOLTA_MIN_N=0`; passar 3 no ambiente do aceite de todas as rodadas. Registro: isso **afrouxa** o critério (b) do §3.3, e o rascunho (item 18) pedia o aval do Douglas para essa mudança. **Ressalva do (19):** o item 19 do rascunho pergunta de onde se lê o buffer do wmediumd (amostragem do socket pela sentinela × linha do log); "D1-cal" não responde a essa pergunta. O código usa hoje a amostragem do socket. Confirmar o sentido do (19) antes do congelamento |
| **B11** | A faixa de forma do P2 usa **só o D1-cal**, não mín/máx(D1 inteiro, D1-cal), para não ler janela de teste, como manda o §3.6. Registrado: com isso a C reprova do mesmo jeito, porque o p50 do Heavy também sai (4 ms × faixa [2,5; 3,5] do D1-cal), e essa reprovação fica coberta pela B3 | Claude | **Código (aditivo):** o `check_dos_zenoh` do `verify_v6.py` (md5 hoje `164df0a64abbbe31376078e6ea568fe5`) calcula hoje a faixa como `[mín(ref inteira, ref-cal) − 0,5; máx + 0,5]`; passa a usar só a ref-cal, com `.orig-v6fase2` e md5. **Texto:** o p50 do Heavy entra no L6, ao lado dos p90 |
| **B12** | **Aprovado.** (a) o `preflight.sh` passa a conferir que `firmware/traces_edge-iiotset/node*.csv` são **arquivos** (na OVH eles faltaram e o Docker criou diretórios vazios; o `mirror_xrce` saía calado); (b) o `net.core.rmem_max` da Vultr (16777216) fica documentado como **não persistente** (só em tempo de execução); (c) a OVH **não pode reiniciar** (o kernel muda de 6.8.0-106 para 6.8.0-155) | Douglas | **Código (aditivo):** a checagem no `preflight.sh` (md5 hoje `148112dfb40b0aa1d40e3da8a4fd8696`), com `.orig-v6fase2` e md5. **Operação:** conferir `sysctl net.core.rmem_max` na Vultr antes de cada lote (um reboot da Vultr perde o valor); nenhum reboot na OVH até o fim da v6 |
| **B13** | A representação do XRCE (regra de 10/12: contexto temporal, sem fundir DoS e Scan) foi escolhida na trilha dos-scan: módulo **`ds_taxa_so_origem`**, só features de origem, que passa nos cinco controles (permutação p=0,0099; LOEO mín. 0,999/1,000; corte na fronteira 0,0000). **Não bloqueia esta fase** | Douglas (regra de 10/12); a escolha é da trilha dos-scan | **FEITO 11/12:** `research/contexto-temporal/dos-scan/RECOMENDACAO.md` **existe**, escolhida sem ver dado nenhum da v6. **SHA-256 do doc** `5caf981ecff8433746828034a1b204d967631c8816b77c9bb81e611e75a8d09f`; **do módulo** `8cd8c9f9cbec2ee13fd534b25500906fdeda3fcd991be5274fed17881b819e32`. Limite honesto registrado: Scan D1→D2-wifi 0,712 |

### 8.2 Gap da lista de calibração (B9): por que 150000 ms, e não os 60000 do §3.6

O §3.6 do plano (item 1) manda usar `XAI_WIN_GAP_MS` = 60000 no clássico e 150000 no NetSecBed. A v6 usa **150000 nos dois**. O gap é o intervalo mínimo sem fluxo que separa duas janelas na hora de formar os grupos do `GroupShuffleSplit`. A justificativa foi medida no D1 limpo em 11/12 (`docs/v6/calibracao/gera.log`; recomendação original no `PREREG-rascunho.md`, item 13, md5 `4faf64371977656babdc3046a049fe04`):

1. **Com 60000 ms, uma janela de ataque vira dois grupos.** No DiscoveryFlood, o fluxo longo e a cauda começam a ~116–120 s um do outro; no RoguePublisher, os dois fluxos de cada janela também. Um gap de 60 s é menor que essa distância e parte cada janela em duas.
2. **As contagens mostram a partição.** Com 60000 (`janelas-todas-gap60000.csv`, md5 `6fa539d2eb3c1b2e931197c725ce8678`): DiscoveryFlood 117 grupos no XRCE e 115 no Zenoh, RoguePublisher 120 e 120, quando a campanha tem 60 janelas de cada. Com 150000 (`janelas-todas-gap150000.csv`, md5 `7b7633ce1c323944c5e36862827be23e`): DF 60, Rogue 60, Fuzzing 12, Scan 9, DoS-Heavy 9, DoS-Light 9, MitM 58 (XRCE) e 57 (Zenoh), as contagens da campanha. Com 300000 os números são os mesmos de 150000 (rascunho, item 13).
3. **Usar 60000 quebraria o próprio §3.6.** O split 70/30 sortearia as duas metades de uma mesma janela de forma independente: metade poderia cair na calibração e a outra no teste, e o protocolo cego deixaria de separar janelas inteiras, que é o objetivo do §3.6. Na lista de calibração com 60000 (`janelas-calibracao-gap60000.csv`, md5 `c44abf97ae8da3cd3c4049449ef85e87`) o DF aparece com 81/80 grupos e o Rogue com 84/84, contra 42/42 e 42/42 com 150000.
4. **E distorceria um critério.** Com o longo e a cauda do DF separados, a cauda do DF na ref-cal ficaria com 0,65 cauda por fluxo longo no XRCE, contra 0,86 no D1 inteiro.
5. **150000 é o valor que o próprio §3.6 usa no NetSecBed**, e com ele os grupos coincidem com as janelas da campanha. O desvio segue o propósito do §3.6 (separar janelas inteiras entre calibração e teste), não a letra.
6. **Nada precisa ser refeito.** Todos os pilotos (P0–P6) leram `docs/v6/janelas-calibracao.csv` (md5 `c7a7cf8967cf5228325b37bd31ac34d7`, igual a `calibracao/janelas-calibracao-gap150000.csv`). A variante de 60000 está ao lado e não foi usada por nenhum piloto. A escolha saiu da estrutura das janelas do D1 (contagem de grupos), não de resultado de piloto, e não leu o D1-r2.

### 8.3 O que faltava antes do congelamento (registro; os 9 itens foram cumpridos, ver §0A)

**Todos os itens abaixo foram cumpridos em 11/12** e o resultado de cada um está na §0A: 1, 3 e 5 na §0A.4 e no `pilotos/P7-ovh.md`; 2 e 6 na §0A.2; 4 na §0A.1 (R4); 7 na §0A.3; 8 na §0A.4; 9 é este arquivo. O texto fica como foi escrito no portão.

1. **Código** (aditivo, `<arquivo>.orig-v6fase2`, md5 de antes e de depois): B5 (`gen_campaign_emu.sh`), B6 (`orchestrator_emu.py`), B7 (`topo_wifi.py`), B10 item 17 (`accept_v6.py`), B11 (`verify_v6.py`), B12 (a) (`preflight.sh`).
2. **Como a rodada trata uma linha que é limite.** O `verify_v6.py` não tem hoje a noção de "limite": a linha reprovada sai "REPROVOU", e pela §9 a rodada "não é a v6". Antes do congelamento é preciso escolher entre um campo aditivo no JSON (por exemplo, a lista dos limites da §8A, lida pelo verify, que marca LIMITE em vez de REPROVOU só nessas linhas) e a leitura manual do relatório contra a §8A. Esta etapa não escolheu.
3. **Imagem:** reconstruir a `d2/attacker:v6`, recopiar para Linode, Vultr e OVH, conferir o ID nos três.
4. **Piloto novo do `DF_DOWNLINK` do XRCE no cabo** (B4 a), na OVH, com critério escrito antes.
5. **Pilotos curtos de confirmação:** DoS XRCE na OVH com o laço novo (B6); Scan com `taxa_max` em cada host (B5); portas 22/8080 abertas (B7).
6. **Decisões que o portão não cobriu:** (i) adotar ou não as taxas do `nsv6-zenoh-p5b.env` no `PROTO_EGRESS_RATES` do `nsv6-zenoh` (B8); (ii) o `FLOOD_RTT_MS` dos `nsv6-*` (no Zenoh ainda `<P1>`; no XRCE o P5 mostrou que não é a alavanca); (iii) o sentido do B10 item 19.
7. **Cenários:** trocar os `<Pn>` pelos valores decididos: `WIFI_RTT_MS` (B2), `SCAN_MAX_RATE` e `SCAN_MIN_RATE` em ritmo fixo (B5), `DF_DOWNLINK` (B4 a), `BROKER_WIRED=1` e `BROKER_IP2_OCT=110` nos `nsv6-*` (B8), `SIL_VOLTA_MIN_N=3` no ambiente do aceite (B10 item 18).
8. **Preflight** com `PREFLIGHT_CONGELADO=1` em cada host e cenário (12 × PRONTO, a mesma impressão digital).
9. **Regravar este arquivo como congelado** (última etapa): md5 e IDs novos, `"congelado": true`, e a atualização dos trechos que ainda descrevem as pendências como abertas e que esta etapa não mexeu: cabeçalho, §0 (coluna "Bloqueios"), §2 (parágrafo dos desvios "ainda sem aval"), §3 ("Decisão: Bn", "Nada congelado"), §6 (estado de cada linha), §7, §9 (a) (cauda da sentinela "reprova"), §10 item 1 ("pendente B9") e o bloco JSON da §11 (`estado`, `bloqueios`, `xai_win_gap_ms_classico`). O SHA-256 de B13 entra antes da avaliação.

### 8.4 Registro: a tabela de pendências antes das decisões (11/12 ~15:45 UTC, sem mudança)

| # | Pendência | Dono | Bloqueia |
|---|---|---|---|
| **B1** | P0 da Vultr: aceitar que as 9 lacunas de 0,5–1,7 s **antes** da 1ª janela (subida da rede) não contam? É o mesmo intervalo que o aceite da rodada já usa (`[t0_real, t_end_real]`) | Douglas | as 4 rodadas da Vultr |
| **B2** | `WIFI_RTT_MS` por protocolo. Zenoh: congelar 0,95 aceitando o Scan (porta 7447: 12,0 ms no D1 × 27,8 com o nmap livre × 1,97 com o ritmo fixo) e o Rogue (n = 1) como limites, ou pedir outra medida. XRCE: (a) 3,65 com o p10 como limite; (b) jitter fora do DoS (reordena o TCP do atacante); (c) manter 0,33 | Douglas | as 6 |
| **B3** | DoS do Zenoh, opção C reprovada no P2: (1) aceitar a C e registrar como limite as caudas, a retransmissão de 1,22 % e a linha "fundidos" (com a ressalva da compensação); (2) pilotar jitter só nas caudas (fora do pré-registro); (3) voltar à B (meio desligado no DoS, contra a decisão de 10/12) | Douglas | D2 e D3 Zenoh |
| **B4** | Topologia × §5: registrar por escrito que o cabo fica apesar de o P6 reprovar, e o destino de cada reprovação. **Reconexões XRCE no DF 1,44×**: recalibrar o `DF_DOWNLINK` para o cabo (um piloto novo, com janelas de DF de benigno longo como no D1) ou registrar como limite. Cauda do DF (Zenoh 0,21×, XRCE 4,4×; 2–3 janelas): idem | Douglas | as 4 clássicas |
| **B5** | **Código (aditivo):** `SCAN_MAX_RATE` no `gen_campaign_emu.sh`, que emite `taxa_max` (o orquestrador já aceita) e garante `taxa_min ≤ taxa_max` (senão o nmap sai com "QUITTING!", como no lote L4). Valores medidos: XRCE **2710** (OVH, 0,973–0,974× com N=3 e N=10), Zenoh **2790** (Vultr, 1,000×). O RTT do Scan continua fora (é a B2) | frente de código + aval do Douglas | as 4 clássicas |
| **B6** | **Código:** o laço do `hping3` (`_hping_paced` no `orchestrator_emu.py`) não converge na OVH: o DoS-Heavy XRCE sai a 2.046 pps (1,155×) contra 1.763 na Linode e na Vultr. Correção testada só em contêiner (`pilotos/scripts/paced_fix.py`, md5 `1cf4a9229c1c075f78b59812d5992ce3`): trocar `nh <= 1.4 * exp` por `nh <= 1.05 * run / (iu / 1e6)`, que deu 1.773/1.770 e 476/476 pps. Exige reconstruir a `d2/attacker:v6`, recopiar para os 3 hosts e refazer o preflight. Sem ela, a linha "DoS XRCE [0,97; 1,03]×" reprova a rodada da OVH | frente de código | D2 e D3 XRCE (e qualquer DoS na OVH) |
| **B7** | Paridade de portas: o broker XRCE emulado não tem nenhuma porta TCP aberta, e o Zenoh só tem a 7447. O Pi do D1 tem 22 e 8080 nos dois. No Scan, esses fluxos são handshakes completos no D1 e SYN→RST no emulado. Abrir as portas é mudança aditiva no `topo_wifi.py` (o piloto usou `LISTEN=1` do `pilot_multi.sh`) | Douglas | D2 e D3 (forma do Scan) |
| **B8** | NetSecBed. **UdpDos reprova em todas as variantes** (o teto tbf domina, o `FLOOD_RTT_MS` não é a alavanca): limite ou um piloto do teto (fora do pré-registro). **EntityFlood** (volta 0,10×) e **Memory** (volta 0,002×) não chegam por falta de resposta do servidor: registrar como classes que não chegam. **Critério das taxas Zenoh:** total (pré-registrado) ou ida e volta separadas (FragBomb, Keepalive e Sequence só passam no total por compensação). `BROKER_WIRED=1` nos `nsv6-*`. `BROKER_IP2_OCT=110` no `nsv6-zenoh` (evidência indireta) | Douglas | as 2 do NetSecBed |
| **B9** | Gap da lista de calibração: 150000 ms (usado em **todos** os pilotos; contagens batem com a campanha) ou 60000 ms (§3.6 do plano; parte o DF e o Rogue). Se for 60000, todas as referências D1-cal dos pilotos têm de ser recalculadas (sem recaptura; dados na Linode) | Douglas | tudo que usa D1-cal |
| **B10** | `[DECIDIR]` do rascunho que continuam abertos: 2 (Benign informativo), 3 (pisos de Scan do D3 com cabo), 4 (reconexões por nó), 5 (tempo do Benign Zenoh no NetSecBed), 6 (`bidirectional_packets` × `src2dst_packets`, ligado a B8), 14 (p90 do SYN→RST, inteiro em ms), 17 (cauda da sentinela), 18 (`SIL_VOLTA_MIN_N` 0 ou 3), 19 (fonte do critério (c)). O item 7 foi resolvido pelo P5 (DP = 70 B no D1-proto-cal e no emulado) e entra no bloco abaixo. O 13 é a B9 | Douglas | verify / aceite |
| **B11** | Contradição do plano: a faixa de forma do P2 usa mín/máx(D1 inteiro, D1-cal), e isso lê janelas de teste, contra o §3.6. Só com o D1-cal, a C reprova do mesmo jeito (o p50 do Heavy também sai) | Douglas | linha "DoS Zenoh" do §3.3 |
| **B12** | Provisionamento: (a) o `preflight.sh` não confere se `firmware/traces_edge-iiotset/node*.csv` são **arquivos** (na OVH eles faltaram e o Docker criou diretórios vazios; o `mirror_xrce` saía calado); (b) `rmem_max` da Vultr não persistente; (c) OVH não pode reiniciar (o kernel muda para o 155) | frente de código / operador | segurança da rodada |
| **B13** | Métrica do XRCE: a regra "contexto temporal, sem fusão" está fixada. A representação concreta (`research/contexto-temporal/dos-scan/RECOMENDACAO.md`, módulo `ds_taxa_so_origem`) **existe desde 11/12**, escolhida sem ver dado da v6, com SHA-256 gravado acima (B13 da §8) antes da abertura única (§10, regra 4). Não bloqueia a captura | trilha dos-scan | avaliação |

Texto que seguia a tabela, também sem mudança: Depois que B1–B12 fecharem: aplicar B5/B6 (e B7, se aprovada) com `.orig-v6` e md5; reconstruir e recopiar a `d2/attacker:v6`; sincronizar; confirmar em um piloto curto o que mudou (DoS-Heavy XRCE na OVH com o laço novo, Scan com `taxa_max` em cada host, e o `DF_DOWNLINK` se for recalibrado); trocar os `<Pn>` nos cenários; rodar o `preflight.sh` com `PREFLIGHT_CONGELADO=1` em cada host e cenário (12 × PRONTO, a mesma impressão digital); regravar este arquivo com `"congelado": true` e os md5 e IDs novos. Só então a Fase 4.

---

## 8A. Limites que vão para o artigo

Estes são os limites que as decisões B2, B3, B4 (b), B8 e B11 mandam registrar. Eles dizem até onde o artigo pode afirmar fidelidade do D2/D3/NetSecBed-wifi-v6 ao testbed físico. Cada um está numa frase pronta para virar nota no texto. Os números são os **dos pilotos** que motivaram a decisão, com o arquivo onde estão (caminhos relativos a `docs/v6/`). Quando a rodada for aceita, a nota usa o valor medido **na rodada** pelo `verify_v6.py` e cita o do piloto como origem. Uma linha da §9 que reprovar na rodada e não estiver aqui **não** vira limite sem nova decisão escrita.

**RTT do handshake (B2)**

- **L1, Scan do Zenoh (porta 7447).** "No Scan do Zenoh, o tempo de handshake na porta 7447 não reproduz o do testbed físico: a mediana é de 12,0 ms no D1 (p10/p90 de 8,0/16,8 ms, n = 180) e de 1,97 ms no emulado com o ritmo fixo do nmap usado na rodada (p10/p90 de 1,46/13,1 ms; com o nmap sem teto, 27,8 ms), e o atraso fixo de 0,95 ms, calibrado no Fuzzing, que usa a mesma porta, não tem como corrigir o Scan sem desajustar o Fuzzing." Arquivos: `pilotos/P1.md`; `pilotos/dados/P1/porta-scan/rtt-scan-zenoh-por-porta.csv`, `L6-rtt-det.csv`, `L5-rtt-det.csv`.
- **L2, RoguePublisher do Zenoh.** "No RoguePublisher do Zenoh, o tempo de handshake não pôde ser conferido: o piloto teve um único handshake dentro da janela (2,72 ms, contra mediana de 1,88 ms no D1, n = 11), e o atraso de 0,95 ms foi confirmado só no Fuzzing (mediana 1,758 × 1,660 ms; p10 1,563 × 1,562 ms)." Arquivos: `pilotos/P1.md`; `pilotos/dados/P1/B/`.
- **L3, Scan do XRCE (p10).** "No Scan do XRCE, a mediana do handshake coincide com a do físico (3,94 × 3,89 ms), mas a distribuição emulada é estreita: o p10 fica 1,0 ms acima (3,89 × 2,89 ms) e o p90 abaixo (4,04 × 6,07 ms), porque o atraso fixo de 3,65 ms desloca a distribuição sem reproduzir a largura do físico (p50 − p10 de 1,0 ms no D1 e de 0,03 ms no emulado)." Arquivos: `pilotos/P1-xrce-ovh.md`; `pilotos/dados-ovh/d1cal-xrce.json`; `pilotos/dados-ovh/pilotos-ovh-resumo.tgz` (`p1-xrce-rtt365`).

**DoS do Zenoh, opção C (B3 e B11)**

- **L4, separabilidade Heavy × Light por compensação.** "No DoS do Zenoh, a separabilidade entre DoS-Heavy e DoS-Light pelo intervalo SYN→RST (acurácia balanceada do melhor limiar único) fica em 0,800 no emulado, perto dos 0,774 do físico, por compensação de erros e não por forma: com o limiar de 2 ms, 98,7 % dos fluxos Light do emulado ficam abaixo dele contra 70,3 % no físico, e 61,3 % dos Heavy ficam acima contra 84,6 %." Arquivos: `pilotos/P2.md`; `pilotos/dados/P1/B/B-zenoh/` (`analise.json`, `rtt.csv`).
- **L5, retransmissão de SYN-ACK no DoS-Heavy.** "No DoS-Heavy do Zenoh, 1,22 % dos handshakes emulados têm SYN-ACK retransmitido (7.780 de 637.771), contra 0,04 % no físico, e esses mesmos fluxos, de 4 a 7 pacotes, levam a 1,22 % a fração de fluxos com mais de 3 pacotes (0,04 % no físico), embora as fusões de fluxos de fato sejam só 7 (0,001 %)." Arquivos: `pilotos/P2.md`; `pilotos/dados/P1/porta-scan/retx_seq-B-zenoh.txt`; `pilotos/dados/P2/heavy-pacotes-por-fluxo.txt`.
- **L6, forma do SYN→RST.** "As caudas do intervalo SYN→RST do DoS do Zenoh não reproduzem as do físico: o p90 é de 31 ms no DoS-Heavy emulado contra 9 ms no D1 e de 2 ms no DoS-Light contra 7 ms; medida contra as janelas de calibração do D1, a mediana do Heavy também sai da faixa (4 ms contra 3 ms)." Arquivos: `pilotos/P2.md`; `pilotos/dados/P1/B/B-zenoh/`.

**DiscoveryFlood (B4 b)**

- **L7, cauda do DiscoveryFlood com o broker no cabo.** "A cauda do DiscoveryFlood não é reproduzida com o broker no cabo, e o erro tem sentido oposto nos dois protocolos: no Zenoh, a mediana de pacotes da cauda é 21 contra 99 no físico (0,21×); no XRCE, a cauda aparece em 0,67 das janelas contra 0,90 e tem mediana de 173,5 contra 39 pacotes (4,4×), números de 2 e 3 janelas de piloto." Arquivo: `pilotos/P6.md` (seção "Cauda do DiscoveryFlood").

**NetSecBed (B8)**

- **L8, UdpDos do XRCE.** "No NetSecBed, o UdpDos do XRCE não reproduz o físico em nenhuma das quatro variantes testadas: o teto de banda de 3729 kbit domina, o atacante emulado faz de 12,2 a 24,9 tentativas por socket contra 9,99 no físico, com 0,65× a 0,85× dos fluxos por janela, e o atraso da passagem de inundação (0,33 ou 2,0 ms) não altera o resultado." Arquivos: `pilotos/P5.md` (seção a); `pilotos/dados/P5/a/`, `pilotos/dados/P5/L3/`.
- **L9, EntityFlood do XRCE (classe que não chega).** "O EntityFlood do XRCE não chega ao físico: os pacotes do atacante saem a 0,94×, mas o Agent emulado devolve 0,10× dos pacotes de volta (325 contra 3.174 por janela), e o total fica em 0,72×, o que nenhuma taxa de envio corrige." Arquivos: `pilotos/P5.md`; `pilotos/dados/P5/voltaB-b-xrce/`.
- **L10, Memory do Zenoh (classe que não chega).** "O Memory do Zenoh não chega ao físico: os pacotes do atacante saem a 0,86–0,93×, mas o zenohd emulado devolve 20 a 21 pacotes por janela contra 12.461 no físico (0,002×), e o total fica em 0,43–0,46×; a causa provável, não confirmada no pcap, é o ataque não abrir sessão (sem INIT/OPEN), o que o zenohd emulado não responde." Arquivos: `pilotos/P5.md`; `pilotos/dados/P5/voltaB-c-zenoh/`, `pilotos/dados/P5/L4/`.
- **L11, taxas do NetSecBed Zenoh por compensação.** "No NetSecBed Zenoh, o critério de taxa é o total de pacotes por janela, como pré-registrado, e três classes só passam nele por compensação entre ida e volta: FragBomb 1,10× (ida 1,44×, volta 0,74×), Keepalive 1,13× (ida 1,36×, volta 0,67×) e Sequence 1,09× (ida 0,96×, volta 1,35×); só ProtoFuzz e Timestamp acertam os dois sentidos, com uma janela por classe." Arquivos: `pilotos/P5.md` (tabela de ida e volta); `pilotos/dados/P5/L4/`; `pilotos/ferramentas/nsv6-zenoh-p5b.env`.

---

## 9. Critérios de aceite (§3.3 do PLANO-V6, pré-registrados; só estatística de rede, nenhum classificador)

Referência = janelas de calibração do D1-v6 (§1), salvo onde o rascunho (itens 1–19) diz outra coisa.

**Nível fatia (`accept_slice.sh` + `diag/accept_v6.py`):** FATIA OK; 0 descarte no tcpdump; rótulos = janelas; nenhuma PULADA ou ERRO; isolamento de MAC; N nós no pcap; serviço de pé no fim; reassociação ≤ 2 amostras ruins; pcap até o fim; e os critérios novos:
- (a) a sentinela não registra evento ≥ 100 ms nem mais de 5 eventos ≥ 50 ms por hora durante a fatia, com cobertura ≥ 90 %. A cauda sem cobertura até o `t_end_real` (`sentinela-cauda-descoberta`) é **aviso**, gravado em `ACCEPT-v6.json`, e não reprova a fatia (B10 item 17; `STALL_CAUDA_REPROVA=0`);
- (b) `silence2.py`: silêncio ≥ 200 ms fora de ataque ≤ 2/h e volta conjunta ≤ 50 % dos silêncios. Os seis cenários congelados usam `SIL_VOLTA_MIN_N=3` (B10 item 18): a fração de volta conjunta só é lida com 3 ou mais silêncios;
- (c) `WMD_NL_RCVBUF` pedido = 262144, efetivo = 524288, e 0 descarte no netlink nas janelas de Fuzzing. A fonte é a amostragem do socket pela sentinela (rascunho 19).

Linhas de infraestrutura propostas em `pilotos/INFRA.md` (DHCP 310 B, 100 % broadcast, cadência 15,0 ± 0,5 s, 215–263 ACK por cliente por hora, anúncio do Agent 634 B em 2 IPs, gateway ≤ 60/h, multicast de fundo): **não fazem parte** do §3.3 do plano e não estão no código do aceite. Entram só se o Douglas aprovar antes do congelamento. Aqui ficam como informação.

**Nível dataset (`processing/verify_v6.py`):**

| Verificação | Critério | Leitura dos pilotos |
|---|---|---|
| Contagem por classe (sem-ruído) | [0,90; 1,10]× o D1, exceto Scan XRCE ≥ 0,88× e Scan do D3 ≥ 0,75× (≥ 0,90× com o broker cabeado) | Scan reprovaria sem o teto (B5) |
| Fuzzing XRCE | ≥ 99 % dos fluxos com ≥ 50 pacotes; duração mediana reportada | passa (P3) |
| DoS Zenoh | critério do P2 por classe; SYN-ACK retransmitido ≤ 1 %; acurácia balanceada H×L em [0,60; 0,90] | **reprovaria** (B3) |
| DoS XRCE | contagem [0,97; 1,03]× | **reprovaria na OVH sem B6** |
| RTT do handshake | p50 por tipo de janela a ±0,2 ms do D1 | **reprovaria** no Scan (B2) |
| Benign Zenoh, tempo | pausa 250–500 ms ≤ 10 % dos fluxos; mediana `dst2src_max_piat_ms` em [130; 230] ms; segmento > 200 B ≤ 1 % | não medido nos pilotos (janelas de 2 min) |
| Benign XRCE, reconexões | anúncios de vida curta [0,75; 1,25]× o D1; maior pacote do anúncio 634 B | 634 B passa; o DF do P6 saía 1,44×, artefato da cauda; no cabo recalibrado a `3400` → 0,995× (P7, B4) |
| DiscoveryFlood | fração de janelas com cauda a ±0,15 do D1; mediana de pacotes da cauda [0,5; 2]× | indício de reprovação nos dois protocolos (2–3 janelas) |
| Padding | menor pacote de ida < 60 B ≤ 0,5 % | passa (0 %) |
| Scan Zenoh UDP 7447:7446 | [0,8; 1,25] | passa (1,00) |
| Fluxos fundidos | DoS-Heavy/Light com > 3 pacotes (Zenoh) ou > 1 (XRCE) ≤ 0,1 % | **reprovaria** no Heavy Zenoh, pela retransmissão (B3) |
| NetSecBed | pacotes/janela [0,85; 1,15]× o físico; UdpDos fluxos/janela [0,8; 1,25]×; DP = 70 B sem resposta, 1 janela | **reprovaria** UdpDos, EntityFlood e Memory (B8) |
| MitM | fora do aceite (decisão de 04/12) | — |

Reprovação em qualquer linha = a rodada não é a v6. Ou se corrige e recaptura (v6.1, pós-hoc, com o motivo), ou a linha vira limite documentado, com decisão escrita do Douglas. **Hoje, pelos pilotos, pelo menos quatro linhas reprovariam.** Elas só podem virar limite por decisão escrita, registrada no PREREG final **antes** da captura.

---

## 10. Regras de avaliação (§3.6 do PLANO-V6, com a mudança de 10/12)

1. **Janelas de calibração:** split novo por janela, `XAI_SPLIT_SEED=20261210`, GroupShuffleSplit 70/30. As do treino são as de calibração (`docs/v6/janelas-calibracao.csv`, gap 150000 ms, decisão B9, §8.2). Pilotos e aceite só leem essas janelas do D1. Ressalva: as janelas de teste novas se sobrepõem às da v5, e vários parâmetros herdados (DF_DOWNLINK, SCAN_MIN_RATE, DOS_PPS, cauda do DF) foram medidos no D1 inteiro, por estatística de rede. Por isso o D1 não é o alvo principal.
2. **Alvo principal cego: o D1-r2 inteiro.** Até o congelamento e o aceite da v6, ninguém calcula número nenhum de v6 × D1-r2, nem estatística de rede. Piso = D1-cal → D1-r2 inteiro, com o mesmo modelo de treino. Avaliações: `D2-wifi-v6 → D1-r2`, `D3-wifi-v6 → D1-r2`, `D1-cal → D1-r2` (piso) e o inverso. Use **`XAI_TEST_SCENARIO_WHOLE=D1-r2`**, não `=1` (rascunho 16).
3. **Secundário:** D1-v6 com o split novo (teste = janelas que nenhum piloto usou), com a ressalva do item 1.
4. **Uma única abertura.** Depois do aceite de rede, a avaliação roda uma vez e tudo é publicado. Qualquer ajuste posterior vira v6.1, rotulada como pós-hoc, e só pode ser chamada de validação contra um alvo novo (D1-r3).
5. **Variância declarada:** 5 sementes de modelo (`XAI_MODEL_SEED`), XGBoost e RF, xgboost **3.2.0** fixado (o da v5), IC 95 % por bootstrap de 500 reamostragens das janelas de teste.
6. **Métricas fixadas antes:**
   - **XRCE: contexto temporal, SEM fundir DoS-Heavy, DoS-Light e Scan** (decisão do Douglas, 10/12). As classes ficam separadas. A representação temporal concreta sai de `research/contexto-temporal/dos-scan/RECOMENDACAO.md` (B13), escolhida só com dados que não são da v6, e o SHA-256 dela entra no PREREG antes da abertura. O teto de Bayes por cenário (`q4_vetores_identicos.py`) fica como contexto do fluxo isolado. **Isto substitui** o "XRCE com DoS+Scan unidos (teto 1,00)" do plano.
   - **Zenoh:** como no plano: DoS unido, com as 8 classes só como apêndice e a separabilidade Heavy×Light ao lado. Esta linha não foi reconfirmada pelo Douglas depois da decisão do XRCE (registrado, sem mudar).
   - SHAP só nos primeiros lugares, com features equivalentes agrupadas, e nunca nas classes de vetor único.
7. **Opcional, só com as placas:** D1-r3, o alvo de fato cego.

---

## 11. Critérios lidos pelo `verify_v6.py`

Mudanças em relação ao `PREREG-rascunho.md` (md5 `4faf64371977656babdc3046a049fe04`): `versao`; `win_gap_ms` dos clássicos em 150000, como nos pilotos (B9); `dp_tamanho_b` = 70 (P5); campos informativos `estado`, `hosts`, `metrica_xrce`, `bloqueios`, `codigo` e `cenarios`, que o verify ignora; e a lista **`limites`** (§0A.5), que o verify lê. **`"congelado": true`.**

```json criterios-v6
{
  "versao": "v6-2026-12-11-CONGELADO",
  "congelado": true,
  "estado": "CONGELADO em 2026-12-11T21:15Z: 6 cenarios gravados, preflight 12 de 12 PRONTO, impressao digital 125fede4af55. Ver PREREG secoes 0 e 0A.",
  "bloqueios": [],
  "hosts": {"captura": ["vultr", "ovh"], "analise": ["linode"], "vultr": ["D2-wifi-v6 zenoh", "D3-wifi-v6 zenoh", "NetSecBed-wifi-v6 zenoh", "NetSecBed-wifi-v6 xrce"], "ovh": ["D2-wifi-v6 xrce", "D3-wifi-v6 xrce"]},
  "metrica_xrce": "contexto-temporal-sem-fusao-DoS-Scan (RECOMENDACAO.md FEITO 11/12, modulo ds_taxa_so_origem, doc sha256 5caf981e..., B13)",
  "familia": "sem-ruido",
  "ip_atacante_sufixo": ".102",
  "broker_cabeado": true,
  "margem_janela_ms": 30000,
  "win_gap_ms": {"D2": 150000, "D3": 150000, "NetSecBed": 150000},
  "split": {"semente": 20261210, "xai_win_gap_ms_classico": 150000, "xai_win_gap_ms_netsecbed": 150000, "teste_inteiro": "D1-r2"},
  "nos": {"D1": 3, "D2": 3, "D3": 10, "NetSecBed": 2},
  "contagem": {"perfis": ["D2", "D3"], "faixa": [0.9, 1.1], "excluir": ["MitM"], "informativo": ["Benign"], "excecoes": {"D2": {"xrce": {"Scan": [0.88, 1.1]}}, "D3": {"xrce": {"Scan": [0.88, 1.1]}, "zenoh": {"Scan": [0.75, 1.1]}}, "D3-cabeado": {"xrce": {"Scan": [0.88, 1.1]}, "zenoh": {"Scan": [0.9, 1.1]}}}},
  "fuzzing_xrce": {"perfis": ["D2", "D3"], "min_pacotes": 50, "frac_min": 0.99},
  "dos_zenoh": {"perfis": ["D2", "D3"], "classes": ["DoS-Heavy", "DoS-Light"], "feature": "src2dst_min_piat_ms", "quantis": [10, 50, 90], "margem_ms": 0.5, "taxa_janela_min": 0.97, "synack_retx_max": 0.01, "separabilidade": [0.6, 0.9]},
  "dos_xrce": {"perfis": ["D2", "D3"], "classes": ["DoS-Heavy", "DoS-Light"], "faixa": [0.97, 1.03]},
  "rtt": {"perfis": ["D2", "D3", "NetSecBed"], "tol_p50_ms": 0.2, "tol_p10_ms": 0.3},
  "benign_zenoh_tempo": {"perfis": ["D2", "D3"], "informativo_em": ["NetSecBed"], "feature_pausa": "bidirectional_max_piat_ms", "pausa_ms": [250, 500], "frac_pausa_max": 0.1, "mediana_dst2src_max_piat_ms": [130, 230], "segmento_b": 200, "frac_segmento_max": 0.01},
  "benign_xrce_reconexoes": {"perfis": ["D2", "D3"], "porta": 7400, "min_ps_vida_curta": 200, "faixa": [0.75, 1.25], "normalizar_por_no": true, "maior_pacote_b": 634},
  "discoveryflood": {"perfis": ["D2", "D3"], "multicast": {"xrce": "239.255.0.1", "zenoh": "224.0.0.224"}, "limiar_longo": 1000, "tol_frac_cauda": 0.15, "faixa_pacotes_cauda": [0.5, 2.0]},
  "padding": {"perfis": ["D2", "D3", "NetSecBed"], "min_b": 60, "frac_max": 0.005},
  "scan_zenoh_udp": {"perfis": ["D2", "D3"], "faixa": [0.8, 1.25]},
  "fundidos": {"perfis": ["D2", "D3"], "classes": ["DoS-Heavy", "DoS-Light"], "max_pacotes": {"zenoh": 3, "xrce": 1}, "frac_max": 0.001},
  "netsecbed": {"perfis": ["NetSecBed"], "campo_pacotes": "bidirectional_packets", "faixa_pacotes_janela": [0.85, 1.15], "udpdos_faixa_fluxos_janela": [0.8, 1.25], "dp_janelas": 1, "dp_frac_sem_resposta_min": 0.99, "dp_tamanho_b": 70},
  "limites": [{"id": "L1", "perfis": ["D2", "D3"], "protocolos": ["zenoh"], "verificacao": "^RTT .*Scan.*: p(10|50) "}, {"id": "L2", "perfis": ["D2", "D3"], "protocolos": ["zenoh"], "verificacao": "^RTT .*Rogue.*: p(10|50) "}, {"id": "L3", "perfis": ["D2", "D3"], "protocolos": ["xrce"], "verificacao": "^RTT .*Scan.*: p10 "}, {"id": "L5", "perfis": ["D2", "D3"], "protocolos": ["zenoh"], "verificacao": "^DoS-Heavy: (SYN-ACK retransmitido|fluxos com > 3 pacotes) "}, {"id": "L6", "perfis": ["D2", "D3"], "protocolos": ["zenoh"], "verificacao": "^(DoS-(Heavy|Light): p90|DoS-Heavy: p50) de "}, {"id": "L7", "perfis": ["D2", "D3"], "protocolos": ["xrce", "zenoh"], "verificacao": "^DF: (caudas por longo|mediana de pacotes da cauda) "}, {"id": "L8", "perfis": ["NetSecBed"], "protocolos": ["xrce"], "verificacao": "UdpDos: (pacotes|fluxos) por janela "}, {"id": "L9", "perfis": ["NetSecBed"], "protocolos": ["xrce"], "verificacao": "EntityFlood: pacotes por janela "}, {"id": "L10", "perfis": ["NetSecBed"], "protocolos": ["zenoh"], "verificacao": "Memory: pacotes por janela "}],
  "codigo": {"impressao_digital": "125fede4af55", "imagem_attacker_v6": "sha256:29f2d226426be460b43726aff716fd9d7d0546689146e1726b4e551ca1ab9885", "md5": {"d2-emulation/gen_campaign_emu.sh": "4dd95e71ca649a125d5a47d0f66b31bf", "d2-emulation/images/attacker/orchestrator_emu.py": "fded2d8c544915e8f01982c8e0ea5df6", "d2-emulation/wifi/topo_wifi.py": "3290f7089a04af4eeeb66f6d130a3337", "d2-emulation/wifi/preflight.sh": "32e21dc8819ea911c8dbc94786721033", "processing/verify_v6.py": "f057e4a8ad3984d570bf2494a5c2a6b0", "d2-emulation/wifi/diag/accept_v6.py": "afe1de5e022d2a02b575e1e32caa1d16"}},
  "cenarios": {"d2v6-xrce.env": "ddf8bf8c6c03582257d8c26bfe3e3834", "d3v6-xrce.env": "f3504a03d37f20fc1b0f49cefaba4f91", "d2v6-zenoh.env": "49e32bdb51fb2b64bb689286a0acd2eb", "d3v6-zenoh.env": "1c334c0d9bf0eef625ad5cac6f06183b", "nsv6-xrce.env": "b57ce38d167e76a1ee90bdbfc7b09824", "nsv6-zenoh.env": "760ed623542d0f0f14b7538b745f0330"}
}
```

---

## 12. Tempo de relógio estimado para as capturas (depois de destravar)

Base: lote = 3 h de captura + ~5 min para subir e descer; aceite com `silence2.py` ~5–10 min por lote; montagem medida nas rodadas de 03–06/12. Na opção C, o DoS do D2/D3 fica in-band, sem a passagem de inundação.

| Host | Rodada | Fatias / P | Lotes | Estimativa |
|---|---|---|---|---|
| Vultr | D2 Zenoh | 12 / 6 | 2 | ~7 h |
| Vultr | D3 Zenoh | 12 / 4 | 3 | ~10 h 20 |
| Vultr | NetSecBed Zenoh | 4 / 4 | 1 | ~5 h 40 (com a inundação de 4 classes) |
| Vultr | NetSecBed XRCE | 4 / 4 | 1 | ~4 h 10 (com o UdpDos, se ficar na inundação) |
| Vultr | controle cruzado (1 fatia XRCE) | 1 | 1 | ~3 h 10 |
| **Vultr, total** | | | | **~30 h** (~27 h sem o controle cruzado) |
| OVH | D2 XRCE | 12 / 4 | 3 | ~10 h |
| OVH | D3 XRCE | 12 / 3 | 4 | ~13 h 30 |
| OVH | controle cruzado (1 fatia Zenoh) | 1 | 1 | ~3 h 10 |
| **OVH, total** | | | | **~26,5 h** (~23,5 h sem o controle cruzado) |

**Relógio da Fase 4, com Vultr e OVH em paralelo: ~30 h** (~27 h sem o controle cruzado). Cada lote reprovado no aceite (`MAX_TRIES=2`) soma ~3 h ao host dele. As correções B5/B6/B7, a imagem, os pilotos de confirmação e o preflight **já foram feitos** (§0A); o relógio acima conta a partir do lançamento.

---

## Apêndice A: md5 de todo o código (WSL, congelamento, 2026-12-11T21:15Z)

Recalculado no congelamento. Em relação à lista de 11/12 ~15:40 UTC mudaram 6 arquivos: `d2-emulation/gen_campaign_emu.sh`, `d2-emulation/images/attacker/orchestrator_emu.py`, `d2-emulation/wifi/diag/accept_v6.py`, `d2-emulation/wifi/preflight.sh`, `d2-emulation/wifi/topo_wifi.py`, `processing/verify_v6.py`. Os 13 fontes dos binários de protocolo (`d2-emulation/images/attacker/proto_src*`) entram agora um a um no fim da lista, junto com os 6 cenários congelados e os dois scripts de congelamento; o agregado antigo (`5bdac513d011fe6db5293c16e6ddaf1d`) não trazia o comando exato e por isso não foi recalculado.

```
742ec95c2ee9488998ba3dadfd506ea5  d2-emulation/benign_test.sh
0cd7853de6b897436c64a5832a5437e6  d2-emulation/build_images.sh
c9a6cfd8a68b007132768e6679c759d6  d2-emulation/capacity_test.sh
4bfe14673a7e6687680a16dcd3e8eef8  d2-emulation/compare_blocks.py
ec67e485c8ccf8daa056ae008fb6ac61  d2-emulation/compare_classes.py
d22387b1ed5043a1def0a5159017072e  d2-emulation/compare_d1_d2.py
b1acb9199869e68e632c1ae257216a74  d2-emulation/compare_pilot.py
4d0f17b01a763d420c8f6913429c2f98  d2-emulation/d2_full.sh
4cdf909af9df1c310bb33f6c20cc4099  d2-emulation/d2_run.sh
b19162b5b2d3a3879d19789d7f275f66  d2-emulation/d2_sliced.sh
eb833b5287f27183f95139d32b5f68ba  d2-emulation/d3_full.sh
9f598623471abb1feeee0a44f0f7dc51  d2-emulation/d3_scale.sh
4dd95e71ca649a125d5a47d0f66b31bf  d2-emulation/gen_campaign_emu.sh
82e18f4de2eae956e246a903c9b94271  d2-emulation/images/attacker/Dockerfile
8775d7d9af9fa7abb312ad7d401d3e16  d2-emulation/images/attacker/Dockerfile.v6
77103412f175cba7a4ca690104bfca53  d2-emulation/images/attacker/Dockerfile.xrce
ef8971655a4d6e1eb0610f1711d783ac  d2-emulation/images/attacker/build_xrce.sh
fded2d8c544915e8f01982c8e0ea5df6  d2-emulation/images/attacker/orchestrator_emu.py
2a4554c6e6202f3f478d85a6d55eafe5  d2-emulation/images/broker_xrce/Dockerfile
cd065f5f19b9312979a368ac8b82011b  d2-emulation/images/broker_xrce_wifi/Dockerfile
a8c0ed05c68e558d699911a4bbc6276e  d2-emulation/images/broker_zenoh_wifi/Dockerfile
f030f84d703afecb4ab003cf2bd09fb7  d2-emulation/images/node_xrce/Dockerfile
e38bf266e4a93c119efb2433e36a186b  d2-emulation/images/node_xrce/mirror_xrce.c
43af38bc6f2f5a7ca6e3fc339935a027  d2-emulation/images/node_zenoh/Dockerfile
598d8d58c346e53ef54da62ec53f2b7d  d2-emulation/images/node_zenohpico/Dockerfile
5df243bd3f3d11cf0d67fa3acfb2fe3c  d2-emulation/images/node_zenohpico/mirror_zenoh.c
ef839f61cb1eaebd2d310cdd71905ef0  d2-emulation/images/processing/Dockerfile
aa9c3c6ad82bd1bc2bc0080f2abefa34  d2-emulation/merge_slices.py
582d546705f7f2362879d25152ed7996  d2-emulation/netimpair.sh
84335650ced74c13088b4c125eeab4ce  d2-emulation/nodes_lib.sh
dd05bf8673fcbb8139658b89de25a11c  d2-emulation/process_emu.sh
06e5437dcbec844c14c88f17f1acd945  d2-emulation/run_campaign.sh
f61f3226860afdc167a773c0dbf3024b  d2-emulation/wifi/accept_slice.sh
ad9b3f15e16252c5c095f80ad91e104a  d2-emulation/wifi/build_images_wifi.sh
b59032ce6b1fb8449df62e79994267c3  d2-emulation/wifi/d2_wifi_full.sh
5d96585754d28577d6fbe95c2f13c18c  d2-emulation/wifi/dhcp_router.py
afe1de5e022d2a02b575e1e32caa1d16  d2-emulation/wifi/diag/accept_v6.py
6f7f6f58db274174209ed2ddda19b07b  d2-emulation/wifi/diag/infra_check.py
f38d84dddd1eaee01d2fb62d312daf2c  d2-emulation/wifi/diag/manifest_v6.py
0f50cb854409c501ffd51fd77a2a3ebc  d2-emulation/wifi/diag/silence2.py
3837c533df7476abe327345da637b675  d2-emulation/wifi/diag/stall.py
eb69dc9ba114a6ce326f14c4c4659911  d2-emulation/wifi/discpoison_prober.py
f0552eef7184d1aa24a367b67e3d529a  d2-emulation/wifi/make_pilot_campaign.py
2ea69b8341a221786a716fa67eddec98  d2-emulation/wifi/post_compact.sh
32e21dc8819ea911c8dbc94786721033  d2-emulation/wifi/preflight.sh
e09fa52d2b6386c9ed5be36c4c017f94  d2-emulation/wifi/recap_extra.sh
c50f33a70981f013d77830753cee23e7  d2-emulation/wifi/reextract_split.sh
117915ada539bad01249883f97c041cc  d2-emulation/wifi/run_wifi.sh
9f6a2e84b1fc86eb198da88a7de685cf  d2-emulation/wifi/sanity_wifi.py
143cbb008942ae0a41d49bb088ba02cd  d2-emulation/wifi/sentinel_stall.sh
36268bc2686530934419b4c4f7e2adaf  d2-emulation/wifi/setup_vps.sh
3290f7089a04af4eeeb66f6d130a3337  d2-emulation/wifi/topo_wifi.py
ed1bc4f82aadb42ef3f28cb6c8ea8d0e  d2-emulation/wifi/v4/linode/concat_recap.py
e77853dab31490f314e22ee8f2f107a6  d2-emulation/wifi/vps_stats.sh
7327a5193fedee09044111845523da0f  d2-emulation/wifi/wifi_cleanup.sh
3b894c7869f0a7db8bdb03f1c1e3c530  d2-emulation/wifi/wifi_cleanup_all.sh
a299e89a80fe2cfea326ef77dcf91d90  d2-emulation/wifi/wifi_finalize.sh
55fb92c42bafa2852818b8e9d69520ae  d2-emulation/wifi/wifi_guard.sh
d874a8608f1b80c5f9c937bc325337c3  d2-emulation/wifi/wifi_round.sh
d7d98c1f2f4ccb03a446d4cc6074348a  d2-emulation/write_manifest.sh
a0c9a50f64f1e808b5e17191d5f4ce1b  processing/analyze_d2_variant.py
3e7fd6b31e0731eb548f5e2968cbd2a3  processing/analyze_feature_importance.py
7f4760b52fa4f9814860bedcfb180fe4  processing/class_cache.py
4db20aa3fc158c813026b688f3870fc4  processing/clean_dataset.py
bb47c98939cb10429f2b86f776049434  processing/compare_rounds.py
95eee4d896d74ddc05df950fa74c2100  processing/entregas_2411.py
3b0cf2ec9976a34d6a71115328b69aa5  processing/extract_features.py
00b9cdfa8509bb581d73720088418884  processing/feature_audit_stability.py
5cec39e61d7f65e415632b1353cd1b88  processing/fix_flood_labels.py
1705d7a1a60cc57d7c4ff5516f7fa1c0  processing/flowroles.py
a961d578d2a2083c22aad44b9085eb7f  processing/label_flows.py
52dc96c0a66b0e21c51cec6b043e9a7a  processing/make_release_zips.py
ed2cdcf32dc6e64e5fab15cbaf8e8a30  processing/pad_frames.py
208b541269180f2ec57d83eb79249d24  processing/padding_counterfactual.py
d9bb04b6ff71b0b6032996600d112301  processing/plot_d2_variant.py
dfddd747695fbda662e5151af5d08a70  processing/quality_scanfix.py
64931d3a00e06b1b95d236327cd930e3  processing/regen_mitm_v2.sh
7dcf8958c428126d229a94323a546413  processing/relabel_mitm.py
0610b4beba6c8897e6afc02e4368f8ff  processing/relabel_xrce_from_pcap.py
cdee0c8462ce755dfc5f5ab5415c077c  processing/report_netsecbed_wifi.py
418a8011faa9f87c6d10e5c36b5d850d  processing/report_transfer_xai.py
723019938cc1b1760124465f2e0baf4a  processing/rescale_time.py
20e6300659bd0f7114af495437dab4a2  processing/run_pipeline.sh
ccff6d6c638048d3fe88c447e882601e  processing/splice_windows.py
9c1be458b3f4d6fbde0375fdb05d9571  processing/split_pcap_windows.py
c8d44d30baf57d5ed0499971b29fa5f4  processing/stat_benign_by_class.py
976c53ef4fe8302f4637c21ab56297ba  processing/stat_compare.py
9ed9358949813332d4de14a3ff7c4f2b  processing/stat_replicate_check.py
c27494a953311f2254878d9ea769bfec  processing/stat_report.py
6720d424f7153e4e7f9ca6af03b51cde  processing/summarize_clean.py
a8389a94fae4a9d0385da65dd11965c0  processing/transfer_xai.py
0a42cdaf3b31195a33e8ed488f9d70b8  processing/v3_diag_df.py
a11895e8a61ad08c3af18c26f57b20ad  processing/v3_diag_mitm.py
765e484762641bec3d50e39a1c67ac2d  processing/verify_pad_dos.py
f48e6c8b1e1670a02d46599b93e5f9e6  processing/verify_scan_merge.py
ba6ca4dc2fdd38fb9d1261dfb0162251  processing/verify_v3.py
f057e4a8ad3984d570bf2494a5c2a6b0  processing/verify_v6.py
b6b12a4a6464cf4711683335cfdf91b5  processing/vm_analysis.sh
fc5924e527f1b8dfbeb35f75e547c333  processing/wifi_feature_report.py
6c3ce98ae29db213acf9f9e87344183e  docs/v6/congelamento/congela_cenarios.py
bd1c105b86b71d8197edab8f6f76dbb5  docs/v6/congelamento/congela_prereg.py
ddf8bf8c6c03582257d8c26bfe3e3834  d2-emulation/wifi/scenarios/v6/d2v6-xrce.env
f3504a03d37f20fc1b0f49cefaba4f91  d2-emulation/wifi/scenarios/v6/d3v6-xrce.env
49e32bdb51fb2b64bb689286a0acd2eb  d2-emulation/wifi/scenarios/v6/d2v6-zenoh.env
1c334c0d9bf0eef625ad5cac6f06183b  d2-emulation/wifi/scenarios/v6/d3v6-zenoh.env
b57ce38d167e76a1ee90bdbfc7b09824  d2-emulation/wifi/scenarios/v6/nsv6-xrce.env
760ed623542d0f0f14b7538b745f0330  d2-emulation/wifi/scenarios/v6/nsv6-zenoh.env
6e415e3a6b03e342e31ecc20b03fa846  d2-emulation/images/attacker/proto_src/attack_dos_keepalive_flood.c
50968255bdb5da4027e6f3baf80f955e  d2-emulation/images/attacker/proto_src/attack_fragment_bomb.c
4de507e2c1ffcd0e643dbf691fca70ff  d2-emulation/images/attacker/proto_src/attack_memory_exhaustion.c
04d7beffc537a2556d84b1ebb21e9248  d2-emulation/images/attacker/proto_src/attack_protocol_fuzzer.c
dd5ce687c193b405cd409447dfa1f8bd  d2-emulation/images/attacker/proto_src/attack_sequence_exhaustion.c
cd903cb77277065caeeb85ec4641bef9  d2-emulation/images/attacker/proto_src/attack_timestamp_manipulation.c
04c71a1de2883a7f272bb2a220d410e4  d2-emulation/images/attacker/proto_src_xrce/attack_discovery_poison.c
63da20d5746b75034e1682c554731bc9  d2-emulation/images/attacker/proto_src_xrce/attack_entity_flood.c
c6d2ab84b8099c2868ba4d5cd7641afb  d2-emulation/images/attacker/proto_src_xrce/attack_fragment_abuse.c
6cf5a3f2b6850a4129d84ea25a46f75f  d2-emulation/images/attacker/proto_src_xrce/attack_malformed_inject.c
7df23858fda7e49f32b9e80d6a37651c  d2-emulation/images/attacker/proto_src_xrce/attack_session_hijack.c
d84652fcea0eaa1cf0723506295d83b8  d2-emulation/images/attacker/proto_src_xrce/attack_time_desync.c
df8ca192b5a9900848fb5a2f5d453833  d2-emulation/images/attacker/proto_src_xrce/attack_udp_dos.c
```

SHA-256 das linhas acima desta (head -n -1): 741c91a0e2c1e1ee8811063e8c4e7eff1bbb8bd3cb71f5683770bd4aaa559b84
