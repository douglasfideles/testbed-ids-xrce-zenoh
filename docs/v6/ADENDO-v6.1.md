# Adendo v6.1 ao pré-registro da v6 (pós-hoc)

- **Data:** 2026-12-12 (UTC).
- **Pré-registro a que se refere:** `docs/v6/PREREG.md`, congelado em 2026-12-11T21:15Z, SHA-256 `f788459327a7dd708fa79341a8d9e7377e4f7e522c18c80865d5b70c5c30d6be`. O arquivo congelado **não foi alterado**.
- **Natureza:** tudo o que está aqui foi decidido **depois** de ver os relatórios de rede do D2 Zenoh e do D2 XRCE da v6. Pela §9 do pré-registro e pelo §2.7 do plano, isso é "v6.1" e deve aparecer como pós-hoc em qualquer texto.
- **Decisão:** Douglas, 12/12/2026, em resposta à pergunta "as duas contagens do DiscoveryFlood viram limites pós-hoc, e eu tento corrigir o Benign do Zenoh com um piloto na Vultr depois que a fila dela terminar?" — resposta: "Sim".
- **O que não muda:** nenhum classificador foi rodado; o D1-r2 continua fechado; as filas da Fase 4 seguem como lançadas; o `verify_v6.py` não foi alterado, então as linhas abaixo continuam saindo como "REPROVOU" nos relatórios e são lidas com este adendo.

## 1. Limites pós-hoc (LP)

Os nomes são LP para não confundir com os limites L1–L11, registrados antes das capturas.

### LP1 — contagem do DiscoveryFlood no XRCE

- **Linha do relatório:** "contagem DiscoveryFlood em [0,90; 1,10]× a referência", perfil D2, XRCE.
- **Medido (D2-wifi-v6 × D1-v6):** 104 fluxos contra 118 (0,881×). Para passar seriam 107 a 129.
- **Causa:** fluxos longos da inundação 60 contra 63; caudas curtas depois do fluxo longo 44 contra 54. É o mesmo efeito do limite L7 (cauda do DiscoveryFlood com o broker no cabo), visto pela linha da contagem: a verificação das caudas passa na sua tolerância (0,73 contra 0,86 por fluxo longo, ±0,15), e a faixa da contagem é mais estreita que ela. O único parâmetro que mexe na cauda é o `DF_DOWNLINK`, calibrado por regra escrita antes pelas reconexões (0,959×, passa).
- **Arquivos:** `docs/v6/qualidade/QUALIDADE-D2-wifi-v6-xrce-semRTT.md`; `docs/v6/qualidade/diag/diag_d2x.py`.

### LP2 — contagem do DiscoveryFlood no Zenoh

- **Linha do relatório:** "contagem DiscoveryFlood em [0,90; 1,10]× a referência", perfil D2, Zenoh.
- **Medido:** 187 fluxos contra 236 (0,792×). Para passar seriam 213 a 259.
- **Causa:** o fluxo do ataque fecha (113 contra 118, para 224.0.0.224:7446). Faltam fluxos auxiliares rotulados dentro da janela: ICMP do atacante ao broker (10 fluxos em 9 das 36 janelas, 3 pacotes, contra 39 fluxos em 31 janelas, 10 pacotes) e respostas UDP do broker ao atacante, que no físico se partem em mais fluxos (64 contra 79, com as mesmas 60 portas de destino). Não há parâmetro de cenário que controle esses subprodutos.
- **Arquivos:** `docs/v6/qualidade/QUALIDADE-D2-wifi-v6-zenoh-semRTT.md`; `docs/v6/qualidade/diag/diag_d2z.py`, `diag4.py`.

### Alcance dos LP

Valem para o D2 e para o D3 do mesmo protocolo **quando a mesma linha reprovar pela mesma causa**. Reprovação da mesma linha por outra causa, ou de outra linha, pede decisão nova.

## 2. Item aberto: Benign do Zenoh com segmento > 200 B

- **Linha do relatório:** "Benign: segmento > 200 B ≤ 1,0 %", perfil D2, Zenoh. **Medido:** 11,72 % (378 fluxos) contra 0,00 % no físico; na v5 era 12,61 %.
- **Causa:** 92 % desses fluxos estão em janelas de DiscoveryFlood. Com o atraso de descida da inundação (`DF_DOWNLINK=2700,500,15`), o TCP do Linux no nó emulado junta publicações em segmentos de até 1.448 B e perde poucos pacotes (−13 %); o ESP32 manda cerca de metade dos pacotes (−48 %) e não passa de 130 B. O critério supunha que a causa fosse o congelamento do host; não era.
- **Decisão:** **tentar corrigir**, com piloto na Vultr **depois** que a fila dela terminar e **antes** de abrir o D1-r2.
- **Regra, escrita antes do piloto:**
  1. Os critérios do piloto são os da §9 do pré-registro para "Benign Zenoh, tempo", sem mudança (pausa 250–500 ms ≤ 10 % dos fluxos; mediana de `dst2src_max_piat_ms` em [130; 230] ms; segmento > 200 B ≤ 1 %), mais as condições da seção 3 deste adendo.
  2. A referência do piloto são só as janelas de calibração do D1-v6 (`docs/v6/janelas-calibracao.csv`).
  3. Se o piloto passar: recapturar o D2 e o D3 Zenoh com a correção, como **v6.1**, no mesmo host (Vultr) e com o resto do cenário congelado. As rodadas Zenoh já capturadas ficam guardadas como "v6 sem a correção".
  4. Se o piloto não passar: a linha vira o limite pós-hoc **LP3**, com a causa acima, e as rodadas já capturadas valem.
  5. Em nenhum dos casos se roda classificador ou se lê o D1-r2 para decidir.

## 3. Condições e alvos do piloto

Escrito em 2026-12-12T13:04Z, antes de qualquer piloto, com a fila da Vultr ainda capturando.

### 3.1 O que o físico faz na inundação (só janelas de calibração do D1-v6: 42 de DiscoveryFlood, 153 de Benign)

Fluxos Benign do nó para o broker (TCP 7447), medidos por `docs/v6/qualidade/diag/alvo_benign_df.py`. O emulado é o D2-wifi-v6 Zenoh já capturado.

| Fluxos Benign | | n | Pacotes de ida (mediana) | Bytes de ida (mediana) | Intervalo médio de ida (mediana) | Maior intervalo de ida (mediana) | Com segmento > 200 B |
|---|---|---|---|---|---|---|---|
| Fora da inundação | físico | 1.988 | 1.174 | 101.997 | 102 ms | 165 ms | 0,00 % |
| | emulado v6 | 2.936 | 1.237 | 107.268 | 97 ms | 141 ms | 3,10 % |
| ≥ 30 s dentro da inundação | físico | 228 | 624 | 47.775 | 178 ms | 5.519 ms | 0,00 % |
| | emulado v6 | 288 | 1.071 | 99.294 | 111 ms | 2.174 ms | 99,65 % |
| ≥ 100 s dentro da inundação | físico | 16 | 436 | 35.924 | 274 ms | 5.518 ms | 0,00 % |
| | emulado v6 | 45 | 1.012 | 97.022 | 118 ms | 2.259 ms | 100,00 % |

Leitura: na inundação o ESP32 **deixa de enviar** cerca de dois terços das publicações (os bytes caem 65 %, o tamanho do pacote não muda). O nó emulado atrasa, junta e entrega quase tudo (bytes −9,5 %).

### 3.2 Correção candidata

Só no nó Zenoh emulado (imagem `node_zenohpico`), ligada por variável de ambiente e desligada por padrão, para que o comportamento congelado não mude sem ela:

- **(a)** uma publicação por segmento TCP (o envio marca o fim do registro, e o Linux não junta registros);
- **(b)** buffer de envio pequeno (`SO_SNDBUF`), para o publicador travar enquanto os ACKs estão retidos pelo atraso de descida, como a fila curta do lwIP no ESP32.

Botões do piloto: o tamanho do buffer de envio; e, só se nenhum tamanho servir, o atraso do `DF_DOWNLINK` do Zenoh (hoje `2700,500,15`, sem critério próprio no pré-registro). Nada mais muda no cenário `d2v6-zenoh.env`.

### 3.3 Condições para o piloto passar

- **C1.** Benign com segmento > 200 B ≤ 1 % dos fluxos (critério do pré-registro).
- **C2.** Pausa de 250–500 ms ≤ 10 % dos fluxos Benign e mediana de `dst2src_max_piat_ms` em [130; 230] ms (critérios do pré-registro).
- **C3.** Nada que passa hoje piora: as duas linhas da cauda do DiscoveryFlood continuam dentro da tolerância, e a mediana de pacotes de ida do Benign **fora** da inundação fica a ±3 % de 1.237.

### 3.4 Regra de escolha (não é condição de aprovação)

Entre as configurações que cumprem C1–C3, fica a que tiver a mediana de pacotes de ida dos fluxos Benign com ≥ 30 s dentro da inundação mais perto de 1,00× o físico (624). O relatório diz se ficou em [0,75; 1,25]× (468 a 780) e traz também bytes e intervalos da tabela 3.1, só como informação.

### 3.5 Formato e teto

Vultr, depois do fim da fila; campanha de piloto com pelo menos 6 janelas de DiscoveryFlood separadas por ≥ 345 s de benigno, como no P7. No máximo duas rodadas de piloto e seis configurações no total. Se nenhuma cumprir C1–C3, vale o item 4 da seção 2 (limite LP3).

## 4. Registro de uma leitura fora das janelas de calibração

O diagnóstico de 12/12 (`diag_d2z.py`, `diag2.py`, `diag3.py`, `diag4.py`, `diag_d2x.py`) leu o D1-v6 inteiro, e não só as janelas de calibração, para localizar a causa das reprovações (contagens por destino e por janela de ataque). Nenhum parâmetro foi escolhido com esses números. Os alvos do piloto (seção 3) são medidos só nas janelas de calibração.

## 5. Bancada funcional da correção (Linode, 2026-12-12 ~14:30 UTC; não é captura nem piloto de aceite)

Feita para saber se o mecanismo funciona e quais tamanhos de buffer levar ao piloto. Um `zenohd` com o assinante e seis nós em contêineres numa bridge Docker, 60 s sem atraso, 150 s com o mesmo netem do `DF_DOWNLINK` (2700 ± 500 ms, perda 15 %) na descida de cada nó, 30 s sem atraso. Mede só o que o nó envia. Script e saída: `d2-emulation/images/node_zenohpico/v61/bancada_v61.sh`; Linode `/root/analise/v6-verify/bancada-v61/r2/`.

| Configuração do nó | Pacotes de dados por segundo, sem atraso | Com atraso | Maior carga TCP com atraso | Pacotes com mais de uma publicação |
|---|---|---|---|---|
| congelado (sem as variáveis) | 11,0 | 9,6 | 759 B | 13 |
| `ZP_TCP_EOR=1` | 11,0 | 10,0 | 33 B | 0 |
| `ZP_TCP_EOR=1`, `ZP_TCP_SNDBUF=4608` | 10,9 | 3,5 | 33 B | 0 |
| `ZP_TCP_EOR=1`, `ZP_TCP_SNDBUF=8192` | 10,8 | 5,9 | 33 B | 0 |
| `ZP_TCP_EOR=1`, `ZP_TCP_SNDBUF=16384` | 10,9 | 9,4 | 33 B | 0 |
| `ZP_TCP_EOR=1`, `ZP_TCP_SNDBUF=32768` | 10,9 | 10,1 | 33 B | 0 |

Referência física (tabela 3.1): 436 pacotes em 120 s (3,6 por segundo) nos fluxos inteiros dentro da inundação. Sem atraso, as seis configurações se comportam igual.

**Configurações que vão ao piloto da Vultr** (dentro do teto de seis): `EOR` só; `EOR` + 4608; `EOR` + 6144; `EOR` + 8192. A escolha entre elas é pela regra 3.4, com os dados do piloto, não com os da bancada.

**Arquivos da correção (nenhum arquivo congelado foi alterado):**

- `d2-emulation/images/node_zenohpico/v61/zp_tcp_v61.patch` (md5 `ebfdbbc7cf251151b89514d004f36120`): patch do `src/link/transport/tcp/tcp_posix.c` do zenoh-pico 1.10.1; só age com as variáveis de ambiente.
- `d2-emulation/images/node_zenohpico/v61/Dockerfile` (md5 `2d37dc91647d6a1668f4533663243329`): imagem `d2/node_zenohpico:v61`, construída sobre a congelada. Na Linode: `sha256:a69fa97a73bd…`.
- `d2-emulation/wifi/v61/topo_wifi.v61.patch`: mudança aditiva no `topo_wifi.py` (`NODE_IMAGE_ZENOH`, repasse de `ZP_TCP_EOR` e `ZP_TCP_SNDBUF`), **ainda não aplicada**; só entra nos hosts de captura depois do fim das filas, com cópia `.orig-v6` e md5.

## 6. Item aberto: Keepalive do NetSecBed Zenoh (2026-12-12 ~22:30 UTC)

- **Linha do relatório:** "Zenoh-Keepalive: pacotes por janela em [0,85; 1,15]× a ref-cal", perfil NetSecBed, Zenoh (`QUALIDADE-NetSecBed-wifi-v6-zenoh-semRTT.md`). **Medido:** 1,375× (2.344.778 pacotes por janela em 12 janelas, contra 1.705.512 nas 8 janelas de calibração do D1-proto). Não casa com nenhum limite da §8A.
- **Causa** (`docs/v6/qualidade/diag/diag_ns.py`, só janelas de calibração no físico):

| Sentido | Emulado (12 janelas) | Físico (8 janelas de calibração) | Razão | No piloto P5 (1 janela) |
|---|---|---|---|---|
| Ida (atacante → zenohd) | 1.533.134 | 1.127.305 | 1,360× | 1.535.380 (1,362×) |
| Volta (zenohd → atacante) | 811.644 | 578.207 | 1,404× | 384.934 (0,67×) |
| Total | 2.344.778 | 1.705.512 | 1,375× | 1.920.314 (1,13×) |

  O atacante emulado envia 36 % acima do físico com a taxa de 4509 kbit, como no piloto (o P5 não mexeu nessa taxa). O que mudou foi a volta: na rodada o zenohd responde 0,529 pacote por pacote recebido (0,50 a 0,56 nas 12 janelas), quase igual ao físico (0,513); na única janela do piloto tinha respondido 0,251. O L11 contava com essa compensação entre ida e volta, e ela não se repetiu. Não sei por que a janela do piloto teve metade da resposta; as 12 janelas da rodada concordam entre si.
- **As outras classes ficaram como o L11 e o L10 descrevem:** FragBomb 1,132× (ida 1,437×, volta 0,806×), Sequence 1,052× (ida 0,951×, volta 1,247×), Timestamp 0,967× (ida 0,940×, volta 0,996×), ProtoFuzz 0,868× (ida e volta iguais), Memory 0,427× (ida 0,849×, volta 0,003×; L10).
- **Decisão:** **tentar corrigir**, na Vultr, depois que a fila dela terminar e antes de abrir o D1-r2. É extensão minha da orientação do Douglas (corrigir o que tem conserto de um parâmetro só); foi comunicada a ele em 12/12 antes da execução e ele pode vetar.
- **Regra, escrita antes da recaptura:**
  1. O critério é o do pré-registro, sem mudança: total de pacotes por janela em [0,85; 1,15]× das janelas de calibração do D1-proto. Condição a mais, para não passar outra vez por compensação: a ida sozinha também tem de ficar em [0,85; 1,15]×. A volta é só relatada.
  2. A taxa nova sai da regra do P5 (taxa nova = taxa atual × físico / medido), aplicada à ida: 4509 × 1.127.305 / 1.533.134 = **3315 kbit** em `attack_keepalive`. Nada mais muda no cenário. Se a volta mantiver 0,529 por pacote, o total esperado é 1,01×.
  3. Formato: a passagem de inundação inteira é refeita (as 4 classes, 48 janelas, meio desligado, mesma ordem da campanha, cerca de 1 h 50), para que as janelas do Keepalive tenham os mesmos vizinhos e o mesmo pós-processamento da passagem congelada. Só as 12 janelas do Keepalive são usadas; FragBomb, Sequence e Timestamp continuam sendo as da rodada aceita.
  4. Se passar: o **NetSecBed-wifi-v6.1** Zenoh é a rodada aceita com as janelas do Keepalive trocadas pelas da recaptura, com o mesmo `wifi_finalize.sh` e `splice_windows.py` (fonte `recap` no 6º campo do spec). A conferência é rodada de novo no conjunto inteiro, e nenhuma outra linha pode piorar. O dataset v6 fica guardado como "v6 sem a correção".
  5. Se não passar: cabe **uma** segunda tentativa, com a taxa corrigida pela mesma regra sobre o resultado da primeira. Se reprovar de novo, a linha vira o limite pós-hoc **LP4** e vale a rodada aceita.
  6. Em nenhum dos casos se roda classificador ou se lê o D1-r2 para decidir.
- **Arquivos (nenhum arquivo congelado é alterado):** `d2-emulation/wifi/v61/nsv6-zenoh-v61.env` (cópia do cenário congelado com a taxa nova, o nome do dataset e a fonte do Keepalive) e `d2-emulation/wifi/v61/recap_ns_keepalive.sh` (roda a recaptura numa base nova, `/root/runs/v6/ns-zenoh-v61`, e a finalização; a base da rodada aceita só é lida).

## 7. Piloto do Benign do Zenoh: formato do lote 1 (escrito em 2026-12-13 ~02:20 UTC, antes de rodar)

- **Lote 1** (`d2-emulation/wifi/v61/lote-v61a.spec`): cinco fatias em paralelo na Vultr, cada uma com uma janela benigna e 6 janelas de DiscoveryFlood de 2 min separadas por 345 s de benigno (`FLOOD_GAP_S=345`, como no P7), cerca de 55 min. Cenário `d2v6-zenoh.env` congelado, sem outra mudança.
  - `base`: controle, no repositório congelado, com a imagem congelada do nó.
  - `eor`, `eor-sb4608`, `eor-sb6144`, `eor-sb8192`: as quatro configurações da seção 5.
- **Sem alterar o repositório da Vultr:** as quatro fatias da correção rodam numa cópia sombra (`/root/runs/v6/pilotos/V61/shadow`), a única que recebe o `topo_wifi.v61.patch` (md5 esperado do `topo_wifi.py` da sombra: `965f901838e9f97cd4ec19bbe29dafd9`). É o mesmo recurso do P7 (`Z-scan-hold`). O `topo_wifi.py` do repositório continua `3290f7089a04af4eeeb66f6d130a3337`. Isso substitui o que a seção 5 dizia sobre aplicar o patch no host com cópia `.orig-v6`.
- **Análise:** `d2-emulation/wifi/v61/analisa_piloto_v61.py`, com as definições do `verify_v6.py` e do `alvo_benign_df.py`. Conferido antes do piloto nas rodadas já capturadas: devolve 11,72 % / 0,8 % / 169 ms / 0,88 / 23 / 1.237 / 1.071 no D2 Zenoh e 11,39 % / 0,8 % / 168 ms / 0,87 / 30 / 1.237 / 1.075 no D3 Zenoh, os mesmos números dos relatórios.
- **Esclarecimento da C3, escrito antes de ver o piloto:** o valor 1.237 foi medido na rodada inteira de 36 h, que tem as outras classes de ataque; o piloto só tem benigno e DiscoveryFlood. Se a fatia `base` do próprio piloto ficar fora de ±3 % de 1.237, a comparação da C3 passa a ser contra a fatia `base` (±3 %), e o relatório traz os dois números. As linhas da cauda do DiscoveryFlood são comparadas com a referência física (40/42 caudas por longo, mediana de 28 pacotes), com as tolerâncias do pré-registro; com 6 janelas por fatia a contagem é pequena, e isso é dito no resultado.
- **Aceite de saúde de cada fatia:** `accept_piloto.sh` (sentinela de congelamento, silêncio e descartes), como nos pilotos da Fase 2. Fatia reprovada no aceite não conta e é repetida dentro do teto de duas rodadas.
- **Ordem na Vultr:** primeiro a recaptura do Keepalive (seção 6), com o código congelado; depois o RTT das rodadas Zenoh; depois este piloto.

## 8. RTT do DoS-Heavy do Zenoh (2026-12-13 ~03:40 UTC): limite pós-hoc LP5

- **Linhas do relatório:** "RTT DoS-Heavy: p50 a ±0,2 ms" e "RTT DoS-Heavy: p10 a ±0,3 ms", perfis D2 e D3, Zenoh. Só apareceram agora porque o RTT é medido no pcap, e os pcaps da Vultr só puderam ser lidos depois do fim da fila.

| | p10 | p50 | p90 | n | SYN-ACK retransmitidos |
|---|---|---|---|---|---|
| Físico (janelas de calibração do D1-v6) | 2,39 ms | 3,41 ms | 10,8 ms | 1.078.557 | 447 |
| Piloto P2 (11/12, antes do congelamento) | 1,61 ms | 3,70 ms | 29,8 ms | — | — |
| D2-wifi-v6 Zenoh | 1,56 ms | 3,74 ms | 31,3 ms | 1.915.281 | 45.350 |
| D3-wifi-v6 Zenoh | 1,61 ms | 5,03 ms | 36,5 ms | 1.910.909 | 54.295 |

- **Causa:** no DoS-Heavy o "handshake" medido é o intervalo entre o SYN-ACK do broker e o RST do atacante, que é o mesmo intervalo SYN→RST do limite **L6** ("o p90 é de 31 ms no DoS-Heavy emulado contra 9 ms no D1 ... a mediana do Heavy também sai da faixa") e da decisão B3. O piloto P2 já tinha esses números (`pilotos/P2.md`, linha do RTT do DoS: "centro certo, caudas erradas nos dois sentidos"). A expressão do L6 no bloco de critérios só casa com as linhas do SYN→RST do dataset, não com as linhas "RTT DoS-Heavy" do pcap, e por isso o `verify_v6.py` imprime "REPROVOU".
- **Registro:** as duas linhas ficam como limite pós-hoc **LP5**, o mesmo efeito do L6 medido por outra ferramenta. A classificação é minha e foi comunicada ao Douglas; não há parâmetro único que corrija (a B3 já decidiu não voltar ao DoS com o meio desligado).
- **O que é novo em relação ao piloto:** no D3 (10 nós) a mediana sobe para 5,03 ms, 1,6 ms acima do físico; o piloto só tinha 3 nós. O texto do artigo deve dar os dois números.
- **As outras linhas de RTT do Zenoh:** DoS-Light e Fuzzing passam nas duas rodadas (mediana 1,64 e 1,77 ms no D2 contra 1,59 e 1,66 no físico); Scan e RoguePublisher caem nos limites L1 e L2, como previsto.

## 9. Resultado da recaptura do Keepalive (seção 6), 2026-12-13 03:50 UTC

Recaptura na Vultr, 01:22–03:15 UTC, base `/root/runs/v6/ns-zenoh-v61`, com `attack_keepalive` = 3315 kbit e o resto congelado. 48 janelas, 0 reassociações, maior congelamento 53,4 ms. Finalização rc=0; `NetSecBed-wifi-v6.1/dataset-zenoh.csv` sem-ruído md5 `332dce5ec73e58576f0a37924bfdc3d7`, limpo md5 `2d4ba10c47b5402b92079ac88590329b`. Relatório: `docs/v6/qualidade/QUALIDADE-NetSecBed-wifi-v6.1-zenoh-semRTT.md`.

| Keepalive, por janela | Físico (8 janelas de calibração) | v6 (4509 kbit) | v6.1 (3315 kbit) |
|---|---|---|---|
| Ida (atacante → zenohd) | 1.127.305 | 1.533.134 (1,360×) | 1.125.327 (**0,998×**) |
| Volta (zenohd → atacante) | 578.207 | 811.644 (1,404×) | 840.328 (1,453×) |
| Total | 1.705.512 | 2.344.778 (1,375×) | 1.965.656 (**1,153×**) |
| Volta por pacote de ida | 0,513 | 0,529 | 0,747 |

- **Pela regra da seção 6:** a ida passa (0,998×); o total **reprova por 0,003** (1,153× contra o teto de 1,15×). As outras linhas do relatório ficaram iguais às da v6 (FragBomb 1,132×, Sequence 1,052×, Timestamp 0,967×, ProtoFuzz 0,868×, Memory no L10), como a condição do item 4 exigia.
- **O que a recaptura mostrou:** a volta do zenohd **não acompanha** a ida. Com a ida 27 % menor, a volta ficou praticamente a mesma (840 mil contra 812 mil por janela, cerca de 7.100 respostas por segundo). No físico o Pi responde 4.940 por segundo; na janela única do piloto P5, com seis fatias em paralelo no host, foram 3.290. A leitura que cabe nos quatro números é que a volta é a capacidade do broker de processar os datagramas, e não uma fração do que chega. A previsão de 1,01× da seção 6 supunha a proporção fixa e estava errada.
- **Um fluxo a mais:** o `fix_flood_labels.py` trocou o rótulo de um fluxo ICMP do atacante (6 pacotes) de Watchdog para Zenoh-Keepalive numa janela. O sem-ruído tem 49 fluxos de Keepalive em vez de 48; o limpo tem 48.
- **Segunda tentativa prevista no item 5:** aplicar a regra ao total daria 3315 × 1.705.512 / 1.965.656 = 2876 kbit, com a ida em cerca de 0,87× e o total em cerca de 1,07×. Passaria nas duas condições escritas, mas de novo por compensação: a ida ficaria errada de propósito para descontar a volta que o atacante não controla. **Não rodei.** A regra do item 5 não previa o caso "ida certa, total reprovado pela volta", e escolher entre as saídas abaixo é decisão do Douglas:
  1. **Adotar a v6.1 do NetSecBed Zenoh com o limite pós-hoc LP4** (ida 0,998×, total 1,153×, volta 1,45× por capacidade do broker). É o que eu recomendo: o que o atacante faz fica igual ao físico e o desvio do total cai de 37,5 % para 15,3 %.
  2. Manter a v6 capturada (total 1,375×) com o LP4, que é a leitura literal do item 5.
  3. Rodar a segunda tentativa a 2876 kbit, sabendo que fecha por compensação.
- Em qualquer saída, a volta do Keepalive entra no texto do artigo junto com o L11 (resposta do zenohd emulado diferente da do físico). Limitar a CPU do broker emulado para igualar a capacidade do Pi seria um parâmetro novo, com efeito nas outras três classes da inundação, e não foi testado.

## 10. Piloto do Benign do Zenoh: resultado do lote 1 e formato do lote 2 (2026-12-13 ~05:00 UTC)

**Lote 1** (Vultr, 03:55–04:51 UTC, `/root/runs/v6/pilotos/V61/L1`): as cinco fatias foram aceitas (0 descartes, 0 silêncio, maior congelamento do host 36,4 ms). Cada fatia tem 6 janelas de DiscoveryFlood e 85 a 91 fluxos Benign do nó para o broker. Imagem `d2/node_zenohpico:v61` da Vultr `sha256:9afb09f7c542…`; `topo_wifi.py` da sombra `965f901838e9…`; o do repositório não mudou.

| Fatia | C1: segmento > 200 B (teto 1 %) | C2: pausa 250–500 ms / mediana de volta | C3: caudas por longo / pacotes da cauda / ida fora da inundação | C1–C3 | Regra 3.4: ida dentro da inundação (físico 624) |
|---|---|---|---|---|---|
| `base` (congelada) | **43,02 %** | 0,0 % / 174 ms | 1,00 / 25,5 / 1.236 | reprova | 1.101 (1,76×) |
| `eor` | 0,00 % | 0,0 % / 175 ms | 0,83 / 15 / 1.238 | passa | 1.233 (1,98×) |
| `eor-sb4608` | 0,00 % | 0,0 % / 180 ms | 1,00 / 14 / 1.234 | passa | **676 (1,08×)** |
| `eor-sb6144` | 0,00 % | 0,0 % / 176 ms | 1,00 / 31 / 1.232 | passa | 720 (1,15×) |
| `eor-sb8192` | 0,00 % | 0,0 % / 177 ms | 0,83 / 16 / 1.235 | passa | 844 (1,35×) |

- A fatia de controle reproduz o defeito (43 % no piloto, que tem proporção maior de inundação que a rodada) e fica a 0,999× de 1.237 fora da inundação; a C3 vale contra 1.237, como escrito.
- As quatro configurações da correção passam em C1–C3. Com uma publicação por segmento o maior pacote do nó é de 109 B (físico: até 130 B).
- Dentro da inundação, `eor-sb4608` dá 676 pacotes de ida, 57.469 B e intervalo médio de 178 ms (físico 624, 47.775 B e 178 ms); nos fluxos inteiros dentro da inundação, 497 pacotes e 243 ms (físico 436 e 274 ms). O maior intervalo de ida fica em 2,36 s contra 5,52 s no físico, nas quatro configurações: o atraso de descida é o mesmo, e isso não muda com o buffer.
- Os pacotes da cauda do DiscoveryFlood variam de 14 a 31 entre as fatias, com 5 ou 6 caudas cada; a cauda é do atacante e não depende do buffer do nó. Com 14 pacotes a razão é 0,50×, na borda da faixa [0,5; 2,0].
- **Pela regra 3.4 a escolha provisória é `ZP_TCP_EOR=1` com `ZP_TCP_SNDBUF=4608`** (1,08×); `6144` também fica dentro de [0,75; 1,25]×.

**Lote 2, escrito antes de rodar** (`d2-emulation/wifi/v61/lote-v61b.spec`): é a segunda e última rodada de piloto, com as mesmas configurações (o total continua em quatro).

- Duas réplicas no cenário do D2 (`eor-sb4608-b`, `eor-sb6144-b`) e duas fatias no cenário do D3, com 10 nós (`d3-eor-sb4608`, `d3-eor-sb6144`), porque a correção vai ser usada nas duas rodadas e o lote 1 só tinha 3 nós. Mesmo formato do lote 1.
- **Regra de escolha final:** fica a configuração cuja mediana de pacotes de ida dos fluxos com ≥ 30 s dentro da inundação, juntando as duas fatias do D2 (lote 1 e lote 2), ficar mais perto de 624. A fatia do D3 da configuração escolhida tem de passar em C1–C3; se não passar e a da outra passar, fica a outra; se nenhuma passar no D3, vale o item 4 da seção 2 (limite LP3, sem recaptura).
- Se a escolha final passar: recaptura do D2 e do D3 Zenoh como v6.1 (item 3 da seção 2), na Vultr, com os cenários congelados mais `NODE_IMAGE_ZENOH=d2/node_zenohpico:v61`, `ZP_TCP_EOR=1` e o `ZP_TCP_SNDBUF` escolhido.

## 11. Piloto do Benign do Zenoh: resultado do lote 2 e escolha final (2026-12-13 ~06:00 UTC)

**Lote 2** (Vultr, 04:57–05:53 UTC, `/root/runs/v6/pilotos/V61/L2`): as quatro fatias foram aceitas (0 descartes, 0 silêncio, nós 3/3 e 10/10, nenhum congelamento do host ≥ 50 ms). Mesma imagem e mesma cópia sombra do lote 1.

| Fatia | Nós | Fluxos Benign | C1: segmento > 200 B | C2: pausa 250–500 ms / mediana de volta | C3: caudas por longo / pacotes da cauda / ida fora da inundação | C1–C3 | Ida dentro da inundação (físico 624) |
|---|---|---|---|---|---|---|---|
| `eor-sb4608-b` | 3 | 90 | 0,00 % | 0,0 % / 179 ms | 1,00 / **63 (2,25×)** / 1.236 | **reprova** | 558,5 (0,90×) |
| `eor-sb6144-b` | 3 | 84 | 0,00 % | 1,2 % / 176 ms | 1,00 / 35,5 / 1.235 | passa | 765,5 (1,23×) |
| `d3-eor-sb4608` | 10 | 292 | 0,00 % | 0,3 % / 178 ms | **0,67** / 34 / 1.235 | **reprova** | 634 (1,02×) |
| `d3-eor-sb6144` | 10 | 288 | 0,00 % | 0,0 % / 176 ms | 1,00 / 14 / 1.237 | passa | 801 (1,28×) |

**Aplicação da regra da seção 10** (`d2-emulation/wifi/v61/junta_d2_v61.py`, md5 `2699e97093ae…`, mesma seleção de fluxos da análise):

- Mediana de ida dos fluxos com ≥ 30 s dentro da inundação, juntando as duas fatias do D2: buffer 4608 = **610** (0,98×; n = 53); buffer 6144 = **730** (1,17×; n = 52). Pela distância a 624 ficaria o 4608.
- A fatia do D3 do 4608 **não passa** em C3: 4 caudas para 6 fluxos longos do DiscoveryFlood (0,67; faixa 0,80 a 1,10). A do 6144 passa em C1–C3. Pela regra, **fica o 6144**.
- O 4608 também reprova em C3 na réplica do D2 (pacotes da cauda 63, 2,25× de 28; faixa 0,5 a 2,0). O 6144 passa em C1–C3 nas três fatias em que rodou.

**Escolha final: `ZP_TCP_EOR=1` com `ZP_TCP_SNDBUF=6144`.** O piloto passou (item 3 da seção 2): recaptura do D2 e do D3 Zenoh como v6.1.

Ressalvas, registradas antes da recaptura:

- As duas reprovações do 4608 são em medidas da cauda do DiscoveryFlood, que é fluxo do atacante e tem só 6 janelas por fatia. Nas rodadas capturadas a razão caudas/longo é 0,87–0,88; com essa taxa, uma fatia de 6 janelas cai em 4 caudas ou menos cerca de 1 vez em 6. É provável que seja acaso de amostra e não efeito do buffer do nó. A regra foi escrita antes do lote e é aplicada como está; não se refaz o sorteio.
- Com o 6144, a ida dentro da inundação fica em 1,17× do físico no D2 (dentro de [0,75; 1,25]×) e em 1,28× na fatia do D3 (fora da faixa informativa, por 3 pontos). A regra 3.4 não é condição de aprovação. A rodada congelada dá 1,72× (1.071) no D2.
- O maior intervalo de ida dentro da inundação continua em cerca de 2,3 s contra 5,5 s no físico (não depende do buffer).

**Recaptura v6.1 do D2 e do D3 Zenoh** (Vultr): cenários `d2-emulation/wifi/v61/d{2,3}v61-zenoh.env`, gerados por `gera_cenarios_v61.sh 6144` a partir dos congelados (só mudam `DATASET_NAME=D{2,3}-wifi-v6.1` e as três linhas `NODE_IMAGE_ZENOH=d2/node_zenohpico:v61`, `ZP_TCP_EOR=1`, `ZP_TCP_SNDBUF=6144`); fila `fila_v61_zenoh.sh`, que roda o `wifi_round.sh` congelado pela cópia sombra; bases `/root/runs/v6/d{2,3}-zenoh-v61`. O aceite é o mesmo `verify_v6.py` congelado, com o RTT medido como nas rodadas v6. As rodadas `D{2,3}-wifi-v6` Zenoh já capturadas ficam guardadas como "v6 sem a correção". Os limites LP2 e LP5 não dependem da correção e devem continuar valendo.

**Lançamento:** fila iniciada na Vultr em 2026-12-13 06:04:38 UTC (`/root/runs/v6/fila-v61.log`). Cenários `d2v61-zenoh.env` md5 `115f3619a00e…` e `d3v61-zenoh.env` md5 `903c575fe00a…`; a cópia sombra só difere do repositório no `topo_wifi.py`; PREREG da sombra `f7884593…`. Conferido no lote 1 do D2: os 18 nós rodam `d2/node_zenohpico:v61` com `ZP_TCP_EOR=1` e `ZP_TCP_SNDBUF=6144`. Para abrir espaço foi apagado `ns-zenoh-v61/recap/zenoh/capture/zenoh.v.pcap` (18 GB, derivado do pcap cru, que ficou junto com o `.v.pad.pcap`).

## 12. Keepalive do NetSecBed Zenoh: decisão e limite pós-hoc LP4 (2026-12-13 11:53 UTC)

**Decisão do Douglas (13/12), entre as três saídas da seção 9:** "Pode adotar a recaptura com limite". Fica a saída 1.

### LP4 — volume do Keepalive no NetSecBed Zenoh

- **Linha do relatório:** "Zenoh-Keepalive: pacotes por janela em [0,85; 1,15]× a ref-cal", perfil NetSecBed, Zenoh.
- **Medido na rodada adotada (v6.1, `attack_keepalive` = 3315 kbit):** total 1,153× (1.965.656 por janela contra 1.705.512 nas 8 janelas de calibração do D1-proto); ida 0,998× (1.125.327 contra 1.127.305); volta 1,453× (840.328 contra 578.207).
- **Causa:** a ida, que é o que o atacante controla, está igual à do físico. O excesso é a volta: o zenohd emulado responde cerca de 7.100 datagramas por segundo e o do Raspberry Pi, 4.940. A volta é a capacidade do broker de processar o que chega e não acompanha a taxa de ida (seção 9).
- **Por que não se corrige:** baixar mais a taxa (2876 kbit) fecharia o total só por compensação, com a ida errada de propósito. Limitar a CPU do broker emulado seria um parâmetro novo, com efeito nas outras três classes da inundação, e não foi testado.
- **Alcance:** só esta linha, só o NetSecBed Zenoh. A segunda tentativa prevista no item 5 da seção 6 **não foi rodada** e não será.

### O que passa a valer no NetSecBed-wifi

- **Zenoh:** `NetSecBed-wifi-v6.1/dataset-zenoh.csv` (sem-ruído md5 `332dce5ec73e58576f0a37924bfdc3d7`, limpo md5 `2d4ba10c47b5402b92079ac88590329b`): a rodada aceita com as 12 janelas do Keepalive trocadas pelas da recaptura. Relatório `docs/v6/qualidade/QUALIDADE-NetSecBed-wifi-v6.1-zenoh-semRTT.md`: 5 de 8 linhas passam, 1 em limite registrado (L10), 1 reprova e fica coberta pelo LP4 (o `verify_v6.py` congelado não conhece os LP), RTT não avaliado por falta de referência física. O `NetSecBed-wifi-v6/dataset-zenoh.csv` fica guardado como "v6 sem a correção" (Keepalive a 1,375×).
- **XRCE:** não muda; vale `NetSecBed-wifi-v6/dataset-xrce.csv` com o filtro pré-declarado da primeira janela de DiscoveryPoison.
- No artigo, a volta do Keepalive entra junto com o L11 (resposta do zenohd emulado diferente da do físico).

## 13. LP2: diagnóstico dos fluxos auxiliares do DiscoveryFlood no Zenoh (2026-12-13 12:25 UTC; só análise, nada executado)

Pedido do Douglas em 13/12 ("não é possível corrigir então, não existe nenhum método?"). Análise na Linode, com o físico restrito às **42 janelas de calibração** do D1-v6 (`docs/v6/qualidade/diag/diag5_icmp_df.py`, `diag6_icmp_fim_df.py`). O emulado é o D2-wifi-v6 Zenoh inteiro (60 janelas).

| Fluxos rotulados DiscoveryFlood, por janela | Físico (42 janelas de calibração) | Emulado v6 (60 janelas) |
|---|---|---|
| Fluxo longo da inundação | 1,00 (42) | 1,00 (60) |
| Cauda da inundação | 0,95 (40) | 0,88 (53) |
| Respostas UDP do broker ao atacante | 1,29 (54) | 1,07 (64) |
| ICMP do atacante ao broker | 0,57 (24, em 24 janelas) | 0,17 (10, em 10 janelas) |
| Total | 3,81 (160) | 3,12 (187) |

Contagem por `diag7_df_por_janela.py` (fluxo atribuído à janela pelo início). Uma primeira versão desta tabela, de `diag5_icmp_df.py`, filtrava pelo ponto médio do fluxo e perdia fluxos das janelas de calibração curtas (151 no total); foi substituída.

- **O que é o ICMP:** não é sonda. É "porta inacessível" (quadro de 136 B no físico, 130 B no emulado) que o sistema do atacante devolve quando uma resposta do broker chega **depois** que a ferramenta de ataque fechou o soquete, no fim da janela (início do fluxo a 120,2 s do começo, mediana). No físico o fluxo tem de 6 a 8 desses pacotes em 19 dos 24 casos (o limite de taxa do Linux é uma rajada de 6 e depois 1 por segundo) e, em 23 dos 24, traz junto um par de ecos do vigia (2 de ida e 2 de volta, 98 B). No emulado são 3 a 6 pacotes no mesmo instante, sem eco junto.
- **Causa:** no físico as respostas do broker ainda estão chegando ao atacante por um segundo ou mais depois do fim do ataque. No emulado o atraso de descida da inundação (`DF_DOWNLINK`) só vale para os quadros com MAC de destino dos nós e é desligado no fim da janela; o atacante recebe as respostas na hora, e só as que estavam em trânsito no último instante encontram o soquete fechado.
- **Respostas UDP:** o volume fecha (554 contra 502 pacotes por janela). A diferença de contagem vem do corte do fluxo aos 120 s: no físico a primeira resposta sai 0,02 s depois do primeiro pacote do ataque (mediana) e o fluxo passa do corte em 12 de 42 janelas; no emulado sai 0,19 s depois e passa em 4 de 60. Não identifiquei por que a primeira resposta do emulado demora.
- **Conserto possível (não executado):** incluir o MAC do atacante no filtro do `DF_DOWNLINK` e manter o atraso alguns segundos depois do fim da janela, por variável de ambiente desligada por padrão. É mecanismo novo e mexe no fim da janela dos nós (reconexões e cauda, que hoje passam), então pede piloto na Vultr com todas as linhas do DiscoveryFlood e depois recaptura das janelas da classe no D2 e no D3 Zenoh. Só com o ICMP na frequência do físico a contagem iria de 0,79× para cerca de 0,92× (faixa 0,90 a 1,10). A forma do fluxo continuaria diferente (sem o eco do vigia junto).
- **Leitura fora das janelas de calibração:** para saber o tipo dos pacotes li os 40 primeiros ICMP de um pcap do físico (`cap_20261104-190000.pcap`, tráfego benigno entre janelas): são os ecos do vigia, 2 a cada 31 s, do atacante para o broker. Nenhum parâmetro foi escolhido com isso.
- A causa escrita no LP2 fica corrigida por esta seção: o ICMP é subproduto do fim do ataque e tem conserto conhecido; os números do LP2 (39 e 79 fluxos) eram do D1-v6 inteiro.
- **Três fatos achados ao preparar o conserto (13/12, depois do "sim" do Douglas; nada foi executado nem parado):**
  1. **A família "limpos" não tem ICMP.** O `clean_dataset.py` no modo protocolo remove todo ICMP (0 fluxos ICMP no `datasets-limpos/D1-v6`), e a avaliação pré-registrada (§10 do PREREG; `transfer_xai.py`, `XAI_FAMILY=limpos` por padrão) lê essa família. O conserto não muda nenhum número da abertura do D1-r2. Ele só aparece na família sem-ruído (linha da contagem e configuração do notebook do grupo).
  2. **Na frequência do físico, a contagem fica na borda.** O verificador compara com o D1-v6 inteiro (236 fluxos em 60 janelas). Com o ICMP em 57 % das janelas (frequência das janelas de calibração) a contagem iria de 187 para cerca de 211 (0,89×); com a frequência do D1-v6 inteiro, 216 (0,92×). Para passar com folga seria preciso o ICMP em todas as janelas (237, 1,00×), isto é, mais ICMP que o físico para compensar as respostas e caudas que faltam. É o mesmo "fechar por compensação" recusado no Keepalive (seção 9).
  3. **O custo é maior que o estimado.** O `DF_DOWNLINK` é desligado com `tc qdisc del` no fim da janela, o que descarta a fila; o conserto precisa de uma banda própria para o atacante mantida alguns segundos depois do fim. A recaptura compacta roda as 60 janelas em sequência numa só captura: de 2 h 20 (folga de 20 s do cenário) a 7 h 45 (folga de 345 s dos pilotos) por rodada, mais piloto, emenda e verificação. De 5 a 11 h no total, e não de 6 a 8.
- **Decisão (Douglas, 13/12, depois de ler os três fatos):** "sim...siga pelo caminho". **O conserto não será feito**: sem piloto e sem recaptura das janelas de DiscoveryFlood. O LP2 fica, com a causa desta seção. No artigo, a limitação entra junto com o L7: o emulado não reproduz as respostas do broker que chegam ao atacante depois do fim da inundação (ICMP de porta inacessível em 17 % das janelas contra 57 %), e isso só existe na família sem-ruído.

## 14. Verificação do D2-wifi-v6.1 Zenoh sem RTT (13/12, ~14:50 UTC)

Rodada D2 Zenoh v6.1: 12/12 fatias ACEITA na primeira tentativa, finalize rc=0 às 13:35 UTC, 5.263.007 fluxos no sem-ruído
(md5 sem-ruído `69f74b27…`, limpo `0fb7373c…`, iguais na Vultr e na Linode). `verify_v6.py` congelado, sem `--rtt-csv`
(`/root/analise/v6-verify/QUALIDADE-D2-wifi-v6.1-zenoh-semRTT.md`): 20 de 27 passaram, 4 limites (L5 ×2, L6 ×2), 2 REPROVOU, 1 não avaliada (RTT).

- Benign, segmento > 200 B: 11,72 % na v6 → **0,00 %** (passou). Pausa [250; 500) ms 0,4 %; mediana 168 ms (passou).
- Contagem DiscoveryFlood: 0,818× (193 contra 236) — REPROVOU, coberta pelo LP2 (seção 13).
- **Linha nova reprovando:** DoS-Heavy, p10 de `src2dst_min_piat_ms` = 1,00 ms, faixa [1,50; 2,50] (na v6 deu 2,00 ms e passou).
  Diagnóstico (`diag8_piat_dosh.py`, só estatística de rede): a coluna é inteira em ms e o p10 estava em cima do degrau.
  Fração de fluxos DoS-Heavy com ≤ 1 ms: v6 9,75 %, v6.1 12,42 %, físico (D1-v6) 0,11 %; moda 2 ms nos emulados e 3 ms no físico.
  O deslocamento entre v6 e v6.1 é de 2,7 pontos percentuais; o p50 (3,00 ms) continua na faixa.
  D3-wifi-v6 tinha 7,49 % em ≤ 1 ms, então a rodada D3 v6.1 pode ou não cruzar o mesmo degrau.
- Pendente: RTT (só depois do fim da D3 na Vultr) e decisão escrita sobre a linha do p10 (limite pós-hoc LP6 ou outra), a tomar com o resultado da D3 em mãos.

### 14.1 Medidas sobre a linha do p10 do DoS-Heavy (13/12, ~15:15 UTC)

Só estatística de rede, datasets sem-ruído na Linode; nenhum classificador, nenhum dado do D1-r2.

- Hipótese levantada e **não sustentada**: "nós corrigidos mandam menos segmentos e deixam o canal mais livre".
  Pacotes de ida por hora de fluxo Benign (`diag9_benign_pk.py`): v6 36.527, v6.1 35.939 (−1,6 %), físico 34.242. Diferença pequena demais para explicar o deslocamento.
- Fração de fluxos DoS-Heavy com `src2dst_min_piat_ms` ≤ 1 ms, por janela de ataque (`diag10_piat_janela.py`, 9 janelas por rodada):
  D2 v6 média 9,75 %, desvio-padrão 2,37, faixa 6,57–13,18; D2 v6.1 média 12,42 %, dp 2,29, faixa 9,82–16,87; D3 v6 média 7,48 %, dp 2,62, faixa 4,75–11,12.
  Na v6, 3 das 9 janelas do D2 já passavam de 10 %. Diferença v6.1 − v6 no D2: +2,67 pontos; v6.1 maior em 7 de 9 janelas na mesma posição do cronograma;
  Mann-Whitney p = 0,052; Wilcoxon pareado p = 0,020 (n = 9).
- Leitura: o deslocamento é do tamanho do desvio entre janelas de uma mesma rodada. Uma rodada só não separa "efeito da correção" de "variação entre rodadas".
  Critério escrito antes de ver a D3 v6.1: repetir `diag10` em D3 v6.1 × D3 v6. Se a D3 também subir (diferença positiva, v6.1 maior em ≥ 7 de 9 janelas), atribui-se à correção dos nós; caso contrário, registra-se como variação entre rodadas. Em qualquer caso a causa física fica "não determinada" enquanto não for medida no pcap.

## 15. Fim da recaptura v6.1 e verificação final com RTT (14/12, ~01:40 UTC)

Fila `fila_v61_zenoh.sh` terminou às 00:34:38 UTC de 14/12 com rc=0: 24/24 fatias ACEITA na primeira tentativa (D2 12, D3 12), drops 0,
nenhum congelamento ≥ 100 ms (D3: máximo 78,1 ms). D3-wifi-v6.1: 5.250.265 fluxos no sem-ruído (md5 `9204d11a…`, limpo `599844aa…`, iguais na Vultr e na Linode).
RTT medido na Vultr com `rtt_rodada.sh` (mesma ferramenta e TZ_H=3 da v6); `verify_v6.py` congelado com `--rtt-csv rtt/rtt-verify-zenoh-v61.csv`
(linhas D1-v6 de `rtt-D1cal-zenoh.csv` + as duas rodadas). Relatórios: `/root/analise/v6-verify/QUALIDADE-D{2,3}-wifi-v6.1-zenoh.md`.

| Rodada | Passaram | Limites (8A) | REPROVOU | v6 (para comparar) |
|---|---|---|---|---|
| D2-wifi-v6.1 Zenoh | 24 de 36 | 8 | 4 | 23 / 9 / 4 |
| D3-wifi-v6.1 Zenoh | 25 de 36 | 9 | 2 | 23 / 9 / 4 |

Linhas REPROVOU:
- D2: contagem DiscoveryFlood 0,818× (LP2); RTT DoS-Heavy p50 2,59 ms contra 3,41 e p10 1,51 contra 2,39 (LP5); DoS-Heavy p10 de `src2dst_min_piat_ms` 1,00 ms, faixa [1,50; 2,50] (**nova; LP6 proposto, aguarda decisão**).
- D3: contagem DiscoveryFlood 0,771× (LP2); RTT DoS-Heavy p10 1,58 ms contra 2,39 (LP5). O p50 do RTT DoS-Heavy passou (3,58 contra 3,41; na v6 era 5,03).
- Benign, segmento > 200 B: 0,00 % nas duas (v6: 11,72 % e 11,39 %). Objetivo da v6.1 cumprido.

### 15.1 Critério da seção 14.1 aplicado à D3
Fração de fluxos DoS-Heavy com ≤ 1 ms por janela: D3 v6 7,48 % (dp 2,62), D3 v6.1 9,46 % (dp 2,20), diferença +1,98 pontos, v6.1 maior em **6 de 9** janelas.
O critério pedia ≥ 7 de 9: **não atendido**. Pela regra escrita antes, o deslocamento do p10 fica registrado como variação entre rodadas, causa não determinada.
Ressalva medida: as duas rodadas subiram no mesmo sentido (+2,67 e +1,98) e o RTT de handshake do DoS-Heavy caiu nas duas
(p50: D2 3,74 → 2,59 ms; D3 5,03 → 3,58 ms; SYN-ACK retransmitido: D2 45.350 → 34.041; D3 54.295 → 42.719). Ou seja, o broker respondeu mais rápido ao SYN do atacante nas duas rodadas v6.1.
Por que respondeu mais rápido não foi medido (o volume de pacotes Benign mudou só −1,6 %).

## 16. LP6 registrado (14/12)

Decisão do Douglas em 14/12 ("sim" à pergunta "Posso registrar o LP6 com o texto que te mandei, atualizar método e limitações do artigo e depois abrir o D1-r2?").

**LP6 (D2-wifi-v6.1 Zenoh).** O percentil 10 de `src2dst_min_piat_ms` do DoS-Heavy ficou em 1 ms, fora da faixa de 1,5 a 2,5 ms.
A parcela de fluxos com até 1 ms passou de 9,75 % (v6) para 12,42 % (v6.1); no físico (D1-v6) é 0,11 %. A D3-wifi-v6.1 ficou em 9,46 % e passou.
O RTT de handshake do DoS-Heavy caiu nas duas rodadas v6.1 (seção 15.1); a causa não foi determinada. O limite vale só para a D2 Zenoh e é citado nas limitações do artigo.

Com isso todas as linhas REPROVOU das rodadas válidas estão cobertas por decisão escrita (LP1, LP2, LP4, LP5, LP6). Conjunto válido para a abertura:
D2/D3 XRCE = v6; D2/D3 Zenoh = v6.1; NetSecBed XRCE = v6 (filtro DP); NetSecBed Zenoh = v6.1.

## 17. Abertura única do D1-r2: escolhas que o PREREG não fixou (escrito em 14/12 ~03:40 UTC, ANTES de rodar)

O §10 do PREREG fixa alvo, piso, sementes, modelos, bootstrap e métricas. O que segue completa o que ele deixa em aberto.
Nada aqui foi escolhido olhando para número de v6 × D1-r2: até este ponto nenhum foi calculado.

1. **Dados (família limpos, Linode `/root/analise/datasets-limpos`).** Como os protocolos válidos vêm de pastas diferentes, a avaliação lê três
   pastas de atalhos (links simbólicos, sem cópia): `D2-wifi-v6f` = XRCE de `D2-wifi-v6` + Zenoh de `D2-wifi-v6.1`; `D3-wifi-v6f` = XRCE de `D3-wifi-v6` + Zenoh de `D3-wifi-v6.1`;
   `NetSecBed-wifi-v6f` = XRCE de `NetSecBed-wifi-v6` (com o filtro pré-declarado do DiscoveryPoison) + Zenoh de `NetSecBed-wifi-v6.1`. Físico: `D1-v6`, `D1-r2`, `D1-proto`.
2. **Split e alvo.** `XAI_SPLIT_SEED=20261210`, `XAI_WIN_GAP_MS=150000`, `XAI_TEST_SCENARIO_WHOLE=D1-r2`, como no §10 e no `c4-avaliacao.md`.
   Célula = modelo treinado nas janelas de treino do cenário de origem; teste = D1-r2 inteiro quando o alvo é o D1-r2, e as janelas de teste do próprio split nos demais cenários.
   Piso = `D1-v6 → D1-r2`. Células lidas: `D1-v6 → D1-r2`, `D2-wifi-v6f → D1-r2`, `D3-wifi-v6f → D1-r2`, e o inverso `D1-r2 → {D1-v6, D2-wifi-v6f, D3-wifi-v6f}`;
   teto = cada cenário no próprio teste. Secundário: `D2/D3-wifi-v6f → D1-v6` (teste do split novo).
3. **Sementes de modelo (5):** 20261123, 1, 2, 3, 4 (as três do harness de contexto mais duas). XGBoost e RF com os parâmetros do `transfer_xai.py`; xgboost 3.2.0 (imagem `d2/xai`).
   IC 95 % por bootstrap de 500 reamostragens das janelas de teste, por semente; reporta-se média e desvio entre sementes e o IC da primeira semente.
4. **Zenoh:** `processing/transfer_xai.py` congelado (md5 `a8389a94…`), conjuntos A e A-C, `XAI_MERGE_DOS=1` (principal); as 8 classes sem fusão vão para o apêndice.
5. **XRCE, principal (contexto temporal, sem fundir classes):** módulo `ds_taxa_so_origem.py` (SHA-256 `8cd8c9f9…`, conferido na Linode) sobre as features de fluxo,
   avaliado por `research/contexto-temporal/abertura_v6.py`, que reusa sem alterar as funções `Scen`, `fit`, `predict` e `scores` do `harness.py` e só muda:
   os nomes dos cenários, as 5 sementes, o preparo com a semente e o gap do item 2 (pasta própria `xai/prep-ctx-v6`), e a regra de teste do item 2.
   Limites da configuração `heldout` do harness mantidos: até 20.000 fluxos de treino por janela, teste inteiro, XGBoost + RF, bootstrap 500. As 8 classes ficam separadas; reporta-se o macro-F1 de 8 classes, o F1 por classe e o macro do trio DoS-Heavy/DoS-Light/Scan.
   **XRCE, contexto do fluxo isolado:** o mesmo `transfer_xai.py` do item 4, 8 classes sem fusão, conjuntos A e A-C, só como referência (os três vetores idênticos limitam o teto).
6. **SHAP:** subcomando `shap` do `transfer_xai.py`, XGBoost do conjunto A, primeira semente; lido só nos primeiros lugares.
7. **NetSecBed:** não tem alvo cego (não há réplica física); roda depois do clássico, uma vez, com as mesmas 5 sementes: `D1-proto ↔ NetSecBed-wifi-v6f` e o piso pelas metades `D1-proto-par`/`D1-proto-impar`, como no desenho do artigo.
8. **Ensaio antes da abertura:** `abertura_v6.py` roda primeiro só com os cenários antigos `D1` e `D2-wifi` (v5, já publicados), na célula `D1 → D2-wifi`, para conferir que reproduz o número do harness original. O ensaio não lê `D1-r2`, `D1-v6` nem dado da v6.
9. **Uma execução.** Tudo o que sair é reportado. Erro de execução (queda, falta de memória) autoriza repetir a mesma configuração; mudança de configuração depois de ver número não.

### 17.1 Ensaio e lançamento (14/12, 03:40–03:43 UTC)

- **Ensaio** (`/root/analise/v6-abertura/ensaio-D1-D2wifi-v5.json`; só `D1` e `D2-wifi` da v5, 1 semente, XGBoost): `D1→D1` macro 0,996 (trio 0,999), `D1→D2-wifi` 0,953 (trio 0,905), `D2-wifi→D1` 0,9995 (trio 0,999), `D2-wifi→D2-wifi` 0,997 (trio 0,992).
  Correção ao item 8: não há número idêntico para comparar, porque a referência antiga (`dos-scan-diag/out/ds_taxa_so_origem.json`) usa até 2.000 fluxos por janela e aqui são 20.000.
  A coerência conferida é o F1 por classe da referência em `D1→D2-wifi` (0,997 / 0,987 / 0,712, média 0,899) contra o trio de 0,905 do ensaio. O ensaio não leu `D1-r2`, `D1-v6` nem dado da v6.
- **Lançamento:** `/root/analise/v6-abertura/abertura.sh` (SHA-256 `490f035d…`), iniciado em 2026-12-14 03:42:36 UTC na Linode; `abertura_v6.py` SHA-256 `edb7fe42…`; PREREG `f7884593…`; adendo no lançamento `9cee1c1c…`; `transfer_xai.py` md5 `a8389a94…`.
  Ordem: (1) XRCE com contexto temporal; (2) preparo; (3) Zenoh com DoS unido, 5 sementes; (4) XRCE por fluxo, 5 sementes; (5) Zenoh 8 classes, 5 sementes; (6) SHAP da primeira semente. Saídas em `/root/analise/v6-abertura/`, log `abertura.log`.

## 18. Resultado da abertura única do D1-r2 (14/12, 03:42 → 09:04 UTC)

A execução terminou com `ABERTURA_FIM` e `rc=0` em todos os passos: contexto do XRCE, preparo, 15 treinos (3 configurações × 5 sementes) e SHAP. Nada foi repetido nem reconfigurado.
Saídas em `/root/analise/v6-abertura/` (Linode), cópia em `docs/v6/abertura/`. Os valores abaixo são a média das 5 sementes; o desvio entre sementes fica abaixo de 0,02 nas células lidas do conjunto A.

### 18.1 XRCE com contexto temporal (principal, 8 classes, teste = D1-r2 inteiro)

| Treino | XGBoost macro (dp) | trio | RF macro (dp) | trio |
|---|---|---|---|---|
| D1-v6 (piso) | 0,9987 (0,0000) | 0,9978 | 0,9984 (0,0008) | 0,9964 |
| D2-wifi-v6f | 0,9966 (0,0002) | 0,9923 | 0,9957 (0,0015) | 0,9931 |
| D3-wifi-v6f | 0,9642 (0,0017) | 0,9976 | 0,9922 (0,0005) | 0,9954 |

IC 95 % da primeira semente (XGBoost): piso [0,9970; 0,9996], D2 [0,9941; 0,9984], D3 [0,9556; 0,9691]. Os intervalos do piso e do D2 se sobrepõem; o do D3 fica abaixo.
A queda do D3 com XGBoost vem de uma classe: DiscoveryFlood, F1 0,7225 (RF 0,952); as outras sete ficam entre 0,994 e 1,000. A causa não foi medida.
Sentido inverso, `D1-r2 →` D1-v6, D2-wifi-v6f, D3-wifi-v6f: XGBoost 0,9991 / 0,9985 / 0,9994; RF 0,9988 / 0,9974 / 0,9959. `D1-r2 → D1-r2`: 0,9973.
Ressalva: o MitM sai com F1 1,000 em todas as células, contra menos de 0,08 no fluxo isolado (18.3). As features do módulo são taxas por origem e o MitM parte de um único host; não verifiquei se o modelo reconhece o ataque ou o host.

### 18.2 Zenoh com DoS unido (principal, 7 classes, conjunto A, teste = D1-r2 inteiro)

| Treino | XGBoost | IC médio | RF | IC médio |
|---|---|---|---|---|
| D1-v6 (piso) | 0,8582 | [0,8544; 0,8645] | 0,8637 | [0,8557; 0,8737] |
| D2-wifi-v6f | 0,8553 | [0,8543; 0,8558] | 0,8341 | [0,8273; 0,8407] |
| D3-wifi-v6f | 0,8525 | [0,8497; 0,8548] | 0,8547 | [0,8533; 0,8558] |
| D1-r2 (teto, teste do split) | 0,8552 | | 0,8545 | |

O valor em torno de 0,855 é o de seis classes certas em sete: o MitM tem F1 0,000 em todo treino (0,021 no piso), e Benign, DiscoveryFlood, DoS, Fuzzing, RoguePublisher e Scan ficam entre 0,98 e 1,00.
A exceção é RoguePublisher com treino no D3 (0,981). O RF treinado no D2 fica 0,030 abaixo do piso, com intervalos que não se sobrepõem.
Conjunto A-C: XGBoost 0,8510 / 0,8422 / 0,8351 (piso, D2, D3); RF 0,8546 / 0,8289 / 0,8388.
Sentido físico → emulado (teste do split do emulado), XGBoost A: `D1-v6 →` D2 0,7981, D3 0,8224; `D1-r2 →` D2 0,8407, D3 0,8353. No A-C cai para 0,66 a 0,73. O emulado no próprio teste dá 0,856.

### 18.3 Referências e apêndice

- Zenoh com 8 classes (conjunto A, XGBoost): piso 0,8232, D2 0,8180, D3 0,8090, teto 0,8184. DoS-Heavy 0,885 e DoS-Light 0,68 em todo treino, inclusive no piso; RoguePublisher 0,927 com treino no D3.
- XRCE por fluxo isolado, 8 classes (conjunto A, XGBoost): piso 0,5604, D2 0,5387, D3 0,5391, teto 0,5379. Scan 0,000, DoS-Light ≤ 0,14, DoS-Heavy 0,18 a 0,53 e MitM ≤ 0,08 em todo treino, inclusive dentro do próprio cenário. É o empate estrutural dos três vetores que o item 5 da seção 17 já antecipava.
- SHAP (primeira semente, XGBoost A, top-10 por classe, Jaccard médio entre o modelo do D1-v6 e o do outro cenário): Zenoh 0,602 com o D1-r2, 0,398 com o D2, 0,407 com o D3; XRCE por fluxo 0,542 / 0,497 / 0,564.
- Tempo: 22 a 24 min por semente no Zenoh, 14 min no XRCE por fluxo; total 5 h 22 min.

## 19. NetSecBed: avaliação única depois do clássico (14/12, 09:07 → 09:32 UTC)

Mesmas regras da seção 17 (item 7): semente de split 20261210, gap 150000 ms, 5 sementes, XGBoost e RF, conjuntos A e A-C, `transfer_xai.py` congelado. Não há alvo cego; o teste de cada célula são as janelas de teste do split.
Driver `netsecbed.sh` (SHA-256 `6b43d161…`). O Zenoh rodou de primeira. O XRCE parou nas 5 sementes com `AssertionError: classes diferentes em D1-proto-par_xrce`, antes de treinar qualquer modelo:
as metades `D1-proto-par`/`D1-proto-impar` não têm DiscoveryPoison (uma só janela no físico) e o script exige as mesmas classes em todos os cenários de uma chamada.
Foi erro de montagem do meu driver, enquadrado no item 9 da seção 17. Repeti a mesma configuração em duas chamadas por semente (`netsecbed-xrce.sh`, SHA-256 `2ee95e3d…`): o par `D1-proto`/`NetSecBed-wifi-v6f` com 8 classes e as metades com 7.
Nenhum número do XRCE tinha saído antes da repetição. Saídas: `netsecbed-zenoh/`, `netsecbed-xrce/`, `netsecbed-xrce-metades/`.

### 19.1 XRCE (conjunto A; macro das 7 classes com fluxo de teste, média de 5 sementes)

O DiscoveryPoison cai inteiro no treino e não tem fluxo de teste; o `metricas.csv` conta essa classe com F1 0 no macro de 8 (0,72 a 0,74). Os valores abaixo são a média das outras 7 classes, recalculada do F1 por classe.

| Célula | XGBoost | RF |
|---|---|---|
| D1-proto → NetSecBed-wifi-v6f | 0,849 | 0,849 |
| NetSecBed-wifi-v6f → D1-proto | 0,818 | 0,801 |
| D1-proto → D1-proto | 0,821 | 0,821 |
| NetSecBed-wifi-v6f → próprio | 0,842 | 0,842 |
| piso par → ímpar | 0,899 | 0,900 |
| piso ímpar → par | 0,836 | 0,844 |

Por classe: Benign, MalformedInject, TimeDesync e UdpDos entre 0,99 e 1,00 em todas as células do par. EntityFlood: 0,99 no físico → emulado e 0,17 (XGBoost) / 0,05 (RF) no emulado → físico; no próprio emulado dá 0,19.
FragmentAbuse faz o contrário: 0,03 a 0,06 com modelo físico e 0,77 a 0,82 com modelo emulado (12 e 13 fluxos de teste). SessionHijack 0,79 a 0,90 (20 fluxos). Sem estatísticas de tamanho (A-C), emulado → físico cai para 0,72.

### 19.2 Zenoh (conjunto A, 7 classes, média de 5 sementes; 492 a 516 fluxos de teste)

| Célula | XGBoost | RF |
|---|---|---|
| D1-proto → NetSecBed-wifi-v6f | 0,720 | 0,780 |
| NetSecBed-wifi-v6f → D1-proto | 0,881 | 0,880 |
| D1-proto → D1-proto | 1,000 | 1,000 |
| NetSecBed-wifi-v6f → próprio | 0,972 | 0,980 |
| piso par → ímpar | 0,307 | 0,692 |
| piso ímpar → par | 0,623 | 0,321 |

O piso pelas metades não serve de referência aqui: cada metade tem de 6 a 24 fluxos de teste por ataque e o resultado vai de 0,31 a 0,69 conforme o modelo e o sentido, abaixo da transferência emulado → físico.
Por classe no físico → emulado: Keepalive 0,00 nos dois modelos (16 fluxos de teste; é a classe do limite LP4), Sequence 0,60 / 0,79, ProtoFuzz 0,74 / 0,80, Timestamp 0,79 / 0,93; Benign, FragBomb e Memory de 0,93 a 1,00.
No emulado → físico: Keepalive 0,67 / 0,53, Sequence 0,67 / 0,69, as demais de 0,89 a 1,00. O desvio entre sementes chega a 0,08.

## 20. Análises posteriores à abertura (14/12, escrito antes de rodar)

Tudo nesta seção roda depois de os números das seções 18 e 19 terem sido vistos. Não altera nem substitui nenhum deles e entra no artigo marcado como análise posterior.
Mesmo split, gap, código congelado e sementes da abertura. Saídas em `/root/analise/v6-abertura/pos/`.

1. Controles previstos no desenho e não rodados: `A+SP` (porta de origem) e `A-perm` (rótulos embaralhados por janela), Zenoh com DoS unido e XRCE por fluxo, 5 sementes.
2. Configuração do grupo (`XAI_FAMILY=sem-ruido XAI_XRCE_57=1 XAI_TAG=grupo`), 5 sementes.
3. SHAP do NetSecBed (primeira semente) e SHAP do XRCE com as features de taxa.
4. D3r (D3-wifi cortado para três nós) e nós 1 a 3 alinhados.
5. Similaridade de features (Spearman dos rankings, KS, Wasserstein, informação mútua) e assinaturas de ataque do NetSecBed.
6. Diagnósticos das três causas não medidas: Benign do Zenoh em `D1-v6 → D2-wifi-v6f`; DiscoveryFlood do XRCE com treino no D3; MitM do XRCE com as features de taxa.

### 20.1 Diagnósticos das três causas (14/12, ~11:20 UTC; scripts e saídas em `pos/diag11` a `diag14`)

- **Benign do Zenoh em `D1-v6 → D2-wifi-v6f` (diag11, diag12).** O modelo acerta os 974 fluxos Benign do teste. O F1 de 0,59 vem da precisão: 631 dos 812.793 fluxos de DoS (0,08 %) saem como Benign.
  Os 631 têm um perfil só: 6 pacotes (2 do atacante, 4 do broker), 352 B, 4 SYN-ACK e duração de 7,10 a 7,19 s, em 3 das 6 janelas de DoS-Heavy do teste. Nenhum fluxo de nenhuma classe do treino do D1-v6 tem esse perfil.
  Nos datasets inteiros: fluxos de DoS com 5 s ou mais, D1-v6 0, D1-r2 0, D2-wifi-v6f 1.910, D3-wifi-v6f 2.822 (todos DoS-Heavy). SYN-ACK por fluxo: no físico no máximo 3 (D1-v6: 1.322 com 2 e 26 com 3; D1-r2: 51 com 2); no emulado até 5 (D2: 15.513 / 5.312 / 1.803 / 107 com 2 a 5).
  O modelo do D1-r2, nas mesmas janelas, não manda nenhum DoS para Benign e manda 2.102 para Fuzzing. Onde o SYN-ACK ou o RST se perde no meio emulado não foi medido.
- **DiscoveryFlood do XRCE com treino no D3 (diag13, 1ª semente, XGBoost).** O modelo do D3-wifi-v6f chama de Benign 42 dos 119 fluxos de DiscoveryFlood do D1-r2 e de DiscoveryFlood 22 outros (14 Benign, 8 DoS-Light). O modelo do D1-v6 erra 1. Quais 42 e por quê não foi medido.
- **MitM do XRCE (diag13).** O módulo `ds_taxa_so_origem.py` não tem só taxas: das 19 features, 13 são taxas por origem e 6 são de vínculo IP↔MAC.
  No D1-v6 e no D1-r2 todos os fluxos MitM (58 e 59) têm como origem o endereço de um nó; os 1.020 e 1.021 fluxos Benign da mesma origem têm as 13 taxas com a mesma mediana dos MitM.
  O que separa é o vínculo: `vinc_src_ip_src_mac_difere_do_primeiro` vale 1 no MitM e 0 no Benign, e a fração do MAC é 0,055 contra 0,946. O modelo reconhece a troca de MAC do envenenamento ARP, e não o host.
  Ressalva: o rótulo MitM é dado pelo MAC do fluxo, então essa feature fica próxima da regra de rotulagem.
- **Legenda da tabela do NetSecBed (diag14).** Benign do XRCE para a porta 8888: 720 no D1-proto e 726 no NetSecBed-wifi-v6f (o texto dizia 720 nos dois). O resto é anúncio para 239.255.0.1:7400 (5.712 e 4.393).
- **Correções no artigo decorrentes:** a frase que dizia que o modelo do D1 "perde o Benign" do D2 estava errada e foi trocada pela medida acima; a descrição das 19 features passou a citar as 6 de vínculo; o MitM e o DiscoveryFlood ganharam as medidas.

### 20.2 SHAP, similaridade, assinaturas e ICMP do MitM (14/12, ~11:35 UTC; `pos/shap_ctx*`, `pos/sim-*`, `pos/diag15`, `netsecbed-*/seed-20261123/shap_*`)

- **SHAP do XRCE com as 19 features (1ª semente, top-10 por classe, Jaccard médio com o modelo do D1-v6):** D1-r2 0,652; D2-wifi-v6f 0,572; D3-wifi-v6f 0,627.
- **SHAP do NetSecBed (D1-proto × NetSecBed-wifi-v6f):** XRCE 0,573; Zenoh 0,408 (Memory e Sequence 0,18; EntityFlood 0,33).
- **Ranking de features (ρ de Spearman por ataque, `wifi_feature_report.py`):** XRCE D1-v6 × D2 de 0,948 a 0,999, piso 1,000; MitM 0,267 contra 0,943. Zenoh de 0,824 a 0,958, piso de 0,984 a 0,993; MitM 0,679 contra 0,779; DoS-Light com 4 das 10 primeiras em comum (piso 10).
- **Distribuições (pares feature × classe com KS dentro do piso D1-v6 × D1-r2):** D2: XRCE 75,4 %, Zenoh 66,9 %; D3: 80,3 % e 68,0 %. Fora do piso: Benign do Zenoh (KS mediano 0,21 contra 0,03), RoguePublisher do Zenoh (0,24 contra 0,05), MitM nos dois, DiscoveryFlood do XRCE (0,11 contra 0,06).
- **NetSecBed:** ρ 0,80 a 1,00 no XRCE (piso par/ímpar 0,90 a 0,99; UdpDos 0,80 contra 0,99) e 0,84 a 0,96 no Zenoh (piso 0,94 a 0,98); dentro do piso 61,7 % e 57,4 %.
  Volume por janela (mediana emulado/físico): fluxos 1,00 em dez dos treze ataques; UdpDos 0,62, EntityFlood 0,57 (uma janela com 0,03 dos pacotes), Memory 0,56 de fluxos e 0,42 de pacotes; Keepalive 1,15 e ProtoFuzz 0,85 de pacotes.
- **ICMP do MitM na família sem-ruído (diag15):** físico, 13 pacotes do atacante e 4 respostas no XRCE (106 B), 11 e 2 no Zenoh (98 B); emulado, 9 pacotes sem resposta (106 B no XRCE, 82 B no Zenoh; 4 fluxos do Zenoh com resposta). Um fluxo ICMP por janela em todos.
- Não rodados ainda: informação mútua; nós 1 a 3 alinhados.

## 21. Réplicas do D2 emulado (14/12, escrito antes de lançar; pedido do Douglas)

Objetivo: medir a variação entre rodadas da emulação, que a v6 não mede (uma rodada por configuração).
- **Configuração:** idêntica à das rodadas válidas. XRCE: `d2v6-xrce.env` na OVH pelo repositório congelado. Zenoh: `d2v61-zenoh.env` na Vultr pela cópia sombra (`ZP_TCP_EOR=1`, `ZP_TCP_SNDBUF=6144`). A única linha alterada nos cenários é `DATASET_NAME` (`D2-wifi-v6-r2`, `-r3`; `D2-wifi-v6.1-r2`, `-r3`). Mesmo `wifi_round.sh`, mesmas fatias em paralelo (4 na OVH, 6 na Vultr), mesmo aceite por fatia.
- **Quantas:** duas réplicas por protocolo (r2 e r3), em sequência. Entre uma e outra apago só o `*.v.pcap` derivado da anterior, por espaço; o pcap cru e o `.v.pad` ficam.
- **Leitura:** o D1-r2 já foi aberto, então as réplicas não são teste cego. Servem para descrever a dispersão. Para cada réplica: `verify_v6.py` congelado e a mesma avaliação da seção 17 (5 sementes, `→ D1-r2` inteiro). Reporto as três rodadas de cada protocolo lado a lado, todas, sem escolher; os números das seções 18 e 19 não mudam e continuam sendo o resultado principal.
- **Sem ajuste:** nenhum parâmetro muda por causa do que as réplicas mostrarem.

## 22. Análises e réplicas pedidas em 14/12 (~12:30 UTC)

### 22.1 Resultados já medidos (posteriores à abertura)

- **Zenoh, macro das 6 classes sem o MitM (DoS unido, conj. A, 5 sementes, teste D1-r2 inteiro):** XGBoost piso 0,9978, D2 0,9979, D3 0,9946; RF piso 0,9968, D2 0,9732, D3 0,9972. Físico → emulado (XGBoost): `D1-v6 →` D2 0,931, D3 0,959. Leitura auxiliar; o número pré-registrado continua sendo o de 7 classes.
- **RF do Zenoh com treino no D2 (matrizes de confusão por semente):** os 121 RoguePublisher do D1-r2 são todos recuperados; o F1 cai porque 44 a 48 dos 3.400 fluxos Benign do D1-r2 saem como RoguePublisher em 4 das 5 sementes (1 fluxo na quinta).
- **DiscoveryFlood do XRCE com treino no D3 (diag18):** os 42 fluxos que viram Benign são os fluxos grandes da inundação (45.723 a 51.729 pacotes, 116 a 120 s, 241 B); o D1-r2 tem 63 fluxos com mais de 1.000 pacotes. Os 77 acertos são na maioria os fluxos curtos (mediana 50 pacotes). A hipótese de que seriam os fluxos pequenos estava errada. Por que o modelo do D3 separa mal os grandes não foi medido.
- **SYN-ACK repetido no DoS-Heavy emulado (diag16, diag17):** D2 22.734 fluxos (1,18 %), D3 27.020 (1,41 %); no DoS-Light, 1 e 5. As durações seguem a retransmissão do SYN-ACK do Linux (medianas 1,07 s, 3,11 s, 7,13 s, 15,6 s com 2 a 5 SYN-ACK).
  Estão concentrados: 107 dos 1.089 segundos de DoS-Heavy do D2 e metade deles em 23 s. Em todas as 9 fatias os 5 primeiros segundos da janela têm de 86 a 641 fluxos afetados por segundo (até 31 % dos fluxos do segundo), e nesses segundos o atacante abre de 1.950 a 2.585 fluxos/s contra cerca de 1.750 no resto. Há rajadas menores (60 a 210 por segundo) mais adiante em parte das fatias.
  Só existe captura do lado do broker, então não dá para dizer se o que se perde é o SYN-ACK na descida ou o RST na subida. A relação com a taxa maior do início é uma coincidência medida no tempo, e a causa não foi isolada.
- **Informação mútua (`pos/mi.py`, escrito agora seguindo a descrição do artigo; Jaccard do top-10 com o D1-v6, média das classes):** XRCE 0,707 (D1-r2), 0,601 (D2), 0,582 (D3); Zenoh 0,588, 0,511, 0,480.
- **Controles, 1ª semente do Zenoh (parcial):** rótulo embaralhado dá macro-F1 de 0,0003 a 0,003 em todas as células (limite 0,25). Com a porta de origem, treino no D1-v6 vai a 0,868 no D1-r2 (0,859 sem a porta) e D2/D3 ficam em 0,855/0,850.

### 22.2 Em execução

- Linode: `controles.sh` (até ~15:00 UTC) → `pos2.sh` (D3r, configuração do grupo) → `pos3.sh` (XRCE só com as 13 taxas, sem as 6 de vínculo, `so_taxas.py`; SHAP com 5 sementes, `shap5.py`).
- Réplicas (seção 21): Vultr `fila-replicas.sh` lançada 12:30:53 UTC (D2 Zenoh v6.1 r2, depois r3); OVH lançada 12:36:02 UTC (D2 XRCE v6 r2, depois r3). Logs em `/root/runs/v6/fila-replicas.log` de cada host.
- **Incidente no lançamento da OVH (12:36–12:50 UTC, sem efeito na captura).** A primeira tentativa de lançar ficou presa na sessão SSH; lancei a segunda, que começou às 12:36:02. Às 12:47 a primeira terminou de rodar: recusou-se a capturar ("há fatia rodando; não começo"), mas antes regravou os dois `.env` (conteúdo idêntico), regravou `fila-replicas.sh` com um texto mais curto e truncou o log da fila.
  Como o bash lê o script em execução pela posição no arquivo, a fila teria pulado a réplica r3. Regravei o script com os bytes originais (md5 `5a85744b…`, conferido) às ~12:50. As 4 fatias da r2 não foram tocadas. O cabeçalho do `fila-replicas.log` da OVH se perdeu; o `launcher.log` da rodada tem o registro completo.

### 22.3 Físico → emulado no Zenoh: os erros estão no começo da janela (diag19, 14/12 ~13:20 UTC)

Modelo XGBoost do D1-v6 (1ª semente, DoS unido, conj. A) aplicado às janelas de teste do emulado, com a posição de cada fluxo dentro da sua janela:
- **D2-wifi-v6f:** os 631 fluxos de DoS que viram Benign estão todos entre 0,1 e 2,9 s do início da janela (mediana 1,2 s). Macro-F1 0,8214 (Benign 0,750); sem os fluxos de DoS dos 5 primeiros segundos de cada janela (40.302 fluxos tirados), 0,8558 (Benign 0,991). O emulado testado nele mesmo dá 0,856.
- **D3-wifi-v6f:** 1.053 fluxos, 966 nos 5 primeiros segundos. Macro-F1 0,8361 → 0,8541 (Benign 0,859 → 0,984).
- **No código:** o atacante emulado manda o DoS por `_hping_paced` (`orchestrator_emu.py`), um laço fechado em blocos de ~5 s que reajusta o intervalo do hping3 para a taxa acumulada seguir o alvo. O primeiro bloco roda com o palpite inicial. Bate com a taxa medida nos 5 primeiros segundos (1.950 a 2.585 fluxos/s contra ~1.750 depois).
- **O que está medido e o que não está:** medido, que os erros desse sentido estão no começo da janela e que tirá-los leva o resultado ao teto; medido, que nesses segundos a taxa é maior. Não medido, que a taxa maior é o que faz o SYN-ACK ou o RST se perder; isso pede um piloto com o primeiro bloco na taxa certa.
- É uma análise de sensibilidade. O número reportado desse sentido continua sendo o da janela inteira.

## 23. Piloto v6.2: início da janela de DoS-Heavy do Zenoh (14/12, escrito antes de rodar; pedido do Douglas)

- **Hipótese a testar:** o primeiro bloco de 5 s do `_hping_paced` roda com o palpite inicial de atraso por pacote (250 µs); nos hosts de captura o atraso real é menor, o bloco sai acima da taxa-alvo, e é nesse trecho que aparecem os fluxos com SYN-ACK repetido (seções 22.1 e 22.3).
- **Braços (D2 Zenoh, nós v6.1, 3 janelas de DoS-Heavy cada, em paralelo na Vultr):** `ctl` = atacante `d2/attacker:v6` congelado; `over0` = palpite inicial 0 (o primeiro bloco sai na taxa-alvo ou abaixo; imagem `d2/attacker:v62a`); `over0-b1s` = palpite 0 e primeiro bloco de 1 s (`v62b`). Nada mais muda. Arquivos em `d2-emulation/wifi/v62/`; o repositório congelado e a sombra não são alterados (imagens derivadas).
- **Medidas, fixadas agora:** por braço e por janela, (a) fluxos de DoS-Heavy por segundo nos 5 primeiros segundos e no resto; (b) fração de fluxos com 2 ou mais SYN-ACK nos 5 primeiros segundos e no resto; (c) fluxos com 5 s ou mais; (d) fluxos e pacotes da janela inteira contra o alvo (a correção não pode tirar a janela da faixa de aceite).
- **Leitura:** a hipótese fica confirmada se, nos braços corrigidos, a fração (b) dos 5 primeiros segundos cair para o nível do resto da janela e o `ctl` repetir o que a rodada mostrou. Se o `ctl` não repetir, o piloto não conclui. Com 3 janelas por braço é um piloto, não uma estimativa.
- **O que o piloto NÃO decide:** recapturar (seria uma v6.2, com a avaliação contra o D1-r2 refeita sem ser cega) é decisão do Douglas depois de ver o resultado.
- **Quando:** na fila da Vultr, depois das duas réplicas (`fila_v62_piloto.sh` espera o fim de `fila-replicas.log`).


## 24. Painel adversarial, primeira rodada, e medição por semente (14/12, posterior à abertura)

Três revisores de famílias diferentes (Codex, Antigravity, Opus) leram a evidência da abertura, o adendo, o PREREG e o artigo, sem ler um ao outro. Relatórios em `research/multi-modelo/sandbox-1412/` (`codex/REVISAO-1412-codex.md`, `antigravity/REVISAO-1412-antigravity.md`, `REVISAO-1412-opus.md`). O que conferi nos dados brutos está em `sandbox-1412/CONFERENCIA.md`. Nada aqui troca os números das seções 18 e 19.

### 24.1 Erros meus que o painel achou e eu confirmei

1. **IC do Zenoh (§18.2 e artigo).** O que reportei é a média dos limites das cinco sementes, e o §17 manda o IC da primeira semente. Primeira semente, teste D1-r2 inteiro, conjunto A: XGB D1 0,8591 [0,8545; 0,8669], D2 0,8554 [0,8545; 0,8559], D3 0,8495 [0,8455; 0,8532]; RF D1 0,8685 [0,8589; 0,8800], D2 0,8286 [0,8206; 0,8364], D3 0,8550 [0,8537; 0,8558]. O D3 não cruza o piso em nenhum dos dois modelos; o D2 não cruza no RF.
2. **"631 fluxos" (§20.1, §22.3).** Vale para 2 das 5 sementes do XGBoost. D1-v6 → D2, DoS previsto como Benign: XGB 631 (sementes 20261123 e 4) e 2.102 (1, 2, 3); RF 2.102 a 2.106. D1-v6 → D3: XGB 1.053 e 2.792; RF 2.792 a 2.798. D1-r2 → D2: XGB 0 nas cinco; RF 2.106 nas cinco, então o "erro diferente" do modelo do D1-r2 só vale no XGBoost.
3. **EntityFlood e FragmentAbuse (§19.1).** O F1 baixo vem de UdpDos que cai nessas classes (753 fluxos no teste físico, 354 no emulado), e não de falha em reconhecê-las: revocação de 70/80 a 41/41 no EntityFlood e de 11/13 a 12/12 no FragmentAbuse. Outros 224 UdpDos do teste emulado caem em DiscoveryPoison.
4. **Piso par/ímpar do NetSecBed (§19).** Os scripts não definiram `XAI_TEST_SCENARIO_WHOLE`, então cada metade foi redividida em 70/30. Treinou-se em cerca de 35 % das janelas e testou-se em 15 %, e não metade contra metade.
5. **"Dentro do piso" (§20.2).** A regra do código é `ks <= 0,10 ou ks <= piso + 0,05`. Pela regra `ks <= piso`: D2 56,4 % (XRCE) e 50,9 % (Zenoh); D3 58,0 % e 48,5 %; NetSecBed 27,7 % (66 pares sem piso contados como fora) e 52,6 %. Entre 36 % e 48 % dos pares dos clássicos têm KS igual a 0.
6. **Menores:** EntityFlood emulado tem três janelas com 0,03 dos pacotes (4, 7 e 10), e não uma; "0,04 abaixo do piso" é 0,0435; o Jaccard do SHAP do NetSecBed XRCE (0,573) inclui DiscoveryPoison, sem fluxo de teste (0,512 sem ela); "Benign é a menor classe em todo par do Zenoh" é falso no par com o D3; `mi.py` não faz a correção de cabeçalho que o artigo descreve; a legenda da Figura 1 ainda fala da passada separada dos DoS clássicos.

### 24.2 Críticas que a evidência não sustenta

- **Features de vínculo lendo o futuro:** `ctxlib.binding_stats` é cumulativa na ordem de término dos fluxos. Não lê o futuro. O histórico atravessa a fronteira treino/teste dentro do cenário, e isso o artigo precisa declarar.
- **Família de dados fora do pré-registro:** o campo `"familia": "sem-ruido"` é do `verify_v6.py` (aceite). A avaliação lê `limpos`, mas isso só foi escrito no §17, depois das capturas.

### 24.3 Medição por semente (diag20, `pos/diag20_sementes.py` e `pos/diag20.txt`)

Modelos do D1-v6 com as sementes 1 e 20261123, aplicados ao teste emulado (Zenoh, DoS unido).

| Cenário | Modelo | Erros DoS → Benign | SYN-ACK dos fluxos errados | Nos 5 primeiros s | Macro, tudo → sem os 5 primeiros s |
|---|---|---|---|---|---|
| D2 | XGB semente 20261123 | 631 | 4 | 631 | 0,8214 → 0,8558 |
| D2 | XGB semente 1 | 2.102 | 3 (1.471) e 4 (631) | 1.850 | 0,7825 → 0,8397 |
| D2 | RF (as duas) | 2.105 | 2 (3), 3 e 4 | 1.850 | 0,7825 → 0,8396 |
| D3 | XGB semente 20261123 | 1.053 | 4 e 5 | 966 | 0,8361 → 0,8541 |
| D3 | XGB semente 1 | 2.792 | 3, 4 e 5 | 2.508 | 0,8132 → 0,8500 |
| D3 | RF (as duas) | 2.798 | 2 (6), 3, 4 e 5 | 2.508 | 0,8131 → 0,8499 |

O erro é "todo DoS emulado com 3 ou mais SYN-ACK do broker vira Benign"; a semente do XGBoost decide se o corte fica em 3 ou em 4. Os fluxos com 3 SYN-ACK duram 3,1 s e os com 4 duram 7,1 s. De 88 % a 100 % dos erros começam nos 5 primeiros segundos da janela. Os demais estão espalhados pela janela (até 117 s), então a correção do piloto v6.2 (§23), se funcionar, tira a maior parte do erro e não todo. A causa da retransmissão do SYN-ACK segue sem medição.

### 24.4 Segunda rodada

Cada revisor recebeu as revisões dos outros dois, o código que faltava (`ctxlib.py`, `ds_taxa_so_origem.py`, `harness.py`, `verify_v6.py`) e a minha conferência, com a tarefa de contestar (briefing `sandbox-1412/BRIEF2.md`). O artigo só é alterado depois dela.

**Entregas (14/12, ~15:00 UTC):** `sandbox-1412/REVISAO2-1412-opus.md`, `codex/REVISAO2-1412-codex.md`, `antigravity/REVISAO2-1412-antigravity.md`. Com duas rodadas feitas, o painel fecha pelo limiar de parada combinado; o que sobrou vai para as trilhas do §25 ou para as limitações.

**Retirado pelos próprios revisores, com o código em mãos:**
- "As features de vínculo leem o futuro": retirado pelos três. `binding_stats` é cumulativo por ordem de término (`ctxlib.py`, l. 116–135).
- "A família de dados desvia do pré-registro": retirado pelo Codex e contestado pelo Antigravity. `sem-ruido` é do aceite, `limpos` é da avaliação.
- "O corte de 20.000 pode pegar os primeiros fluxos": retirado. É amostra aleatória por janela e semente (`harness.py`, l. 201–221).
- "O módulo do XRCE foi fixado depois das capturas" (Opus): errado. O módulo e o SHA-256 estão no PREREG de 11/12.
- "MitM infla o macro em +0,125" (Antigravity, Opus em parte): exagerado. Sem a classe MitM, a diferença piso − D2 no XRCE fica em 0,0023 (XGB) e 0,0031 (RF), quase a mesma do macro de 8 classes.

**Confirmado por recálculo independente de pelo menos dois revisores (entra no artigo):** os itens do §24.1, mais:
- RoguePublisher no controle A-C do Zenoh é 0,23 na média de 5 sementes (0,24 é a 1ª semente).
- A faixa do NetSecBed Zenoh contra o próprio teste é 0,09 a 0,28, e não 0,12 a 0,28.
- No NetSecBed XRCE o piso supera o teto nos dois sentidos, e o RF emulado → físico manda 5.802 UdpDos para EntityFlood em 4 de 5 sementes.
- A legenda da Figura 1 tem um segundo erro: diz captura na interface sem fio do broker, e a v6 captura no cabo (`BROKER_WIRED=1`).
- "Reaches the floor" no D3 não se sustenta por sobreposição de IC de uma semente: no Zenoh, 3 de 5 sementes do XGB e 2 de 5 do RF sobrepõem o piso; no XRCE RF, 3 de 5. A forma correta é o IC da diferença pareada.

**Achados novos da segunda rodada, ainda sem medida minha (não entram no artigo como fato):**
- `XAI_TEST_SCENARIO_WHOLE` só muda o teste; o treino usa sempre os 70 % do split (`transfer_xai.py`, l. 320–337). O piso par/ímpar descrito no artigo não era executável por esse script. A trilha `netsecbed` refez o piso com script próprio.
- A chave do histórico de vínculo inclui `rede` (`ctxlib.py`, l. 16–18): o histórico é contínuo nas 36 h do físico e recomeça em cada fatia de 3 h do emulado. O efeito no F1 não foi medido; vai para a trilha `xrce-contexto`.
- O histórico atravessa o split nos dois sentidos (treino → teste e teste → treino), porque as janelas de teste são sorteadas no tempo.
- `abertura_v6.py` chama o harness com `rules=False`: as regras de conferência do harness não rodaram na v6.
- O `diag20` não foi auditado por ninguém de fora: a saída bruta não estava no pacote. A aritmética fecha com as matrizes de confusão, mas a leitura "todo DoS com 3 ou mais SYN-ACK vira Benign" vale só para treino no D1-v6; o modelo do D1-r2 manda os mesmos fluxos para Fuzzing.

**Veredito final dos três, depois da contestação:**

| Conclusão | Opus | Codex | Antigravity |
|---|---|---|---|
| RQ1 XRCE | sustentada com ressalva | sustentada só como descrição | sustentada com ressalva forte (era "não sustentada") |
| RQ1 Zenoh | sustentada com ressalva, só XGB | sustentada só para XGB | sustentada com ressalva forte, só XGB |
| RQ2 (10 nós) | não sustentada | parcial, só descritiva | não sustentada |
| RQ3 (NetSecBed) | não sustentada | não sustentada como causa | não sustentada |
| Regra de uso | não sustentada | não sustentada como regra geral | não sustentada |

Os três pedem as mesmas análises: diferença pareada com margem declarada, poder do teste com emulações piores, XRCE sem as features de vínculo, D3 reduzido, piso do NetSecBed refeito, decomposição do UdpDos e SHAP em 5 sementes. São as cinco trilhas em execução.


## 23.1 Piloto v6.2, segunda parte: captura no lado do atacante (14/12, escrito antes de rodar)

- **Por que a causa do SYN-ACK repetido não está medida:** a emulação só grava um pcap, na interface sem fio do broker (`topo_wifi.py`, linha 772), como o D1 só grava no Pi. Desse ponto se vê o broker repetir o SYN-ACK e o RST chegar tarde ou não chegar. Não se vê se o SYN-ACK chegou ao atacante, nem quando o RST saiu dele. As três leituras possíveis (SYN-ACK perdido na descida, RST perdido na subida, atacante que demora a responder) dão o mesmo pcap no broker.
- **O que roda:** um braço de controle a mais (`ctl-cap`, sid 154, igual ao `ctl`), sozinho, depois dos três braços do §23, com um `tcpdump` na interface do atacante lançado por fora (`nsenter` no netns do contêiner `mn.s154-atk`, filtro `tcp port 7447`, 96 bytes por pacote). Arquivos `d2-emulation/wifi/v62/lote-v62-cap.spec` e `fila_v62_cap.sh`. O repositório congelado e a sombra não mudam. Roda separado para não alterar os três braços.
- **Medidas, fixadas agora:** para cada fluxo de DoS-Heavy, casado pelos dois pontos de captura por porta de origem, (a) quantos SYN-ACK o broker enviou e quantos chegaram ao atacante; (b) quantos RST o atacante enviou e quantos chegaram ao broker; (c) atraso entre a chegada do primeiro SYN-ACK no atacante e a saída do RST. Tudo separado em 5 primeiros segundos e resto da janela, e em fluxos com 1, 2, 3 e 4 ou mais SYN-ACK.
- **Leitura:** nos fluxos com 3 ou mais SYN-ACK, a causa é a perda na descida se os SYN-ACK não chegam ao atacante; é a perda na subida se o atacante manda o RST e ele não chega ao broker; é o atacante se o SYN-ACK chega e o RST sai com atraso de segundos. Se o segundo `tcpdump` descartar pacotes, ou se o braço não repetir a fração de SYN-ACK repetido do `ctl`, a medida não conclui.
- **Limite:** é uma fatia com três janelas, e mede a emulação. No físico não há captura no lado do atacante, então a comparação com o D1 continua sendo pelo pcap do broker.

## 25. Critério de não-inferioridade do emulado (fixado em 14/12, ~19:50 UTC; decisão do Douglas)

Escrito antes de existirem: as sementes 1 a 4 do teste pareado, o teste pareado do XRCE, as réplicas r2/r3 do D2 e o D3 de 100 nós. Já existia e já foi visto: o teste pareado do Zenoh na 1ª semente (`pos/st2/zenoh/q1_boot.csv`, `q1_s1.txt`) e o poder do teste na 1ª semente (`pos/st2/poder-do-teste/out/resumo.csv`). Por isso o critério é POSTERIOR à abertura do D1-r2 e assim será declarado no artigo. Foi escolhido de modo a não mudar nenhum veredito já visto: o intervalo de 95 % é o mais rígido das opções discutidas.

**Critério principal.** O treino emulado é não inferior ao físico quando o limite inferior do intervalo bilateral de 95 % da diferença pareada `macro-F1(emulado → D1-r2) − macro-F1(D1-v6 → D1-r2)` fica acima de −0,01.
- Diferença pareada: as duas previsões no mesmo D1-r2 inteiro; bootstrap das janelas de teste, a mesma reamostragem para os dois modelos, 2.000 reamostragens (500 como conferência).
- Por protocolo, por modelo (XGBoost e RF) e por conjunto de classes (completo; e sem MitM no Zenoh, reportado ao lado e rotulado), em cada uma das 5 sementes (20261123, 1, 2, 3, 4).
- Veredito por caso: "não inferior" se passa nas 5 sementes; "não inferior em k de 5" se passa em parte; "inferior" se o intervalo inteiro fica abaixo de −0,01 em alguma semente; "inconclusivo" nos demais.
- Réplicas: o veredito é dado para cada captura do D2 (rodada 1, r2, r3) e o artigo diz em quantas das três o caso passa.

**Margem de 0,01.** (a) Referência externa: ±0,01 de diferença é o padrão da região de equivalência prática na comparação de classificadores proposto por Corani, Benavoli, Demšar e colegas (arXiv 1609.08905; tutorial do mesmo grupo no JMLR 18(77), 2017), que também recomendam mostrar a sensibilidade à largura. (b) Leitura concreta: com 7 classes, 0,01 de macro-F1 equivale a uma classe perder 0,07 de F1. (c) A variação física medida é da mesma ordem (desvio do piso entre sementes chega a 0,011 no RF do Zenoh).

**Sensibilidade (obrigatória no artigo).** Tabela com o veredito de cada caso para margens 0,005, 0,01 e 0,02 e intervalos de 90 % e 95 %. Se a conclusão de um caso mudar dentro dessa grade, o artigo diz isso no texto daquele caso.

**Poder do teste.** O mesmo critério é aplicado aos treinos sabidamente piores (D2 Docker, D2-netimpair, D2-wifi v5, D2-wifi-v6z sem a correção do socket, D3-wifi v5). O artigo reporta quais reprovam. Já visto na 1ª semente (Zenoh XGBoost, 7 classes): Docker −0,243, netimpair −0,184, v6z −0,029 reprovam; v5 −0,004 não se distingue da v6f −0,004. Logo o critério separa Wi-Fi emulado de Docker e da v6 sem correção, e não separa v5 de v6f; o artigo não pode afirmar que a calibração da v6 melhorou sobre a v5 por esta métrica.

**Métricas sem critério de decisão.** KS, SHAP, informação mútua, F1 por classe e o sentido físico → emulado são descritivas: não têm limiar pré-registrado e não ganham um agora.

**D3 com 100 nós.** Este mesmo critério, com a mesma margem e a mesma sensibilidade, vale para o D3 de 100 nós (decisão do Douglas, 14/12: refazer o D3 com 100 nós depois de fechar o D2). Lá ele fica fixado ANTES da captura.

**O que já se sabe na 1ª semente do Zenoh (visto antes de fixar o critério):** D2 XGBoost 7 classes −0,0036 [−0,0117; +0,0003] (não passa por 0,0017); sem MitM +0,0002 [0,0000; +0,0004] (passa); RF −0,0399 [−0,0535; −0,0273] e sem MitM −0,0297 (inferior); D3 XGBoost −0,0096 [−0,0189; −0,0029], sem MitM −0,0068 [−0,0116; −0,0026]; D3 RF sem MitM +0,0011 (passa).

**Conferência de plausibilidade do critério (placebo; acrescentada em 14/12 ~20:00 UTC, antes das sementes 1 a 4).** Aplicar o mesmo critério a dois treinos físicos que só diferem na semente do modelo: `D1-v6 (semente s) → D1-r2` contra `D1-v6 (semente 20261123) → D1-r2`, para s = 1, 2, 3, 4, por protocolo e modelo. Leitura: se o placebo reprova num caso, o critério é mais rígido que o próprio ruído de semente naquele modelo, e o artigo diz que o veredito daquele caso não distingue emulação de ruído de treino. O placebo não muda a regra de decisão.

**Fim garantido.** O critério não dispara trabalho novo: cada caso recebe um veredito (não inferior, não inferior em k de 5, inferior, inconclusivo) e o veredito é o resultado. Não se recaptura nem se reajusta a emulação para fazer um caso passar; a única recaptura prevista é a do §23 (DoS-Heavy do Zenoh), e só se o piloto v6.2 medir a causa.

## 26. Resultados de 15/12: piloto v6.2, réplicas do D2 e o erro Benign → RoguePublisher (posterior à abertura)

Tudo nesta seção foi medido depois da abertura do D1-r2. Os números das seções 18 e 19 não mudam.

### 26.1 Piloto v6.2 (§23 e §23.1)

Lotes L1 (`ctl`, `over0`, `over0-b1s`, 03:33–03:54 UTC) e L2 (`ctl-cap`, 03:59–04:11 UTC) na Vultr, todos ACEITOS com 0 drops. Scripts `v62_medidas.py` e `v62_cap.py`, saídas em `docs/v6/pilotos/dados/V62/` (cópia em `/root/runs/v6/pilotos/V62/medidas/`).
Definições reaproveitadas do diag16 e do diag17: SYN-ACK repetido é `dst2src_syn_packets ≥ 2`; a posição na janela conta a partir do primeiro fluxo de DoS-Heavy dela.

| Braço (3 janelas) | fluxos/s, 5 primeiros s | fluxos/s, resto | ≥2 SYN-ACK, 5 primeiros s | ≥2 SYN-ACK, resto | fluxos ≥5 s por janela | fluxos da janela × D1-cal |
|---|---|---|---|---|---|---|
| ctl | 2031–2184 | ~1766 | 17,8–20,8 % | 0–0,21 % | 361–395 | 0,986–0,989 |
| over0 | 1470–1502 | ~1807 | 0,00–0,01 % | 0,12–0,78 % | 0 | 0,993–0,997 |
| over0-b1s | 1663–1699 | ~1801 | 0,00 % | 0,10–0,12 % | 0 | 0,996–0,997 |
| ctl-cap | 2156–2449 | ~1761 | 11,7–20,8 % | 0,10–0,16 % | 0–303 | 0,987–0,991 |
| rodada v6.1 (9 janelas) | 2004–2359 | ~1764 | 12,4–23,7 % | 0–0,66 % | 34–499 | 0,985–0,991 |

Alvo do item (d): média das 6 janelas de DoS-Heavy do Zenoh no D1-cal (`janelas-calibracao.csv`, 216.282 fluxos), faixa [0,90; 1,10] do PREREG. Os pacotes por janela foram comparados só com a rodada v6.1 (1,003×), porque os do físico não estão na Vultr.

**Leitura pela regra do §23:** o `ctl` fica dentro da faixa da rodada; nos dois braços corrigidos, a fração dos 5 primeiros segundos cai ao nível do resto da janela ou abaixo dele. A hipótese fica confirmada, e a janela inteira continua na faixa de aceite.
Duas observações que o §23 não pedia: o `over0` passa a sair ABAIXO da taxa no primeiro bloco (~1.490/s contra ~1.800/s), e o `over0-b1s` fica mais perto (~1.680/s); os fluxos de 5 s ou mais somem nos dois.
"Repetir a rodada" e "cair ao nível do resto" foram lidos como "dentro da faixa das janelas da rodada" e "≤ resto da janela", porque o §23 não fixou números.

**§23.1 (`ctl-cap`):** os dois `tcpdump` tiveram 0 descartes; o atacante tem uma interface só; os dois lados usam o mesmo relógio (SYN atacante → broker em 0,53 ms de mediana, SYN-ACK de volta em 0,50 ms). As conexões foram casadas por porta e ISN, porque o hping3 reaproveita portas dentro da janela. O `ctl-cap` repete o `ctl` (16,4 % das conexões dos 5 primeiros segundos com 2 ou mais SYN-ACK).

| Trecho, SYN-ACK enviados pelo broker | conexões | SYN-ACK que chegam ao atacante | RST enviados por conexão | RST que chegam ao broker | atraso SYN-ACK → RST (mediana / máx.) |
|---|---|---|---|---|---|
| 5 s, 1 | 28.378 | 0,976 | 0,976 | 0,986 | 0,98 / 6,8 ms |
| 5 s, 2 | 3.728 | 0,719 | 1,44 | 0,696 | 0,98 / 1,6 ms |
| 5 s, 3 | 1.351 | 0,700 | 2,10 | 0,477 | 0,98 / 1,8 ms |
| 5 s, ≥4 | 507 | 0,760 | 3,04 | 0,329 | 0,98 / 1,5 ms |
| resto, 1 | 606.880 | 1,000 | 1,000 | 1,000 | 0,99 / 32,9 ms |
| resto, 2 | 737 | 0,737 | 1,47 | 0,678 | 0,99 / 1,9 ms |

O atacante responde a cada SYN-ACK que recebe em cerca de 1 ms, o que descarta a terceira leitura do §23.1. As outras duas acontecem juntas: nas conexões com 2 ou mais SYN-ACK, 4.189 tentativas falhadas (48 %) perderam o SYN-ACK na descida e 4.499 (52 %) perderam o RST na subida; com 3 ou mais, 1.705 (40 %) e 2.518 (60 %).
A regra do §23.1 supunha uma causa única. O resultado é perda nos dois sentidos, só no trecho de taxa alta: no resto da janela, todas as conexões com 1 SYN-ACK fecham.
Fora da regra: nos 5 primeiros segundos, 673 conexões perderam o único SYN-ACK e 402 o RST sem retransmissão do broker. Pode ser SYN cookie com a fila cheia; não foi verificado.
São 3 janelas por braço e uma fatia no `ctl-cap`: é um piloto, e mede só a emulação.

**Consequência pelo §25:** a única recaptura prevista era a do §23, condicionada a o piloto medir a causa. Mediu. Recapturar como v6.2 continua sendo decisão do Douglas. Ela corrige o começo das janelas de DoS-Heavy e não mexe no erro da seção 26.3.

### 26.2 Réplicas do D2 (§21) e o critério do §25

**Dados:** r2 e r3 copiados para a Linode com md5 iguais à origem (`datasets-{limpos,sem-ruido}/D2-wifi-v6-r{2,3}` do XRCE na OVH; `D2-wifi-v6.1-r{2,3}` do Zenoh na Vultr); atalhos `D2-wifi-v6f-r{2,3}` montados como o `D2-wifi-v6f` da §17.
O RTT da r3 foi medido com `rtt_rodada.sh` (TZ_H=3, mesmos IPs da v6 e da v6.1). O da r2 não existe: o `.v.pcap` derivado foi apagado entre as rodadas, como a §21 previa.

**Rede (`verify_v6.py` congelado, md5 `f057e4a8…`; relatórios em `/root/analise/v6-abertura/pos/replicas/verify/`):**

| Captura | Passaram | Limites | REPROVOU | Reprovações |
|---|---|---|---|---|
| XRCE r1 (§ qualidade) | 16 de 18 | 1 | 1 | contagem do DiscoveryFlood 0,881× (LP1) |
| XRCE r2 (sem RTT) | 16 de 17 | 0 | 0 | |
| XRCE r3 (com RTT) | 17 de 18 | 1 (L3) | 0 | |
| Zenoh r1 (§15) | 24 de 36 | 8 | 4 | DF (LP2), RTT DoS-Heavy p50 e p10 (LP5), p10 do `src2dst_min_piat_ms` (LP6) |
| Zenoh r2 (sem RTT) | 20 de 27 | 4 | 2 | DF 0,797× (LP2), p10 do `src2dst_min_piat_ms` 1,00 ms (LP6) |
| Zenoh r3 (com RTT) | 24 de 36 | 8 | 4 | as mesmas da r1: DF 0,792×, RTT p50 2,08 e p10 1,51 ms, p10 1,00 ms |

No XRCE, a contagem do DiscoveryFlood passa nas duas réplicas (0,907× e 0,966×), então a reprovação da r1 cabe na variação entre rodadas. No Zenoh, LP2, LP5 e LP6 se repetem nas três capturas e não há reprovação nova.

**Classificação:** `run-rep.sh` (Linode, 11:54–12:54 UTC) treinou as réplicas com o `poder.py` da trilha poder-do-teste (md5 `7ca90b18…`; `transfer_xai.py` `a8389a94…`), 5 sementes, as mesmas configurações da §17, teste no D1-r2 inteiro. O piso e a r1 vêm dos treinos já gravados pela trilha (RUN_FIM 15/12 09:35); o pareamento usa as mesmas janelas do D1-r2.
`veredito_rep.py` aplica o §25 como escrito: bootstrap pareado estratificado por classe da janela, 2.000 reamostragens (500 como conferência, que muda só dois casos de fronteira fora da tabela abaixo), margens 0,005/0,01/0,02 e IC de 90 % e 95 %, placebo D1-v6 semente s × semente 20261123.
Fontes em `research/v6-pos/replicas/`; saídas em `/root/analise/v6-abertura/pos/replicas/out-boot{2000,500}/`.

Veredito principal (margem 0,01, IC 95 %), por captura:

| Caso → D1-r2 | r1 | r2 | r3 | D3 (referência) |
|---|---|---|---|---|
| Zenoh XGBoost, 7 classes | NI em 1 de 5 (Δ −0,003) | inferior (Δ −0,028) | inferior (Δ −0,023) | NI em 1 de 5 |
| Zenoh XGBoost, sem MitM | não inferior | inferior (Δ −0,029) | inferior (Δ −0,023) | NI em 3 de 5 |
| Zenoh RF, 7 classes | inferior (Δ −0,030) | inferior (Δ −0,036) | inconclusivo (Δ −0,010) | inconclusivo |
| Zenoh RF, sem MitM | inferior | inferior | não inferior | não inferior |
| XRCE contexto, XGBoost | não inferior | não inferior | inconclusivo (Δ −0,009) | inferior (Δ −0,034) |
| XRCE contexto, RF | não inferior | não inferior | NI em 2 de 5 | NI em 1 de 5 |
| XRCE por fluxo (referência) | inferior | inferior | inferior | inferior |

Δ = média das 5 sementes; NI = não inferior.
Na grade de sensibilidade, os casos inferiores do Zenoh XGBoost r2 continuam inferiores em todas as combinações; os da r3 só deixam de ser inferiores com margem 0,02, e aí ficam inconclusivos.
O XRCE contexto XGBoost r3 passa a "não inferior" com margem 0,02. A tabela completa está em `veredito.csv`.
Placebo: Zenoh XGBoost 7 classes passa em 2 de 4; Zenoh RF 7 classes, em 1 de 4; XRCE contexto passa em 4 de 4 nos dois modelos. Pela regra do §25, nos casos do Zenoh com 7 classes o critério é mais rígido que o ruído de semente e o veredito não separa emulação de ruído de treino. Nos casos sem MitM, o placebo do Zenoh passa em 4 de 4.

**Como o §25 pede para dizer:** com XGBoost e 7 classes, o Zenoh emulado passa em 0 das 3 capturas do D2; sem o MitM, em 1 de 3 (a r1). O XRCE com contexto passa em 2 de 3 com XGBoost e fica inconclusivo na r3.

### 26.3 De onde vem a queda do Zenoh nas réplicas (diag21)

Nas réplicas, todo RoguePublisher do D1-r2 é reconhecido (121 de 121 em toda semente e modelo). A queda vem de fluxos Benign do D1-r2 previstos como RoguePublisher: 44 a 63 (r2 XGBoost), 48 a 54 (r2 RF), 34 a 45 (r3 XGBoost); a r3 RF erra 0 a 6. É o mesmo modo de erro do RF da r1 (44 a 48, seção 22.1). O XGBoost da r1 não erra nenhum.

`diag21_benign_rp.py` retreinou na semente 20261123 sete células (piso XGB; r1, r2 e r3 com XGB e RF), com os mesmos parâmetros do `poder.py`. Os sete macros repetem os gravados com diferença 0. Saídas em `/root/analise/v6-abertura/pos/replicas/diag21/` (`linhas.csv`, `grupos.csv`, `importancia.json`).

- **Quais fluxos:** 50 Benign do D1-r2 caem em RoguePublisher em pelo menos um modelo; 44 em três ou mais, e os 37 marcados por exatamente quatro modelos são todos pela mesma combinação (r1 RF, r2 XGB, r2 RF, r3 XGB). São todos TCP de um nó (.104: 27, .109: 14, .107: 9) para o broker na porta 7447, espalhados pelas 36 h.
- **Forma:** quase todos têm 34 pacotes em 1 a 260 ms: 17 de ida com dados (88 B) e 17 de volta de 54 B, sem FIN. Na maioria os 17 de volta são RST; seis dos 44 têm 0 RST e cinco têm 38 pacotes com 2 RST. A mesma porta de origem aparece em fluxos seguidos com menos de 2 min de intervalo.
  Leitura: o nó físico continua mandando dados por um socket que o broker já fechou, e o broker responde RST a cada segmento. Isso não foi verificado no pcap.
- **No treino:** com o critério "≥ 2 RST, ≤ 60 pacotes, sem FIN", o Benign de treino tem 47 fluxos desses no D1-v6 (75 no D1-r2 inteiro) e quase nenhum no emulado: r1 2, r2 0, r3 1, D3 4.
  Metade do RoguePublisher de treino é de fluxos curtos (42 de 84, em toda captura), e as features que mais pesam no XGBoost emulado são de tamanho de pacote, contagem de pacotes de volta e FIN/RST.
  Sem exemplos desses fluxos no Benign, o modelo emulado põe esses resíduos do lado do RoguePublisher.
- **O que está medido e o que não está:** medido, que os fluxos errados são esses resíduos com RST e que o Benign emulado quase não os tem. A ordem "r1 tem 2 exemplos e o XGB acerta; r2 tem 0 e os dois modelos erram; r3 tem 1 e só o XGB erra" é compatível com a explicação, mas com n = 0, 1 ou 2 não a prova. Por que o nó emulado (zenoh-pico em contêiner) quase não produz esses resíduos não foi medido.

**Pelo §25 ("fim garantido"):** os vereditos da 26.2 são o resultado. A falta dos resíduos com RST no Benign emulado fica registrada como limite da emulação do Zenoh; nada é recapturado nem reajustado para fazer um caso passar. Qualquer mudança na emulação por causa disso seria uma versão nova, avaliada sem cegueira contra o D1-r2.

## 27. v6.2 do Zenoh: fim de sessão do nó como no ESP32 e início da janela de DoS-Heavy (15/12, escrito antes do piloto; decisão do Douglas)

Decisão do Douglas em 15/12: recapturar como v6.2 (§23, §26.1) e corrigir na mesma recaptura a causa da seção 26.3, injetando no nó emulado o comportamento TCP do ESP32. A v6.2 é pós-abertura: o D1-r2 já foi aberto e o mecanismo abaixo foi visto num pcap do próprio D1-r2. A avaliação dela contra o D1-r2 não é cega e será declarada assim. Os vereditos da seção 26.2 (r1, r2, r3 da v6.1) continuam valendo como estão.

### 27.1 Mecanismo (pcap físico) e calibração (só D1-v6)

**No pcap** (`/root/analise/diag-0812/fis/run7z/`, run7 = D1-r2; dois episódios, três resíduos): no meio de uma sessão, o broker passa a responder RST, sem FIN, depois de falhas de 2 a 7 s no Wi-Fi do nó; há DHCP e ARP do nó no intervalo. O nó ignora os RST: manda o resto da fila (o broker responde RST a cada segmento) e retransmite a janela de 17 segmentos de 34 B em rajadas no backoff do RTO (+6 e +24 s num episódio; +32 e +98 s no outro). A sessão nova sai cerca de 3 s depois da última rajada. A pilha lwIP conta a janela de congestionamento em bytes, por isso a janela inteira de segmentos pequenos sai de uma vez; o Linux conta em segmentos e aborta no primeiro RST válido.

**No CSV do D1-v6** (`cal_lwip_rst.py`, saída `d2-emulation/wifi/v62/cal-lwip-rst-D1v6.json`, md5 `88c0c355…`):
- 182 sessões nó → broker em 36,9 h; o último registro tem RST do broker em 132, FIN do broker em 1, FIN do nó em 0 e RST do nó em 3.
- Todos os 135 resets caem a até 60 s de uma janela de DiscoveryFlood (cerca de um reset por nó por janela).
- RST do broker no registro que contém o reset: mediana 17 (p10 0, p90 35).
- 28,0 % dos episódios têm resíduo: 32 com um, 4 com dois, 1 com três. O primeiro sai 7,4 / 27,8 / 66,1 s depois do reset (p10/p50/p90); entre resíduos, 35 a 72 s; 17 ou 19 segmentos em 37 de 43 resíduos.
- Reconexão: 5,0 s de mediana depois do reset sem resíduo; 3,3 s depois do último resíduo.

**No emulado (v6.1, D2):** 96 a 110 sessões em 36 h (r3: 254, das quais 174 de um nó); quem encerra é o nó (FIN do nó 44 a 58, RST do nó 51 a 62, RST do broker 0 a 3); resíduos 0 a 2; `reassoc.log` = 0 em todas as fatias.

### 27.2 O que muda

- **Injetor** `d2-emulation/wifi/v62/lwip_rst.py` (md5 `6483be41…`), um por nó, no netns do nó (`nsenter -n`, Python do host). Ele descarta FIN e RST do nó para broker:7447 e guarda os últimos quadros de dados do nó. Quando o zenoh-pico desiste da sessão, ele bloqueia SYN novo, derruba a conexão no broker (`ss -K`, o broker manda RST) e reenvia k quadros guardados (k sorteado do aglomerado − 1; o broker responde RST a cada um). Com probabilidade 0,28 agenda as rajadas (número, tempos e tamanhos sorteados das listas do D1-v6) e depois libera o SYN no tempo sorteado. Semente = `SLICE_ID × 100 + nó`.
- **Gancho:** `topo_wifi.v62.patch` (md5 `8c69a751…`) sobre a sombra V61, só na sombra nova `/root/runs/v6/pilotos/V62/shadow`; liga com `NODE_LWIP_RST=1`. O repositório congelado e a sombra V61 não mudam.
- **Atacante:** `d2/attacker:v62b` (palpite 0 e primeiro bloco de 1 s, §23), por `ATTACKER_IMAGE`.
- **O que não muda:** nós, broker, meio, cronograma e todo o resto do `d2v61-zenoh.env`. O momento dos resets continua sendo o que a emulação já produz: o injetor só muda como a sessão termina, não quando.
- **Bancada (Vultr, dois netns, 15/12):** sem FIN do nó no fio; RST do broker 0,13 s depois de o cliente desistir; cada quadro reenviado volta como RST; SYN novo segurado pelo tempo sorteado.
- **Tráfego sintético:** os quadros reenviados são cópias de quadros que o próprio nó mandou na sessão; os RST são do kernel do broker. O artigo diz que o comportamento do lwIP foi reproduzido por injeção.

### 27.3 Piloto (critérios fixados antes de rodar)

Lote na Vultr pela sombra V62, fatias D2 Zenoh com Benign, 6 janelas de DiscoveryFlood e 3 de DoS-Heavy: `ctl62` (v6.1 + v62b, sem injetor) e `rst62a`/`rst62b` (com injetor, sementes diferentes). Medidas no CSV processado, comparadas com o D1-v6:

- **R1:** FIN do nó em 0 sessões; das sessões que terminam antes do fim da fatia, ≥ 0,90 com RST do broker no último registro (D1-v6: 132 de 135).
- **R2:** mediana de RST do broker no registro do reset em [12; 22] (D1-v6: 17).
- **R3:** fração de episódios com resíduo dentro do IC binomial de 95 % em torno de 0,28 para o n do piloto, e ≥ 80 % dos resíduos com 34 ou 38 pacotes.
- **R4:** Benign C1 = 0 % > 200 B, e C2 (pausa) não piora contra o `ctl62` (`analisa_piloto_v61.py`).
- **R5:** DoS-Heavy, ≥ 2 SYN-ACK nos 5 primeiros s ≤ o resto da janela (medida do §26.1).
- **Só registro:** episódios por janela de DiscoveryFlood contra ~3,1 do D1-v6; atraso de reconexão.

Teto: duas rodadas de piloto. Se não passar na segunda, registro e volto ao Douglas antes de recapturar.

**Nota sobre o script de análise (15/12, antes de o piloto terminar):** o `analisa_rst_v62.py` (md5 `b34b9d68…`) foi conferido nas referências antes de ler qualquer fatia do piloto. A primeira versão usava como denominador do R1 todas as sessões encerradas, e o próprio D1-v6 dava 0,737. O texto do R1 acima já diz "132 de 135", isto é, só as sessões cujo último registro tem FIN ou RST, e o script foi corrigido para seguir o texto. As 44 sessões restantes do D1-v6 param sem FIN e sem RST e sem RST do broker em nenhum registro. A v6.1 tem 42 sessões assim, então elas não fazem parte do mecanismo e ficam só relatadas (`silenciosas`). Com o script corrigido: D1-v6 0,978, D1-r2 0,975 e v6.1-r1 0,0 (45 sessões com FIN do nó). R2 dá 17 nos dois físicos. Na segunda parte do R3, o D1-r2 dá 0,737, abaixo dos 0,80 tirados do D1-v6 (0,86). O critério fica como está, e esse número entra junto com o resultado do piloto.

### 27.4 Recaptura e avaliação (se o piloto passar)

- **D2 Zenoh v6.2**, três capturas em fila na Vultr (`D2-wifi-v6.2`, `-r2`, `-r3`), mesmo `wifi_round.sh` pela sombra V62, com o `d2v61-zenoh.env` + `ATTACKER_IMAGE=d2/attacker:v62b` + `NODE_LWIP_RST=1`. RTT de cada rodada antes de apagar o `.v.pcap` dela (disco).
- **D3 não é capturado** (decisão do Douglas de 15/12: D3 só com liberação explícita). O XRCE não muda.
- **Avaliação:** `verify_v6.py` congelado, a mesma da §17 pelo `poder.py`, e o critério do §25 sem mudança (margem, IC, sementes, grade, placebo). Reporto as três capturas da v6.2 ao lado das três da v6.1, todas.

### 27.5 Piloto, rodada 1: resultado, defeito de medida e regras da rodada 2 (15/12 ~17:00 UTC, antes da rodada 2)

**Rodada 1** (`/root/runs/v6/pilotos/V62/R1`, 14:51 a 16:25 UTC). As três fatias foram aceitas, sem descartes e sem reinício. Os injetores subiram nos 6 nós e registraram 15 episódios. Em todos, o `ss -K` achou a conexão no broker.

| Critério (§27.3) | ctl62 | rst62a | rst62b |
|---|---|---|---|
| R1: FIN do nó / fração com RST do broker | 2 / 0,0 | 0 / 1,0 | 0 / 1,0 |
| R2: mediana do aglomerado em [12; 22] | sem episódios | 2,0 (reprova) | 11,5 (reprova) |
| R3: episódios com resíduo no IC / 34 ou 38 pacotes ≥ 0,80 | — | 4 em [0; 6] / 1,0 | 1 em [0; 4] / 0,0 (reprova) |
| R4: C1 > 200 B / C2 pausa e mediana | 0 % / 0 %, 173 ms | 0 % / 0 %, 171 ms | 0 % / 0 %, 171 ms |
| R5: ≥ 2 SYN-ACK nos 5 primeiros s / resto | 0,0000 / 0,0011 | 0,0000 / 0,0009 | 0,0000 / 0,0024 |

Pela regra da §27.3, a rodada 1 reprova no R2 e no R3. O R5 passa nas três fatias (o ctl62 também usa a `d2/attacker:v62b`), e as janelas de DoS-Heavy ficam entre 0,994× e 0,997× do D1-cal.

**Defeito de medida (vale para a calibração e para a análise).** O exportador parte as sessões longas a cada 120 s, e cada registro novo começa por quem mandou o primeiro pacote. Quando é o broker, o registro sai invertido (src = broker:7447). O filtro `dst_port == 7447` do `cal_lwip_rst.py` e do `analisa_rst_v62.py` descartava esses registros, e justamente o fim de muitas sessões estava neles. Achei o defeito procurando duas sessões que o log do injetor tinha e o CSV aparentemente não: os RST estavam no registro invertido. Os dois scripts agora põem todo registro na direção nó → broker antes de medir (`orienta`; `cal_lwip_rst.py` md5 `dbcbfdce…`, `analisa_rst_v62.py` md5 `541b7af6…`). Calibração corrigida (`cal-lwip-rst-D1v6.dir.json`, md5 `c380af26…`): 172 episódios em vez de 132, resíduo em 32,0 % em vez de 28,0 %, aglomerado p10/p50/p90 = 0 / 16,5 / 35. A forma das listas pouco mudou. Com a análise corrigida:

| | R1 (fração com RST do broker) | aglomerado mediano | episódios com resíduo | resíduos com 34 ou 38 pacotes |
|---|---|---|---|---|
| D1-v6 | 0,983 | 15,5 | 55 de 172 | 0,61 |
| D1-r2 | 0,977 | 17 | 63 de 209 | 0,59 |
| v6.1 r1 / r2 | 0,0 / 0,04 | — / 9 (n = 3) | 0 / 0 | — |

Os dois físicos reprovam no limiar de 0,80 da segunda parte do R3. Esse limiar saiu da medida com defeito.

**O aglomerado no CSV segue o sorteio.** O CSV mostra o sorteio do injetor + 1 (o RST do próprio `ss -K`): sorteio 0 vira 1 ou 2, 17 vira 18, 50 vira 51. Rajadas que saem dentro do tempo de ociosidade do fluxo entram no mesmo registro: 44 + 1 + 19 = 64, 16 + 1 + 19 = 36, 17 + 1 + 17 = 35 (o físico também tem 35 em 8 episódios). O R2 reprovou porque 8 dos 15 sorteios caíram em 0 a 4. No D1-v6, os valores 0, 1 e 2 somam 45 % dos episódios, e com 6 a 9 episódios por fatia a mediana cai abaixo de 12 com frequência. A faixa [12; 22] para a mediana de uma fatia foi mal escolhida.

**FIN do broker (só registro).** O zenohd emulado encerra com Close + FIN em 10 dos 15 episódios, e o injetor manda o RST 80 ms depois. O broker físico também faz isso: no pcap do D1-r2 (`192.168.0.104:54126`), o Pi manda FIN 10 s depois de parar de receber do nó, e os 17 RST só aparecem 11 s depois, quando o nó volta (DHCP) e reenvia a fila. Os CSVs contam FIN do broker em 3 sessões no D1-v6 e em 24 no D1-r2. Isso não vira critério.

**Episódios por janela de DiscoveryFlood (só registro):** 15 em 12 janelas-fatia (1,25 por janela, com 3 nós). O D1-v6 tem cerca de 4. O injetor não muda quando a sessão cai (§27.2), então a v6.2 vai ter menos resíduos que o físico, mas não zero.

**Rodada 2 (a última, pelo teto da §27.3).** Quatro fatias com injetor (`rst62c` a `rst62f`, SID 174 a 177), calibração corrigida (`LWIP_RST_CAL`), tudo o mais igual à rodada 1. Não repito o `ctl62`: o R4 compara com o da rodada 1. Os critérios são avaliados agrupando as quatro fatias (`avalia_r2_v62.py`, md5 `6c61a8b6…`), com o D1-v6 medido pelo script corrigido (`aglo-D1v6.json`, md5 `487390ec…`):

- **R1:** sem mudança.
- **R2:** Mann-Whitney bilateral entre os aglomerados agrupados e os 172 do D1-v6, p ≥ 0,05. A faixa da mediana sai. A conferência mecânica (aglomerado = sorteio + 0 a 2, ou sorteio + 1 + rajada imediata) fica só registrada, porque a regra não cobre rajadas que caem no mesmo registro mais tarde, nem RST de segmentos em voo.
- **R3:** episódios com resíduo dentro do IC binomial de 95 % em torno de 0,32, e ≥ 0,50 dos resíduos com 34 ou 38 pacotes (D1-v6 0,61, D1-r2 0,59).
- **R4 e R5:** sem mudança.

Esses critérios foram escritos depois de ver a rodada 1. Aplicados a ela (agrupada), dariam R1, R2 (p = 0,39) e R3 (5 em [2; 8], 0,80) aprovados. Por isso só valem numa rodada nova. Se a rodada 2 reprovar, registro e volto ao Douglas sem recapturar.

### 27.6 Piloto, rodada 2: resultado (15/12 ~18:15 UTC)

**Rodada 2** (`/root/runs/v6/pilotos/V62/R2`, 16:35 a 18:10 UTC). As quatro fatias foram aceitas, sem descartes e sem reinício (2,48 milhões de pacotes cada, nós 3/3, rótulos 10/10). Os injetores registraram 25 episódios em 24 janelas de DiscoveryFlood, e o `ss -K` achou a conexão em todos. O `avalia_r2_v62.py` casou os 25 episódios do log com os do CSV.

| Critério (§27.5, quatro fatias agrupadas) | Resultado | Regra | |
|---|---|---|---|
| R1: FIN do nó / fração com RST do broker | 0 / 1,0 | 0 e ≥ 0,90 | passa |
| R2: Mann-Whitney contra os 172 do D1-v6 | p = 0,11 (KS p = 0,22); mediana 17 contra 15,5 | p ≥ 0,05 | passa |
| R2, conferência mecânica (só registro) | 24 de 25 | — | — |
| R3: episódios com resíduo / resíduos com 34 ou 38 pacotes | 7 em [4; 13] / 0,78 (7 de 9) | IC em torno de 0,32 / ≥ 0,50 | passa |
| R5: ≥ 2 SYN-ACK nos 5 primeiros s / resto | 0,0000 nas 12 janelas / 0 a 0,0038 | primeiro ≤ resto | passa |

As janelas de DoS-Heavy ficam entre 0,995× e 0,997× do D1-cal.

| R4 por fatia | rst62c | rst62d | rst62e | rst62f |
|---|---|---|---|---|
| Fluxos Benign | 126 | 121 | 119 | 120 |
| C1: segmento > 200 B | 0 % | 0 % | 0 % | 0 % |
| C2: pausa 250–500 ms / mediana de volta | 0,8 % / 174 ms | 0 % / 171 ms | 0 % / 172 ms | 0 % / 172 ms |

**Leitura do R4.** A regra diz que a C2 "não piora contra o ctl62" (0 %, 173 ms) e não fixa tolerância. A pausa da `rst62c` é um fluxo só: um registro do meio da sessão do nó .104 (17:08:12 a 17:10:12 UTC) com maior intervalo de 260 ms na volta e 262 ms na ida, 10 ms acima do limite de 250 ms. Ele cai no mesmo segundo de episódios do injetor em outros dois nós (17:08:15 e 17:08:17), então a disputa do meio Wi-Fi com a reconexão deles é a causa provável. Agrupando as quatro fatias, a pausa fica em 1 de 486 fluxos (0,2 %). A mesma configuração sem injetor deu 1,2 % no lote 2 da v6.1 (`eor-sb6144-b`, §11) e 0,4 % na rodada v6.1 (§14), e a mediana de volta não mudou (171 a 174 ms contra 173). Conto o R4 como aprovado: a diferença é de um fluxo e está dentro da variação da configuração sem injetor. Uma leitura literal, em que qualquer valor acima de 0 % reprova, reprovaria a rodada por esse fluxo. Registro as duas leituras.

**C3 (só registro, não é critério da §27).** A `rst62d` (0,83 caudas por longo) e a `rst62f` (148 pacotes de cauda) saem da faixa da C3. O `ctl62` da rodada 1, sem injetor, também saiu (112 pacotes). Os resíduos do injetor saem com a mesma porta do nó, e o `analisa_piloto_v61.py` pode contá-los como cauda. Não investiguei mais.

**Episódios por janela de DiscoveryFlood:** 1,04 (25 em 24). O físico tem cerca de 4 (§27.5).

**Resultado: o piloto passa** (R1 a R5, com a leitura do R4 acima). Segue a recaptura da §27.4.

### 27.7 Recaptura v6.2: o que roda (15/12 18:16 UTC)

- **Semente por captura.** O `lwip_rst.py` (md5 `65b5038d…`, no repositório e na sombra V62) soma `LWIP_RST_SEED_OFF` à semente de cada nó, para as três capturas não repetirem os mesmos sorteios: 0 na `D2-wifi-v6.2`, 10000 na `-r2`, 20000 na `-r3`. Fora isso, o injetor é o do piloto (`6483be41…`).
- **Cenários** (`gera_cenarios_v62.sh`, md5 `148581c4…`): cópias do `v61/d2v61-zenoh.env` (md5 `115f3619…`) com o `DATASET_NAME` trocado e quatro linhas no fim (`ATTACKER_IMAGE=d2/attacker:v62b`, `NODE_LWIP_RST=1`, `LWIP_RST_CAL` com a calibração corrigida `c380af26…`, `LWIP_RST_SEED_OFF`). md5: `d2v62-zenoh.env` `0329d804…`, `-r2` `6a087ac8…`, `-r3` `2a92c6b4…`.
- **Fila** (`fila_v62_zenoh.sh`, md5 `fc646a08…`; log `/root/runs/v6/fila-v62-zenoh.log`): as três capturas uma depois da outra, pelo `wifi_round.sh` congelado na sombra V62 (topo `2eea7193…` com o gancho do injetor), 6 fatias em paralelo. Depois de cada captura roda o RTT nos `.v.pcap` e só então os apaga (§21). Antes de cada captura a fila confere o disco e para, com registro no log, se houver menos de 25 GB livres. Bases: `/root/runs/v6/d2-zenoh-v62{,-r2,-r3}`. Imagens: nó `9afb09f7…`, atacante `8f8d3458…`.
- **Disco.** Para caber as três (cerca de 22 GB cada), apaguei na Vultr só derivados e duplicatas (lista em `/root/runs/v6/limpeza-1512.log`): os `.v.pcap` com RTT já medido ou com o pcap cru ao lado, os pcaps do piloto de DoS-Heavy já medidos e cópias de datasets que estão na Linode e no disco local. A fila começou com 75 GB livres.
- **Avaliação** sem mudança (§27.4): `verify_v6.py` congelado, `poder.py` e o critério do §25, com as três capturas da v6.2 ao lado das três da v6.1.

### 27.8 Recaptura v6.2: resultado das três capturas (16/12 ~21:00 UTC)

**Capturas** (fila na Vultr, `/root/runs/v6/fila-v62-zenoh.log`): `D2-wifi-v6.2` rc=0 às 01:46, `-r2` rc=0 às 09:26, `-r3` rc=0 às 17:05 UTC de 16/12. O RTT foi medido nas três antes de os `.v.pcap` serem apagados. A avaliação rodou sozinha na Linode (`/root/analise/v6-abertura/pos/v62a/run-v62a.sh`, fim às 17:24 UTC): cópia dos datasets com md5 conferido, `verify_v6.py` sem RTT, `poder.py` nas 5 sementes, veredito do §25 (2.000 e 500 reamostragens) e contagem Benign → RoguePublisher. Saídas em `pos/v62a/out{,-r2,-r3}-boot{2000,500}/` e `pos/v62a/logs/`.

**Veredito do §25 no Zenoh** (margem 0,01, IC 95 %, 5 sementes; piso `D1-v6 → D1-r2` = 0,8582 no XGBoost; macro-F1 médio nas 5 sementes):

| Medida | Modelo | v6.2 c1 | v6.2 r2 | v6.2 r3 | v6.1 c1 / r2 / r3 | placebo D1-v6 |
|---|---|---|---|---|---|---|
| 7 classes | XGBoost | 0,8553, NI em 1 de 5 | 0,8510, NI em 1 de 5 | 0,8551, NI em 1 de 5 | NI em 1 de 5 / inferior / inferior | NI em 2 de 4 |
| 7 classes | RF | 0,8534, inconclusivo | 0,8539, inconclusivo | 0,8542, inconclusivo | inferior / inferior / inconclusivo | NI em 1 de 4 |
| sem MitM | XGBoost | 0,9979, não inferior | 0,9928, não inferior | 0,9976, não inferior | não inferior / inferior / inferior | não inferior |
| sem MitM | RF | 0,9957, não inferior | 0,9963, não inferior | 0,9966, não inferior | inferior / inferior / não inferior | não inferior |

NI = não inferior. A grade de sensibilidade está em `logs/veredito-r3-2000.txt`. Dentro dela, a r2 da v6.2 passa a "inconclusivo" com margem 0,005 nas duas medidas do XGBoost, e o RF com 7 classes passa a "inferior" com margem 0,005 na c1 e na r2 (na r3, só com IC de 90 %) e a "não inferior em 2 de 5" com 0,02 nas três capturas.

**Erro Benign → RoguePublisher no D1-r2.** É zero em todas as sementes, nos dois modelos e nas três capturas da v6.2. Na v6.1 esse erro ia de 34 a 63 janelas no XGBoost da r2 e da r3 e de 44 a 54 no RF da rodada 1 e da r2 (§26). O RoguePublisher continua recuperado inteiro (121 de 121). Resíduos de RST no Benign (≥ 2 RST, ≤ 60 pacotes, sem FIN): 14, 21 e 19 nas três capturas da v6.2, contra 61 no D1-v6, 75 no D1-r2 e 0 a 2 na v6.1.

**`verify_v6.py` sem RTT.** c1 21 de 27, r2 22 de 27, r3 21 de 27. Nas três aparecem as mesmas duas reprovações da v6.1: contagem de DiscoveryFlood (0,758×, 0,763× e 0,742× da referência) e p10 de `src2dst_min_piat_ms` no DoS-Heavy (1,00 ms; faixa [1,50; 2,50]). Os limites L6 de `src2dst_min_piat_ms` são o p50 do DoS-Heavy nas três (2,00 ms), o p90 do DoS-Heavy na c1 (8,00 ms) e na r3 (7,00 ms), e o p90 do DoS-Light (2,00 ms). Nenhuma reprovação é nova. A verificação com RTT ainda não rodou.

**Leitura pelo §25.** Sem MitM, a v6.2 é não inferior nas três capturas e nos dois modelos. Com 7 classes, nenhuma captura passa nas 5 sementes no XGBoost (1 de 5 em cada) e o RF fica inconclusivo nas três. O placebo físico contra físico também não passa nas 5 sementes com 7 classes (2 de 4 no XGBoost, 1 de 4 no RF). Pela regra do placebo do §25, nesse caso o critério não separa a emulação do ruído de semente. A queda das réplicas da v6.1 (−0,023 a −0,028 no XGBoost) não se repete na v6.2 (−0,003 a −0,007).

## 28. Capturas extras da v6.2: r4 e r5 (16/12 ~21:00 UTC, escrito antes de lançar; pedido do Douglas)

**Situação.** Este pedido veio depois de vistos os resultados das três capturas da v6.2 (§27.8). Por isso as duas capturas extras não entram no resultado principal nem o alteram. O veredito do §25 continua sendo o das três capturas pré-declaradas (c1, r2, r3). As capturas r4 e r5 serão relatadas à parte, como extensão de robustez, seja qual for o resultado. Nenhuma captura será descartada ou trocada por outra.

**O que roda.** São duas capturas a mais com a configuração da v6.2 sem nenhuma mudança: mesma sombra V62, mesmo `wifi_round.sh`, mesmo injetor e mesma calibração, atacante `v62b` e imagens iguais. Só muda a semente do injetor, com `LWIP_RST_SEED_OFF` 30000 na r4 e 40000 na r5, como na §27.7. Os cenários `d2v62-zenoh-r4.env` e `-r5.env` saem do mesmo `gera_cenarios_v62.sh`. A fila é a mesma, chamada com as duas capturas, e mantém a trava de 25 GB e o RTT antes de apagar os `.v.pcap`. Bases: `/root/runs/v6/d2-zenoh-v62-r{4,5}`.

**Avaliação.** Igual à §27.8: `verify_v6.py`, `poder.py` nas 5 sementes, veredito do §25 com a mesma grade e o mesmo placebo, e contagem Benign → RoguePublisher. O artigo dirá "em k de 3 capturas pré-declaradas" e, separadamente, "em j de 2 capturas extras".

**Fim.** Depois da r5 não há outra captura do Zenoh. O D3 continua sem captura até o Douglas liberar.

**Disco.** Para caber as duas capturas, apaguei na Vultr os CSVs derivados das três capturas da v6.1, que a v6.2 substituiu (lista em `/root/runs/v6/limpeza-1612.log`, 153 arquivos, cerca de 46 GB): `dataset-zenoh-emu.csv`, `orig-zenoh*.csv` e `zenoh.v{,.pad}.flows.csv`. Todos se regeneram a partir do `.v.pad.pcap` e dos rótulos pelo `reextract_split.sh`. Pcaps, rótulos e logs ficaram, e os datasets finais da v6.1 estão na Linode. A Vultr ficou com 53 GB livres.
