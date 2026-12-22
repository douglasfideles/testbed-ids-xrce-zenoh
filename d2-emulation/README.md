# D2 — Emulação (espelho do testbed físico em Docker)

Camada **D2** do fluxo da dissertação (D1 real → **D2 emulado** → D3 escala). Reproduz
o testbed físico (D1) em **containers Docker** numa topologia estrela (rede bridge
`10.0.0.0/24`), gerando um pcap e um **dataset rotulado comparável par-a-par** com o
dataset real, com a **mesma ferramenta de extração** (nfstream) e a **mesma rotulagem**
(assinatura-primeiro) do D1.

Abordagem "IoT-Zoo" (emulação em container), porém **só com Docker** — sem Containernet
e **sem `sudo`** (basta o usuário no grupo `docker`). A topologia estrela do IoT-Zoo é
reproduzida por uma rede bridge do Docker (todos no mesmo L2 → ARP/MitM, floods e
multicast de descoberta funcionam e são capturados).

## Fidelidade com o D1 (o que é espelhado 1:1)

- **Payload**: `<IIQff>` = `{node_id, seq, timestamp_us, temperature, humidity}` (24 B),
  idêntico ao firmware dos dois protocolos.
- **Dados**: trace real Edge-IIoTset `firmware/traces_edge-iiotset/nodeN.csv` (temp+umid),
  janela por `node_id`, ciclando por `seq`.
- **Cadência**: base 100 ms ± jitter 40 ms por **xorshift semeado por `node_id`**
  (`node_id*2654435761`) — mesmo algoritmo/semente do firmware.
- **Protocolo (mesmas bibliotecas e versões do D1; revisado em 04/11/2026)**:
  - Zenoh: nó em C com **zenoh-pico 1.10.1** (`images/node_zenohpico/mirror_zenoh.c`,
    `config.h` idêntico ao do firmware) → router `eclipse/zenoh:1.10.1`, keyexpr
    `testbed/telemetry`, TCP 7447. **Sink** (`services/zenoh_sink.py`) assinando a keyexpr
    no namespace de rede do broker: sem subscriber o Zenoh 1.x não envia os `put`.
  - XRCE-DDS: **Micro-XRCE-DDS-Client v3.0.2** (MTU 1024), streams **best-effort**,
    mesmas 7 entidades do firmware (inclui `rt/command` + datareader), ping ao Agent a
    cada 3 s, amostra de 32 B (`TELEMETRY_MAX_CDR_SIZE`) → **Agent v3.0.2**, UDP 8888.
- **Topologia/IPs** (espelho dos octetos do D1, em `10.0.0.x`):
  broker `.101`, atacante `.102`; XRCE nós `.103/.106/.105` (node_id 1/2/3),
  Zenoh nós `.107/.108/.109` (1/2/3).
- **Campanha de ataques** (rodada fiel, span 36 h): **o cronograma que o D1 executou**
  (`configs/campanha-<proto>-3d.yaml`) deslocado para o T0 do D2 — ordem, tempos relativos
  e durações idênticos; só os IPs mudam. (A rodada de 01–03/11 foi regerada pelo gerador,
  que tinha desempate por `hash()` não determinístico: a ordem das janelas difere da do D1.)
  Mesmas 8 classes (Recon, Scan, MitM, Fuzzing, DiscoveryFlood, DoS-Light,
  DoS-Heavy, RoguePublisher) + Benign (complemento).

## Pré-requisitos

- Docker (usuário no grupo `docker`). Nada de `sudo`/Containernet.
- Rodar a partir desta pasta.

## Uso

```bash
# 1) construir as imagens (uma vez)
./build_images.sh

# 2a) VALIDAÇÃO rápida (comprimida): todas as classes em sequência, ~0,3 min cada
PILOT=1 PILOT_MIN=0.3 ./d2_run.sh xrce  "$(date '+%Y-%m-%d %H:%M:%S')" 1
PILOT=1 PILOT_MIN=0.3 ./d2_run.sh zenoh "$(date '+%Y-%m-%d %H:%M:%S')" 1

# 2b) FIDELIDADE TOTAL (espelho do D1): 36 h por protocolo, EM PARALELO.
#     O D1 rodou SEQUENCIAL (XRCE 36 h, depois Zenoh 36 h) = 36 h de dados por
#     protocolo (279 janelas cada). Aqui rodamos as 2 stacks isoladas ao mesmo
#     tempo => mesma fidelidade em ~36 h de relógio. As vars PFX (prefixo dos
#     containers), NET (rede bridge) e IPB (base dos IPs) separam as stacks.
T0=$(date -u -d '+2 min' '+%Y-%m-%d %H:%M:%S'); echo "$T0" > .t0_36h
PFX=d2x NET=d2net-xrce  IPB=10.0.0 nohup ./d2_run.sh xrce  "$T0" 36 > xrce.run.log  2>&1 &
PFX=d2z NET=d2net-zenoh IPB=10.0.1 nohup ./d2_run.sh zenoh "$T0" 36 > zenoh.run.log 2>&1 &
```

Saídas:

- `capture/<proto>.pcap` — captura bruta (pacote inteiro).
- `labels/labels-<proto>-emu.csv` — rótulos emitidos pelo orquestrador (hora do run).
- `data/dataset-<proto>-emu.csv` — **dataset final rotulado** (features nfstream +
  `Protocol`/`Attack_Type`/`Label`), comparável com `../d1-physical/final/<proto>/dataset-<proto>.csv` do D1
  (XRCE = run4, Zenoh = run3). Comparação feita: [`COMPARACAO-D1-D2.md`](COMPARACAO-D1-D2.md).

## Modo acelerado (`TIME_SCALE=k`)

Pergunta do orientador: a emulação gera em pouco tempo de relógio o mesmo tráfego que o
D1 leva 36 h para gerar, com os **timestamps do dataset iguais** (tempo virtual)? E esse
tráfego continua compatível com o real?

```bash
# campanha completa de 36 h virtuais em ~1 h de relógio (k=36)
TIME_SCALE=36 PFX=d2x NET=d2net-xrce IPB=10.0.0 ./d2_run.sh xrce "$(date -u '+%F %T')" 36
# piloto só benigno: k=10 por 1 min ≈ k=1 por 10 min
TIME_SCALE=10 ./benign_test.sh xrce 1 capture/benign/k10
```

| camada | o que escala por k |
|---|---|
| nós (`mirror_xrce.c`, `mirror_zenoh.c`) | relógio VIRTUAL: período 100 ± 40 ms, ping de 3 s/timeout 200 ms (XRCE), retry de sessão; `timestamp_us` = uptime virtual |
| router Zenoh | `--cfg transport/link/tx/lease:10000/k` (o zenoh-pico usa `min(lease do router, Z_TRANSPORT_LEASE)`, então o keepalive escala dos dois lados) |
| campanha (`gen_campaign_emu.sh`) | início e duração das janelas ÷ k; grava `time_scale`, `t0_real`, `t0_virtual`, `tz_*` no YAML |
| orquestrador | taxa do hping3, do rogue publisher e do fuzzing × k; rótulos com ms |
| processamento (`process_emu.sh`) | `processing/rescale_time.py`: pcap e rótulos → `t_v = T0v + (t − T0r)·k` antes do nfstream |

Na rodada fiel (span 36), `T0v` = T0 do D1. O dataset do D2 sai **na linha do tempo do D1**,
inclusive com k = 1, quando a reescala é só um deslocamento.

**O que NÃO escala (é parte do que se mede):** pilha TCP/IP do kernel (RTT, ACK atrasado,
RTO), ARP, anúncios SPDP do Fast-DDS no Agent, `nmap` (ritmo dado pelo RTT), `arpspoof`
(intervalo fixo de 2 s), discovery flood (já é taxa máxima), tempo de arranque das
ferramentas. Limite prático: janelas ≥ 1 s reais (`max(dur, 1)` no orquestrador e nos
rogue), ou seja k ≤ 120. Taxa de DoS-Heavy = 2000·k pps.

## Scripts

| script | o quê |
|---|---|
| `compare_pilot.py`  | métricas por nó (msg/s, pkt/msg, IAT, keepalive/ACK por min) p/ comparar pilotos e D1 |
| `benign_test.sh`    | piloto SÓ benigno (sem atacante) de N minutos, p/ conferir msgs/s por nó contra o D1 |
| `build_images.sh`   | constrói as imagens (`d2/node_zenohpico`, `d2/node_zenoh` (sink), `d2/node_xrce`, `d2/broker_xrce`, `d2/attacker`, `d2/processing`) + pull `eclipse/zenoh:1.10.1` |
| `gen_campaign_emu.sh` | gera a campanha (reusa `configs/gen_campaign_3d.py`; só troca IPs → `10.0.0.x`) |
| `run_campaign.sh`   | sobe broker + 3 nós + captura + atacante; roda a campanha; derruba os containers |
| `process_emu.sh`    | pcap → fluxos (nfstream) → dataset rotulado (reusa `processing/` do D1) |
| `d2_run.sh`         | ponta-a-ponta (`run_campaign` + `process_emu`) para um protocolo |

## Captura

`tcpdump` roda num container `--net=host --privileged` na interface do bridge
(`br-<id>` da rede `d2net`), que enxerga todo o tráfego inter-container —
dá acesso raw sem `sudo` no host.

## Notas / limitações (iguais ao D1, documentar na dissertação)

- Recon (`nmap -sn`) e MitM (arpspoof) são L2/ARP → poucos fluxos IP (nfstream é
  L3/L4); o sinal dessas classes está sobretudo no pcap bruto.
- `data/`, `capture/`, `labels/`, `campaigns/` são `.gitignore` (dados → Kaggle,
  como no D1).
