# Runbook — D2-wifi: emulação com Wi-Fi 802.11 real (Mininet-WiFi + hwsim) na VPS

> Objetivo: regerar o D2 com uma rede **sem fio de verdade** (perda, airtime, contenção),
> DHCP e paridade de tamanho de pacote, para que a comparação D1×D2 deixe de ser contaminada
> pela "rede perfeita" do Docker bridge. Decidido na reunião de 30/11/2026.
>
> **Quem roda:** você (Douglas), na VPS. Eu (Claude) escrevo os scripts e este passo-a-passo.
> **Como avançamos:** cada seção termina com um **CHECK**. Cole a saída do CHECK de volta pra
> mim antes de ir à próxima seção — eu só libero o próximo passo com o resultado em mãos.
>
> Scripts referenciados: `d2-emulation/wifi/{sanity_wifi.py,topo_wifi.py,run_wifi.sh}`.

---

## 0. Pré-requisitos da VPS

- Linux (idealmente Ubuntu 22.04 LTS) com **kernel genérico** (não um kernel "cloud" mínimo).
- root/sudo; ≥ 6 vCPU, ≥ 12 GB RAM, ≥ 80 GB livres em disco.
- Saída para a internet (para clonar Mininet-WiFi/Containernet e baixar imagens).

```bash
# identificação rápida
uname -a; nproc; free -g | head -2; df -h / | tail -1; cat /etc/os-release | head -2
```

**CHECK 0:** cole a saída acima.

---

## 1. GATE hwsim — sem isto, o resto não roda

O Wi-Fi emulado depende do módulo de kernel `mac80211_hwsim`. O kernel WSL2 da máquina local
NÃO tem; por isso vamos pra VPS. Aqui confirmamos que a VPS tem.

```bash
# 1.1 o módulo existe?
modinfo mac80211_hwsim 2>&1 | head -3

# 1.2 se "ERROR: Module ... not found", instalar os módulos extras do kernel atual:
sudo apt-get update
sudo apt-get install -y "linux-modules-extra-$(uname -r)" || true
modinfo mac80211_hwsim 2>&1 | head -3

# 1.3 carregar 8 rádios virtuais e conferir
sudo modprobe mac80211_hwsim radios=8
iw dev | grep -c Interface
rmmod mac80211_hwsim   # descarrega; o Mininet-WiFi recarrega sozinho com o nº certo
```

Se `modinfo` seguir falhando mesmo após o `linux-modules-extra`, o kernel do provedor não traz
o módulo. Caminhos: (a) instalar/trocar para o kernel genérico
(`sudo apt-get install linux-generic` e reiniciar no genérico); (b) se não der, a VPS não serve
para 802.11 real e caímos no **fallback netem/tbf** (me avise — é outro script, sem hwsim).

**CHECK 1:** saída de 1.1 e 1.3 (quero ver `filename:` do módulo e o número de interfaces).

---

## 2. Instalar Docker + Mininet-WiFi + Containernet + wmediumd

```bash
# 2.1 Docker Engine (script oficial)
curl -fsSL https://get.docker.com | sudo sh
sudo usermod -aG docker "$USER"   # relogar a sessão depois
docker run --rm hello-world       # sanidade

# 2.2 Mininet-WiFi (traz wmediumd, hostapd, iw, wpa_supplicant)
cd ~/
git clone https://github.com/intrig-unicamp/mininet-wifi
cd mininet-wifi
sudo util/install.sh -Wlnfv       # -W wireless, -l mininet-wifi core, -n mininet deps, -f openflow, -v

# 2.3 Containernet (fork do Ramon Fontes, com DockerSta p/ estação Docker)
cd ~/
git clone https://github.com/ramonfontes/containernet
cd containernet
sudo util/install.sh -W           # instala o fork com suporte wifi+docker
# se o -W não existir nesta versão do fork, use a instalação python:
# sudo pip3 install .
python3 -c "from containernet.net import Containernet; from containernet.node import DockerSta; print('containernet+wifi OK')"
```

**CHECK 2:** saída do `hello-world`, do `print('containernet+wifi OK')`, e
`dpkg -l | grep -E 'wmediumd|hostapd' || which wmediumd hostapd`.

---

## 3. Levar o código e as imagens do D2 para a VPS

Da máquina local (WSL), envie o repo e os ativos. Duas opções — escolha uma.

**Opção A — git/rsync + build na VPS (recomendado; ~10 min de build):**
```bash
# NA VPS: clonar/puxar o repo testbed (ou rsync da pasta local)
# depois, construir as imagens d2/* na VPS:
cd <repo>/d2-emulation
./build_images.sh            # recompila zenoh-pico 1.10.1 e XRCE Client 3.0.2 (iguais ao D1)
docker images 'd2/*'
```

**Opção B — exportar imagens da máquina local e importar na VPS:**
```bash
# LOCAL (WSL):
docker save d2/node_zenohpico d2/node_zenoh d2/node_xrce d2/broker_xrce d2/attacker \
            d2/processing eclipse/zenoh:1.10.1 | gzip > d2-images.tar.gz
# copie d2-images.tar.gz + a pasta d2-emulation/ + firmware/traces_edge-iiotset/ + configs/frozen/ + processing/
# VPS:
gunzip -c d2-images.tar.gz | docker load
```

Ativos obrigatórios na VPS (caminhos relativos à raiz do repo):
`d2-emulation/`, `firmware/traces_edge-iiotset/` (node1..4.csv), `configs/frozen/`,
`processing/`, `services/zenoh_sink.py`.

**CHECK 3:** `docker images 'd2/*'` e `ls firmware/traces_edge-iiotset configs/frozen`.

---

## 4. Sanidade do Wi-Fi emulado (ANTES do port completo)

Há um relato antigo de estações Docker não associarem ao AP no Containernet. Validamos isso
num exemplo mínimo, em etapas, com `wifi/sanity_wifi.py`:

```bash
cd <repo>/d2-emulation/wifi
# etapa 1: AP + 2 estações NATIVAS, associação + ping (prova hwsim/mn-wifi)
sudo python3 sanity_wifi.py --stage native
# etapa 2: AP + 2 estações DOCKER (DockerSta), associação + ping (prova Containernet+wifi)
sudo python3 sanity_wifi.py --stage docker --image d2/node_zenohpico
# etapa 3: + wmediumd error_prob + posições (prova o meio com perda)
sudo python3 sanity_wifi.py --stage medium --image d2/node_zenohpico
# etapa 4: + volume montado + variável de ambiente + processo exec dentro da estação
sudo python3 sanity_wifi.py --stage exec --image d2/node_zenohpico
```

Cada etapa imprime `PASS`/`FAIL` e detalhes. A etapa que falhar define o que ajustar antes do
port (ex.: se `docker` falhar a associação, caímos no plano B de estações nativas; me avise).

**CHECK 4:** a linha `PASS`/`FAIL` de cada etapa e, se houver `FAIL`, as ~20 linhas antes dela.

---

## 5. Piloto de calibração (curto)

Com a sanidade verde, roda-se um piloto de ~20 min por protocolo e compara-se com o D1.

```bash
cd <repo>/d2-emulation
# 5.1 gera a campanha-piloto ENXUTA (8 janelas = as 8 classes clássicas), do cronograma congelado
python3 wifi/make_pilot_campaign.py zenoh ../configs/frozen 10.0.0 /tmp/pilot-zenoh.yaml
python3 wifi/make_pilot_campaign.py xrce  ../configs/frozen 10.0.0 /tmp/pilot-xrce.yaml

# 5.2 roda o piloto (cada janela ~0,5 min, em sequência; ~4 min por protocolo)
sudo CAMPAIGN_FILE=/tmp/pilot-zenoh.yaml PILOT=1 PILOT_MIN=0.5 ZENOH_UDP=0      wifi/run_wifi.sh zenoh "$(date -u '+%F %T')"
sudo CAMPAIGN_FILE=/tmp/pilot-xrce.yaml  PILOT=1 PILOT_MIN=0.5      wifi/run_wifi.sh xrce  "$(date -u '+%F %T')"
```

Metas do piloto (contra o D1 — alvos documentados em `docs/estatistica-36h/RESULTADOS.md`):
| frente | alvo D1 | como medir |
|---|---|---|
| RTT mediano | ≈ 1,7 ms | `stat_compare` ou ping dentro da estação |
| perda no DiscoveryFlood | quedas visíveis (D2 antigo = 0) | contagem por janela |
| tamanho do pacote Zenoh | ≈ 70 B (com tcp_timestamps=0; hoje 82,5) | distribuição no pcap |
| DHCP | ACK broadcast periódico | filtrar `port 67 or 68` no pcap |
| captura | 0 drops; 3/3 nós publicando | `tcpdump ... dropped by kernel` |

Ajustaremos `WIFI_RTT_MS`, `error_prob`/posições do wmediumd e o lease do DHCP até bater.

**CHECK 5:** o resumo que o `run_wifi.sh` imprime no fim (rótulos por classe, drops) + o pcap
pequeno do piloto (ou as medições acima).

---

## 6. Rodada D2-wifi completa

> **Antes da rodada completa, trave com o Douglas a estratégia de compressão** (ver o cabeçalho
> de `d2_wifi_full.sh`). Com Wi-Fi real a k=1 cada protocolo leva ~36 h de relógio em Uma BSS;
> o paralelismo por rádios hwsim isolados (que recuperaria o tempo) será validado depois do
> piloto. Enquanto isso, o `d2_wifi_full.sh` roda as fatias EM SEQUÊNCIA.

```bash
cd <repo>/d2-emulation
sudo setsid nohup env BASE_CAMPAIGN_DIR=configs/frozen ZENOH_UDP=0 DHCP=1 \
     wifi/d2_wifi_full.sh 36 12 runs/d2-wifi > runs/d2-wifi.out 2>&1 &
# acompanhar:
tail -f runs/d2-wifi.out
```

Processamento e limpeza (como nas réplicas; o `d2_wifi_full.sh` já chama `process_emu.sh` por
fatia e junta os datasets). Depois, gerar os datasets limpos:
```bash
JOBS_FILE=$PWD/../processing/jobs-d2wifi.txt ../processing/regen_mitm_v2.sh ~/mitm-work-d2wifi
```
Saídas: `datasets-{limpos,sem-ruido}/D2-wifi/`, `d2-emulation/runs/d2-wifi/`, e
`MANIFEST.json` (cenário `D2-wifi`, imagens, nfstream, parâmetros do meio sem fio, drops).

**Aceite:** 24/24 fatias; 0 drops; 279 janelas por protocolo; DoS a ±0,5 % do alvo; 3/3 nós
por fatia; **tamanho de pacote e perda convergindo com o D1** onde antes divergiam.

**CHECK 6:** `tempos.log`, `MANIFEST.json`, e o resumo de classes de cada protocolo.

---

## 7. Comparação e texto

Na VPS ou localmente (basta os CSVs dos datasets):
```bash
python3 processing/stat_compare.py --a-data datasets-limpos/D1 --b-data datasets-limpos/D2-wifi --tag D1_vs_D2wifi
# e o audit de features D1×D2-wifi vs D1×D2-antigo (mostra "antes rede perfeita × depois Wi-Fi real")
```

Caveats para o paper: o que o Wi-Fi emulado **fecha** (perda, airtime, DHCP, timestamp TCP) e
o que **permanece** (PID proprietário do Fast DDS no SPDP; padding, se o hwsim não completar o
quadro de 60 B).

---

## Referência rápida de variáveis

| var | efeito | default |
|---|---|---|
| `ZENOH_UDP` | 0 = zenohd só TCP (como o D2 oficial) | 1 |
| `DHCP` | 1 = dnsmasq no broker + dhclient nos nós (lease curto, como o D1) | 0 (estático) |
| `DHCP_LEASE` | lease do DHCP em segundos | 30 |
| `WIFI_RTT_MS` | atraso netem por enlace (RTT alvo do D1) | 1.7 |
| `WIFI_ERROR_PROB` | perda base por enlace no wmediumd (0..1) | 0 |
| `NODE_SYSCTLS` | sysctls nos nós (ex.: `net.ipv4.tcp_timestamps=0`) | tcp_timestamps=0 |
| `BASE_CAMPAIGN_DIR` | pasta dos cronogramas congelados de 279 janelas | configs/frozen |
| `PILOT` / `PILOT_MIN` | piloto curto em sequência | — |

---

## Análise D1 × D2-wifi inteira na VM (02/12/2026)

A análise roda na própria VM, sem ler os CSVs grandes na máquina local. Código em `processing/`:
`flowroles.py`, `class_cache.py`, `analyze_d2_variant.py`, `plot_d2_variant.py` e o orquestrador
`vm_analysis.sh`. Na VM tudo fica em `/root/analise` (separado de `~/testbed-d2wifi`).

```bash
# 1) da máquina local: só código e os dois rótulos do D1 (KB)
rsync -aR processing/{flowroles,class_cache,analyze_d2_variant,plot_d2_variant,analyze_feature_importance,stat_compare,stat_report,clean_dataset,relabel_mitm}.py \
          processing/{regen_mitm_v2.sh,jobs-d2wifi.txt,vm_analysis.sh} \
          labels/run4/labels-xrce-3d.csv labels/run5/labels-zenoh-3d.validas.csv linode-d2:/root/analise/
# 2) na VM, destacado (log em /root/analise/analise.log)
cd /root/analise && nohup setsid bash processing/vm_analysis.sh all > all.out 2>&1 < /dev/null &
#    se o D2-wifi já foi limpo por outra execução:  CLEAN_FROM=/root/testbed-d2wifi ... vm_analysis.sh clean
# 3) de volta: zips, rótulos da rodada e relatório
rsync -a linode-d2:/root/analise/datasets-upload/d2-wifi/ datasets-upload/d2-wifi/
```

Etapas do `vm_analysis.sh`: `image` (d2/analysis = d2/processing + scipy + matplotlib), `refs` (D1 e
D2 da release v2, direto do Drive por link público, com conferência de sha256), `clean`, `cache`
(uma leitura por CSV; amostra por classe + contagens exatas em `analysis-cache/`), `analyze`
(`docs/analise-d2-wifi/RESUMO.md`, CSVs, figuras e `estatistica/` do `stat_compare.py`) e `pack`.
Cenários que só existem na máquina local (D1-r2, D2-netimpair) entram se os CSVs forem copiados
para `/root/analise/datasets-{limpos,sem-ruido}/<cenário>/` antes da etapa `cache`.

Para outro cenário emulado: `NEW=<pasta em datasets-*> RUN=<dir da rodada> vm_analysis.sh cache analyze pack`.
Os contêineres da análise têm nome `analise-*`; não mexer nos `mn.*` (fatias do Mininet-WiFi).

## Calibração do Scan e dataset final (02/12/2026)

Na rodada completa o nmap ficou em cerca de 970 sondas/s e o Scan saiu com 0,37× (XRCE-DDS) e 0,32× (Zenoh)
dos fluxos do D1. O nmap se continha sozinho: 1,00 SYN por sonda e nenhum pacote perdido.

1. **Pilotos** (`d2-emulation/wifi/scan-calibration/scan_rate_pilot.sh <tag> <xrce|zenoh> <taxa_min>`): uma fatia,
   uma janela de 2 min. O campo opcional `taxa_min` do `port_scan` vira `nmap --min-rate`
   (`orchestrator_emu.py`; sem o campo nada muda). XRCE-DDS satura em 226 mil sondas por janela (2350/s e 2700/s
   dão o mesmo); Zenoh com 2900/s chega a 303 mil. Escolhido: XRCE-DDS 2350, Zenoh 2900.
2. **Recaptura** (`scan_recapture.sh <proto> <taxa_min>`): 9 janelas em sequência numa fatia isolada, imagem
   `d2/attacker:scanrate`, mesmo meio da rodada (802.11g, DHCP ligado).
3. **Aceite** (`processing/quality_scanfix.py`, critérios fixados antes): 19 de 19. Scan 0,90× (XRCE-DDS) e
   0,99× (Zenoh) do D1; demais ataques com contagem idêntica à da captura original.
4. **Dataset único** (`scan_finalize.sh`): `processing/splice_windows.py` troca as janelas de Scan pelas
   recapturadas (horário, `fatia` e MAC da fatia original; rótulos ajustados em `--labels-out`), limpeza nos dois
   modos, análise e conferência (`processing/verify_scan_merge.py`, 21 de 21). O resultado é o `D2-wifi`.
   A captura original fica em `datasets-upload/d2-wifi/pre-scanfix/` e `docs/analise-d2-wifi-pre-scan/`.

Cuidados: a recaptura roda numa fatia só, então o splice precisa regravar o 4º octeto do MAC
(`00:02:00:<fatia>:..`; no Zenoh é 100 + nº da fatia). Os pcaps da rodada completa têm as janelas de Scan
originais; os das recapturadas estão em `pcaps-scan_D2-wifi.tgz`. O ρ do ranking em DoS-Heavy, DoS-Light e Scan
do XRCE-DDS oscila ±0,05 só por trocar a amostra de benignos (16 de 33 features empatadas em ~1,0).
