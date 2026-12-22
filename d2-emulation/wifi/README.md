# D2-wifi — backend de emulação com Wi-Fi 802.11 real (Mininet-WiFi + hwsim)

Pivô decidido na reunião de 30/11/2026: a diferença D1×D2 vem muito da rede Docker ser
"perfeita". Este backend substitui a **rede** do D2 por uma BSS 802.11 de verdade (perda,
airtime, contenção, via Mininet-WiFi/Containernet + `mac80211_hwsim` + `wmediumd`), mantendo o
resto do D2 igual (mesmas imagens, mesmo orquestrador, mesmos rótulos, mesmo pipeline nfstream).

**Roda na VPS** (o kernel WSL2 local não tem `CONFIG_MAC80211_HWSIM`). Guia de ponta a ponta:
[`../../docs/replicas/runbook-d2-wifi-vps.md`](../../docs/replicas/runbook-d2-wifi-vps.md).

## Arquivos

| arquivo | o que faz |
|---|---|
| `sanity_wifi.py` | teste progressivo (native→docker→medium→exec): prova hwsim, DockerSta, wmediumd e volume/env/exec ANTES do port |
| `topo_wifi.py` | motor: 1 BSS (AP + broker + nós + atacante como estações Docker), meio wmediumd, DHCP opcional, captura na wlan do broker, roda o orquestrador |
| `run_wifi.sh` | gera a campanha (reusa `../gen_campaign_emu.sh`) e sobe 1 BSS p/ 1 protocolo; processa (reusa `../process_emu.sh`) |
| `d2_wifi_full.sh` | roda XRCE + Zenoh (fatias em sequência; paralelismo por rádios isolados = item do piloto) |
| `make_pilot_campaign.py` | campanha-piloto enxuta (1 janela por classe) do cronograma congelado |
| `build_images_wifi.sh` | imagens de broker Wi-Fi (`d2/broker_{zenoh,xrce}_wifi`: serviço + sink + tcpdump) |

## Decisões e itens em aberto (fechar no piloto na VPS)

- **Meio:** default `WIFI_MEDIUM=interference` (SNR por posição + `logDistance`), para o airtime e
  a perda emergirem do próprio 802.11 sob flood. `error_prob` fixa é alternativa (`WIFI_ERROR_PROB`).
- **Captura** na wlan da estação-broker = `wlan0` do Pi no D1 (tráfego de/para o broker + bcast/mcast).
- **Paridade de tamanho:** `NODE_SYSCTLS=net.ipv4.tcp_timestamps=0` nos nós (lwIP do ESP32 não usa);
  padding de 60 B conferir no piloto (se o hwsim não completar o quadro, segue o `accounting_mode`).
- **DHCP:** `DHCP=1` liga dnsmasq no broker + dhclient nos nós (ACK broadcast periódico do D1).
- **Paralelismo:** o truque de 24 fatias em paralelo (bridge) não migra direto p/ hwsim (rádios
  globais). Em sequência = correto, porém ~36 h/protocolo a k=1. Opções no plano: rádios hwsim
  isolados por netns; menos fatias; k moderado. Validar depois que o piloto (1 BSS) estiver verde.
- **Armadilha conhecida:** estações Docker podem não associar ao AP em versões do Containernet —
  `sanity_wifi.py --stage docker` testa isso antes de investir no port.
