#!/bin/bash
# =====================================================================
# pilot_multi.sh: piloto da v6 com VÁRIAS BSS simultâneas (Fase 2, operador da OVH).
# Não é código de produção: só chama o run_wifi.sh da v6 (sem mudança), uma vez por fatia, como o
# d2_wifi_full.sh faz (NAME_PREFIX/SLICE_ID próprios), com uma campanha-piloto pronta (PILOT=1).
#
#   [VAR=...] pilot_multi.sh <tag> <cenario.env> <n_bss> <n_nos> <camp_ataque.yaml> <n_bss_com_ataque>
#
#   As fatias "benignas" (n_bss - n_bss_com_ataque) sobem primeiro, com a campanha BEN_CAMP (1 janela
#   benign de BEN_PILOT_MIN min); as com ataque sobem por último (ATK_PILOT_MIN min por janela), quando
#   as benignas já estão com o orquestrador rodando. Com n_bss_com_ataque = n_bss, todas atacam.
#   Variáveis: BEN_PILOT_MIN (padrão 25), ATK_PILOT_MIN (2), RTT_OVERRIDE (troca WIFI_RTT_MS do cenário),
#              LISTEN=1 (abre TCP 22 e 8080 no broker das fatias com ataque, só para medir o RTT do
#              handshake como no Pi do D1, que tinha os dois abertos), SID0 (200).
#   Saída: /root/runs/v6/pilotos/<tag>/s<i>/ (capture/xrce.pcap, labels/, run.log), <tag>/meta.txt
# =====================================================================
set -u
TAG=${1:?tag}; SCN=${2:?cenario}; NB=${3:?n_bss}; NN=${4:?n_nos}; ACAMP=${5:?camp}; NA=${6:?n_atk}
REPO=/home/ubuntu/testbed-d2wifi; W=$REPO/d2-emulation/wifi
OUT=/root/runs/v6/pilotos/$TAG; mkdir -p "$OUT"
SID0=${SID0:-200}; BEN_MIN=${BEN_PILOT_MIN:-25}; ATK_MIN=${ATK_PILOT_MIN:-2}
say() { echo "$(date -u '+%F %T') $*" | tee -a "$OUT/meta.txt"; }
[ "$(id -u)" = 0 ] || { echo "rode como root"; exit 1; }
pgrep -f 'python3 .*topo_wifi[.]py' >/dev/null && { say "ERRO: já há fatia rodando"; exit 1; }
set -a; source "$REPO/$SCN"; set +a
export NNODES=$NN
[ -n "${RTT_OVERRIDE:-}" ] && export WIFI_RTT_MS=$RTT_OVERRIDE
export BASE_CAMPAIGN_DIR=$REPO/configs/frozen ZENOH_UDP=${ZENOH_UDP:-0} DHCP=${DHCP:-1}
IPB=$([ "$PROTO" = xrce ] && echo 10.0.0 || echo 10.0.1)
rmax=$(sysctl -n net.core.rmem_max); [ "$rmax" -ge "${WMD_NL_RCVBUF:-0}" ] || { say "ERRO rmem_max"; exit 1; }
BCAMP=$OUT/camp-benign.yaml
# as duas campanhas recebem o wifi_rtt_ms (netem do atacante, lido da campanha) e a folga do cenário
python3 - "$ACAMP" "$BCAMP" "$OUT/camp-ataque.yaml" "$WIFI_RTT_MS" "${FLOOD_GAP_S:-20}" <<'PY'
import sys, yaml, copy
c = yaml.safe_load(open(sys.argv[1]))
c["wifi_rtt_ms"] = float(sys.argv[4]); c["pilot_gap_s"] = float(sys.argv[5])
b = copy.deepcopy(c); b["campanha"] = c.get("campanha", "piloto") + "-BENIGN"
b["ataques"] = [{"tipo": "benign", "ferramenta": "none", "duracao_min": 1, "rotulo": "BENIGN-PILOT"}]
b.pop("pilot_gap_s", None)
yaml.safe_dump(b, open(sys.argv[2], "w"), sort_keys=False, allow_unicode=True)
yaml.safe_dump(c, open(sys.argv[3], "w"), sort_keys=False, allow_unicode=True)
print("campanha de ataque:", [a["rotulo"] for a in c["ataques"]], "wifi_rtt_ms", c["wifi_rtt_ms"], "gap", c["pilot_gap_s"])
PY
say "### $TAG: cenario=$SCN PROTO=$PROTO n_bss=$NB n_nos=$NN com_ataque=$NA WIFI_RTT_MS=$WIFI_RTT_MS BROKER_WIRED=${BROKER_WIRED:-} WMD_NL_RCVBUF=${WMD_NL_RCVBUF:-} WMEDIUMD_BIN=${WMEDIUMD_BIN:-} md5(wmediumd)=$(md5sum "${WMEDIUMD_BIN:-/usr/bin/true}" | cut -c1-12) ben_min=$BEN_MIN atk_min=$ATK_MIN LISTEN=${LISTEN:-0}"
say "    md5 run_wifi=$(md5sum $W/run_wifi.sh | cut -c1-8) topo=$(md5sum $W/topo_wifi.py | cut -c1-8) orq-imagem=$(docker run --rm --entrypoint md5sum ${ATTACKER_IMAGE:-d2/attacker:v6} /opt/orchestrator_emu.py 2>/dev/null | cut -c1-8) kernel=$(uname -r)"
"$W/wifi_cleanup_all.sh" >> "$OUT/meta.txt" 2>&1 || { say "limpeza recusada"; exit 1; }
"$W/vps_stats.sh" "$OUT/stats.txt" & STATS=$!
declare -a PIDS
listen_in() { # $1 = nome do broker (contêiner mn.<nome>)
  local c="mn.$1"
  for _ in $(seq 1 300); do docker ps -q --filter "name=^/$c\$" | grep -q . && break; sleep 1; done
  sleep 3
  docker exec -d "$c" python3 -c '
import socket, threading, time
def srv(p):
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("0.0.0.0", p)); s.listen(1024)
    while True:
        c, _ = s.accept(); c.close()
for p in (22, 8080): threading.Thread(target=srv, args=(p,), daemon=True).start()
time.sleep(10**7)' && echo "$(date -u '+%F %T') listener 22/8080 em $c" >> "$OUT/meta.txt"
}
start_slice() { # $1 = índice  $2 = campanha  $3 = pilot_min
  local i=$1 sid=$((SID0 + $1)) R="$OUT/s$1"; rm -rf "$R"; mkdir -p "$R"
  IPB=$IPB RUNDIR="$R" CAMPAIGN_FILE="$2" PILOT=1 PILOT_MIN="$3" NAME_PREFIX="s$sid-" SLICE_ID="$sid" \
    NO_PROCESS=1 setsid "$W/run_wifi.sh" "$PROTO" NOW 36 > "$R/run.log" 2>&1 &
  PIDS[$i]=$!
  say "    fatia s$i (sid $sid) pid ${PIDS[$i]} campanha=$(basename "$2") pilot_min=$3"
}
wait_orq() { # espera o orquestrador da fatia começar (ou a fatia morrer)
  local R="$OUT/s$1"
  for _ in $(seq 1 450); do
    grep -q "atacante orquestrando" "$R/run.log" 2>/dev/null && return 0
    kill -0 "${PIDS[$1]}" 2>/dev/null || return 1
    sleep 2
  done; return 1; }
nben=$((NB - NA))
for i in $(seq 1 "$nben"); do start_slice "$i" "$BCAMP" "$BEN_MIN"; sleep 4; done
for i in $(seq 1 "$nben"); do wait_orq "$i" && say "    s$i no ar (benigna)" || say "!!! s$i não subiu"; done
for i in $(seq $((nben + 1)) "$NB"); do
  start_slice "$i" "$OUT/camp-ataque.yaml" "$ATK_MIN"
  [ "${LISTEN:-0}" = 1 ] && listen_in "s$((SID0 + i))-br" &
  sleep 4
done
for i in $(seq $((nben + 1)) "$NB"); do wait_orq "$i" && say "    s$i no ar (ataque)" || say "!!! s$i não subiu"; done
say "    todas as fatias lançadas; aguardando"
for i in $(seq 1 "$NB"); do wait "${PIDS[$i]}"; say "    s$i terminou rc=$? $(grep -c 'FATIA OK' "$OUT/s$i/run.log") FATIA_OK"; done
kill $STATS 2>/dev/null
"$W/wifi_cleanup_all.sh" >> "$OUT/meta.txt" 2>&1
say "### fim $TAG"
echo PILOTO_MULTI_FIM > "$OUT/FIM"
