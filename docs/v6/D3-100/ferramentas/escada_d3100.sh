#!/bin/bash
# escada_d3100.sh <zenoh|xrce> <dir> — piloto em escada do D3-100 (docs/v6/D3-100/PILOTO-ESCADA.md, escrito antes).
# Passos E10, E30, E50, E100, A100, P2 em sequência; cada passo = lote de fatias-piloto (piloto_v6.sh) com sentinela,
# vps_stats e limpeza antes/depois; depois aceite (accept_slice.sh v6) e taxa por nó (taxa_nos.py). Não muda código.
set -u
P=${1:?proto}; D=${2:?dir}; mkdir -p "$D"; D=$(cd "$D" && pwd)
H=$(cd "$(dirname "$0")" && pwd); BIN=/root/runs/v6/pilotos/bin
if [ "$P" = zenoh ]; then
  FROZEN=/root/testbed-d2wifi; RUNREPO=/root/runs/v6/pilotos/V62/shadow; SCN=$FROZEN/d2-emulation/wifi/v62/d2v62-zenoh.env; IPB=10.0.1
else
  FROZEN=/home/ubuntu/testbed-d2wifi; RUNREPO=$FROZEN; SCN=$FROZEN/d2-emulation/wifi/scenarios/v6/d3v6-xrce.env; IPB=10.0.0
fi
W=$FROZEN/d2-emulation/wifi; PMIN=${PILOT_MIN:-5}
# WMDBUF: buffer netlink do wmediumd pedido (padrão = congelado no PREREG); PASSOS: lista de passos a rodar (padrão = todos)
WMDBUF=${WMDBUF:-262144}; PASSOS=${PASSOS:-"E10 E30 E50 E100 A100 P2"}
[ "$(sysctl -n net.core.rmem_max)" -ge "$WMDBUF" ] || { echo "rmem_max baixo"; exit 1; }
exec > >(tee -a "$D/escada.log") 2>&1
echo "### escada $P inicio $(date -u '+%F %T') UTC host=$(hostname) nproc=$(nproc) cenario=$SCN md5=$(md5sum $SCN | cut -c1-12) piloto_v6=$(md5sum $BIN/piloto_v6.sh | cut -c1-12) topo=$(md5sum $RUNREPO/d2-emulation/wifi/topo_wifi.py | cut -c1-12) WMDBUF=$WMDBUF passos=[$PASSOS]"
passo() { # $1=nome $2=N $3=spec $4=nº de fatias simultâneas $5=sid inicial
  local nome=$1 n=$2 spec=$3 k=$4 sid=$5 L=$D/$1 i pids=()
  case " $PASSOS " in *" $nome "*) ;; *) return 0;; esac
  [ -f "$L/DONE" ] && { echo "### $nome já feito"; return 0; }
  mkdir -p "$L"; echo "### $nome N=$n k=$k spec=$spec inicio $(date -u '+%F %T')"
  [ -z "$(pgrep -f 'topo_wifi[.]py')" ] || { echo "### há fatia rodando; paro"; exit 1; }
  bash $W/wifi_cleanup_all.sh > "$L/cleanup-antes.log" 2>&1 || { echo "### limpeza recusada"; exit 1; }
  nohup setsid bash $W/sentinel_stall.sh "$L/stall.jsonl" $$ > /dev/null 2>&1 < /dev/null &
  bash $W/vps_stats.sh "$L/vps.txt" & local VS=$!
  for i in $(seq 1 $k); do
    REPO=$RUNREPO bash $BIN/piloto_v6.sh "$SCN" "$L/f$i" $((sid + i - 1)) "$spec" NNODES=$n PILOT_MIN=$PMIN WMD_NL_RCVBUF=$WMDBUF > "$L/f$i.launch.log" 2>&1 &
    pids+=($!); sleep 4
  done
  for i in "${pids[@]}"; do wait "$i"; done
  kill $VS 2>/dev/null; sleep 70; touch "$L/stall.jsonl.stop"
  bash $W/wifi_cleanup_all.sh > "$L/cleanup-depois.log" 2>&1
  for i in $(seq 1 $k); do
    local R=$L/f$i C=$L/f$i/capture/$P.campaign.yaml
    cp "$C" "$C.piloto-orig" 2>/dev/null
    python3 - "$R/labels/labels-$P-emu.csv" "$C.piloto-orig" "$C" <<'PY'
import csv, sys
L = list(csv.DictReader(open(sys.argv[1], newline="")))
a = min(r["inicio"] for r in L).replace("T", " "); b = max(r["fim"] for r in L).replace("T", " ")
open(sys.argv[3], "w").write(open(sys.argv[2]).read().rstrip("\n") + "\nt0_real: '%s'\nt_end_real: '%s'\ntz_real_h: 0\n" % (a, b))
PY
    ACCEPT_STALL=1 ACCEPT_SILENCE=1 STALL_LOG=$L/stall.jsonl WMD_NL_RCVBUF=$WMDBUF bash $W/accept_slice.sh $P "$R" > "$R/accept.log" 2>&1
    echo "### $nome f$i PILOTO_RC=$(cat $R/PILOTO_RC 2>/dev/null) $(head -c 300 $R/ACCEPT 2>/dev/null)"
    python3 $H/taxa_nos.py "$R/capture/$P.pcap" "$R/labels/labels-$P-emu.csv" $P $IPB "$R/taxa.json" | sed "s/^/### $nome f$i taxa /"
  done
  awk 'NR>1{c+=$2;s+=$3;l=($4>l?$4:l);n++} END{printf "### %s vps cpu_med=%.0f%% steal_med=%.1f%% load_max=%s amostras=%d\n", "'$nome'", c/n, s/n, l, n}' "$L/vps.txt"
  date -u '+%F %T' > "$L/DONE"
}
passo E10 10 BENIGN:3 1 171
passo E30 30 BENIGN:3 1 172
passo E50 50 BENIGN:3 1 173
passo E100 100 BENIGN:3 1 174
passo A100 100 BENIGN,ATTACK-Scan,ATTACK-DiscoveryFlood,ATTACK-DoS-Heavy,ATTACK-Fuzzing,BENIGN 1 175
passo P2 100 BENIGN:3 2 176
[ "$PASSOS" = "E10 E30 E50 E100 A100 P2" ] && python3 $H/criterios.py "$D" | tee "$D/VEREDITO.txt"
echo "### escada $P fim $(date -u '+%F %T') UTC"
