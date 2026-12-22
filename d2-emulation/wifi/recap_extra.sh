#!/bin/bash
# =====================================================================
# recap_extra.sh — recaptura compacta de UMA classe numa rodada já feita (mesma lógica do
# compact_capture do wifi_round.sh, numa pasta de nome livre), para emendar depois com
# EXTRA_SPLICE_SPECS='tipo|Attack_Type|rotulo|||<nome>' no wifi_finalize.sh.
#
#   [WMEDIUMD_BIN=/opt/wmediumd-bigbuf/wmediumd] recap_extra.sh <cenario.env> <base_dir> <nome> <regex de rótulos>
#
# 07/12/2026: usado para recapturar Fuzzing e Scan do D3-wifi com o wmediumd de buffer netlink
# aumentado (o padrão de 32 KB da libnl descartava ~60 % dos pacotes de cada rajada de Fuzzing).
#
# v6 (PLANO-V6 2.3 item 3):
#   FLOOD_RTT_MS  com WIFI_MEDIUM=none (passagem de inundação, ex. o "floodrtt" do D3 Zenoh), substitui o
#                 WIFI_RTT_MS na campanha desta passagem, sem precisar de um .env paralelo. Com o meio
#                 ligado (recaptura de Scan/Fuzzing) NÃO é aplicado. RECAP_RTT_MS força um valor em qualquer meio.
#   FLOOD_GAP_S   folga entre janelas (chave pilot_gap_s; padrão 20 s; 0 = janelas coladas, como até a v5).
#   pós-processamento automático (post_compact.sh): padding, corte por janela (reextract_split.sh) e,
#                 se a passagem tiver mais de uma classe, fix_flood_labels.py. POST_COMPACT=0 desliga.
# =====================================================================
set -u
HERE=$(cd "$(dirname "$0")" && pwd); D2=$(dirname "$HERE"); REPO=$(dirname "$D2")
SCN=${1:?cenario.env}; BASE=${2:?base_dir}; name=${3:?nome}; rots=${4:?rótulos}
set -a; source "$SCN"; set +a
BASE=$(cd "$BASE" && pwd); out="$BASE/$name/$PROTO"; mkdir -p "$out/capture"
say() { echo "$(date -u '+%F %T') $*" | tee -a "$BASE/round.log"; }
export IPB=$([ "$PROTO" = xrce ] && echo 10.0.0 || echo 10.0.1)
export BASE_CAMPAIGN_DIR=${BASE_CAMPAIGN_DIR:-$REPO/configs/frozen}
export ZENOH_UDP=${ZENOH_UDP:-0} DHCP=${DHCP:-1} WIFI_RTT_MS=${WIFI_RTT_MS:-0.33}
# v6: RTT e folga desta passagem (ver cabeçalho)
rtt=$WIFI_RTT_MS; gap=${FLOOD_GAP_S:-20}
[ "${WIFI_MEDIUM:-interference}" = none ] && [ -n "${FLOOD_RTT_MS:-}" ] && rtt=$FLOOD_RTT_MS
[ -n "${RECAP_RTT_MS:-}" ] && rtt=$RECAP_RTT_MS
post() { # padding + corte por janela + fix de bordas; POST_COMPACT=0 desliga
  [ "${POST_COMPACT:-1}" = 0 ] && return 0
  local rc=0; FLOOD_GAP_S="$gap" "$HERE/post_compact.sh" "$BASE" "$PROTO" "$name" > /dev/null || rc=$?
  # rc 2 = base anterior à v6 (sem pilot_gap_s): o post_compact recusou e não mexeu em nada
  [ $rc = 2 ] && { say "    AVISO: passagem $name é de base anterior à v6; pós-processamento v6 não aplicado (base intacta)"; return 0; }
  [ $rc = 0 ] || { say "!!! pós-processamento da passagem $name falhou (ver $BASE/round.log)"; echo "RECAP_EXTRA_FIM 1"; exit 1; }
}
[ -f "$out/DONE" ] && { say ">>> passagem $name já feita ($out/DONE)"; post; echo "RECAP_EXTRA_FIM 0"; exit 0; }
full="$out/campaign-full.yaml"
WIFI_RTT_MS="$rtt" FLOOD_GAP_S="$gap" SLICE=1/1 "$D2/gen_campaign_emu.sh" "$PROTO" "$(date -u '+%F %T')" "$SPAN" > "$out/genpath.txt" 2>>"$BASE/round.log"
cp -f "$(tail -1 "$out/genpath.txt")" "$full" || { say "!!! não gerou a campanha completa ($name)"; echo "RECAP_EXTRA_FIM 1"; exit 1; }
# pilot_gap_s: o gerador já grava a partir de FLOOD_GAP_S; aqui só garante (gerador antigo) e confere
if grep -q '^pilot_gap_s:' "$full"; then sed -i "s/^pilot_gap_s:.*/pilot_gap_s: $gap/" "$full"; else printf 'pilot_gap_s: %s\n' "$gap" >> "$full"; fi
g2=$(sed -n 's/^pilot_gap_s: *//p' "$full"); r2=$(sed -n 's/^wifi_rtt_ms: *//p' "$full")
python3 -c "import sys; sys.exit(0 if abs(float('$g2')-float('$gap'))<1e-9 and abs(float('$r2')-float('$rtt'))<1e-9 else 1)" 2>/dev/null \
  || { say "!!! campanha $name: pilot_gap_s=$g2 (quer $gap) wifi_rtt_ms=$r2 (quer $rtt)"; echo "RECAP_EXTRA_FIM 1"; exit 1; }
say ">>> passagem $name (captura única PILOT, meio=${WIFI_MEDIUM:-interference}, wmediumd=${WMEDIUMD_BIN:-padrão}, rótulos=$rots, wifi_rtt_ms=$r2, folga=${g2}s) -> $out"
( while [ ! -f "$out/DONE" ] && [ ! -f "$out/FAIL" ]; do
    for ns in $(ip netns list | awk '{print $1}' | grep '^d2s'); do
      echo "T $(date -u +%s) $ns"; ip netns exec "$ns" cat /proc/net/netlink | awk '$2==16'
    done; sleep 10; done ) > "$out/netlink.log" 2>&1 &
WIFI_RTT_MS="$rtt" WIFI_MEDIUM="${WIFI_MEDIUM:-interference}" ONLY_ROTULOS="$rots" FLOOD_PASS=1 \
  PILOT=1 PILOT_MIN="${FLOOD_PILOT_MIN:-2}" \
  RUNDIR="$out" CAMPAIGN_FILE="$full" NO_PROCESS=1 \
  "$HERE/run_wifi.sh" "$PROTO" NOW "$SPAN" >> "$BASE/round.log" 2>&1 || { say "!!! captura $name falhou"; touch "$out/FAIL"; echo "RECAP_EXTRA_FIM 1"; exit 1; }
[ -s "$out/capture/$PROTO.pcap" ] || { say "!!! captura $name sem pcap"; touch "$out/FAIL"; echo "RECAP_EXTRA_FIM 1"; exit 1; }
nlab=$(( $(wc -l < "$out/labels/labels-$PROTO-emu.csv" 2>/dev/null || echo 1) - 1 ))
want=$(grep -cE "rotulo: *($rots)\s*$" "$full")
[ "$nlab" = "$want" ] || { say "!!! captura $name: $nlab rótulos, campanha tem $want janelas da classe"; touch "$out/FAIL"; echo "RECAP_EXTRA_FIM 1"; exit 1; }
say "    $name ok: $nlab janelas; $(cat "$out/reassoc.log" 2>/dev/null)"
date -u '+%F %T' > "$out/DONE"; sleep 11
say "    $name descartes netlink (máx.): $(awk '$2==16 && $3!=0 {if($9+0>d) d=$9+0} END{print d+0}' "$out/netlink.log")"
post
echo "RECAP_EXTRA_FIM 0"
