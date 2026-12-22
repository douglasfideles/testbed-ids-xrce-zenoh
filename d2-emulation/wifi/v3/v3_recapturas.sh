#!/bin/bash
# Rodada v3 do D2-wifi: recapturas isoladas, com a MESMA configuração de broker/nós da rodada (~/runs/d2-wifi-v3.env):
#   1. Scan do XRCE-DDS (nmap --min-rate 2350) e do Zenoh (2900): 9 janelas cada  -> wifi/runs/scanfix3-<p>
#   2. DoS-Heavy do Zenoh: 9 janelas, sem o emulador de meio, atraso de 3,0 ms no atacante, janela separadora
#      de rogue_publisher                                                        -> wifi/runs/dosfix3-zenoh
# Mesmos procedimentos e critérios da versão de 02-03/12. Log: /root/analise/v3-recapturas.log (fim: V3_RECAP_FIM <rc>)
A=/root/analise; D2=/root/testbed-d2wifi/d2-emulation; R=$D2/wifi/runs; L=$A/v3-recapturas.log
log(){ echo "[$(date -u +%H:%M:%S)] $*" >> $L; }
fim(){ log "V3_RECAP_FIM $1"; exit "$1"; }
cd $A
[ "$(docker ps -q | wc -l)" = 0 ] || { log "ABORTADO: há contêineres rodando"; docker ps --format '{{.Names}}' >> $L; fim 9; }
set -a; . /root/runs/d2-wifi-v3.env; set +a
rc=0
# --- Scan
sed 's/TAG=scanfix-\$P/TAG=scanfix3-$P/' $A/scan_recapture.sh > $A/v3_scan_recapture.sh; chmod +x $A/v3_scan_recapture.sh
grep -q 'TAG=scanfix3-\$P' $A/v3_scan_recapture.sh || { log "ERRO: não consegui adaptar scan_recapture.sh"; fim 1; }
for pr in xrce:2350 zenoh:2900; do
  p=${pr%%:*}; taxa=${pr#*:}
  if [ -s $R/scanfix3-$p/data/dataset-$p-emu.csv ] && [ "$(grep -c port_scan $R/scanfix3-$p/labels/labels-$p-emu.csv 2>/dev/null)" = 9 ]; then log "scan $p: já feito"; continue; fi
  log "scan $p (taxa mínima $taxa/s)"
  $A/v3_scan_recapture.sh $p $taxa 9 > $A/scanfix3-$p.log 2>&1
  nj=$(grep -c port_scan $R/scanfix3-$p/labels/labels-$p-emu.csv 2>/dev/null)
  log "scan $p: $(grep '^RESULTADO' $A/scanfix3-$p.log | cut -c1-200); janelas=$nj; $(grep -c 'FATIA OK' $A/scanfix3-$p.log) FATIA OK"
  [ "$nj" = 9 ] && [ -s $R/scanfix3-$p/data/dataset-$p-emu.csv ] || { log "ERRO: recaptura de Scan $p incompleta"; rc=2; }
done
# --- DoS-Heavy (Zenoh)
DF=$R/dosfix3-zenoh
if [ "$(grep -c 'ATTACK-DoS-Heavy' $DF/labels/labels-zenoh-emu.csv 2>/dev/null)" = 9 ] && grep -q "RECAPTURA APROVADA" $A/dosfix3-zenoh.log 2>/dev/null; then
  log "DoS-Heavy: já feito"
else
  RTT=3.0
  SPACER=rogue_publisher WIFI_MEDIUM=none RTT_MS=$RTT NO_PROCESS=1 $A/dos_pilot.sh dosfix3-zenoh zenoh 9 > $A/dosfix3-zenoh.log 2>&1
  nj=$(grep -c "ATTACK-DoS-Heavy" $DF/labels/labels-zenoh-emu.csv 2>/dev/null)
  ok=$(grep "^RESULTADO dosfix3-zenoh" $A/dosfix3-zenoh.log | sed 's/.*(\([0-9]*\)\/s) SYN-ACK\/SYN=\([0-9.]*\) RST\/SYN=\([0-9.]*\).*/\1 \2 \3/')
  p50=$(grep "^ATRASO dosfix3-zenoh" $A/dosfix3-zenoh.log | sed 's/.*p50=\([0-9.]*\).*/\1/')
  log "DoS-Heavy: taxa/ack/rst = $ok ; p50 = $p50 ms ; janelas = $nj"
  if echo "$ok $p50 $nj" | awk '{exit !($1 >= 0.97*1797 && $2 <= 1.01 && $3 >= 0.99 && $4 >= 2.9 && $4 <= 3.5 && $5 == 9)}'; then
    echo "RECAPTURA APROVADA" >> $A/dosfix3-zenoh.log; mkdir -p $A/work-v3; echo "$RTT" > $A/work-v3/dos-rtt; log "DoS-Heavy: aprovada"
  else log "ERRO: recaptura do DoS-Heavy reprovada no critério"; rc=3; fi
fi
log "restos: netns=$(ip netns list | grep -c d2s) conteineres=$(docker ps -q | wc -l)"
fim $rc
