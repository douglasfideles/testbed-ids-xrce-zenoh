#!/bin/bash
# Recaptura as 9 janelas de DoS-Heavy do Zenoh (meio sem wmediumd, atraso de saída RTT ms no atacante),
# confere o critério fixado antes (>= 0,97 x 1797 SYN/s no broker, SYN-ACK/SYN <= 1,01, RST/SYN >= 0,99,
# mediana SYN->RST entre 2,9 e 3,5 ms; D1 = 3,18 ms) e, se passar, chama finalize_pad.sh.
#   uso: [RTT=3.0] dos_recapture_finalize.sh        log: /root/analise/dosfix-zenoh.log
A=/root/analise; cd $A; RTT=${RTT:-3.0}; L=$A/dosfix-zenoh.log
fim(){ echo "CADEIA_FIM $1" >> $L; exit "$1"; }
[ -s $L ] && cp $L ${L%.log}.run$(ls ${L%.log}.run*.log 2>/dev/null | wc -l).log
: > $L
[ "$(docker ps -q | wc -l)" = 0 ] || { echo "ABORTADO: há contêineres rodando (outra sessão?)" >> $L; docker ps --format '{{.Names}}' >> $L; fim 9; }
SPACER=rogue_publisher WIFI_MEDIUM=none RTT_MS=$RTT NO_PROCESS=1 ./dos_pilot.sh dosfix-zenoh zenoh 9 >> $L 2>&1
R=/root/testbed-d2wifi/d2-emulation/wifi/runs/dosfix-zenoh
nj=$(grep -c "ATTACK-DoS-Heavy" $R/labels/labels-zenoh-emu.csv 2>/dev/null)
echo "janelas rotuladas: $nj" >> $L
ok=$(grep "^RESULTADO dosfix-zenoh" $L | sed 's/.*(\([0-9]*\)\/s) SYN-ACK\/SYN=\([0-9.]*\) RST\/SYN=\([0-9.]*\).*/\1 \2 \3/')
p50=$(grep "^ATRASO dosfix-zenoh" $L | sed 's/.*p50=\([0-9.]*\).*/\1/')
echo "critério: taxa/ack/rst = $ok ; p50 = $p50 ms ; janelas = $nj" >> $L
echo "$ok $p50 $nj" | awk '{exit !($1 >= 0.97*1797 && $2 <= 1.01 && $3 >= 0.99 && $4 >= 2.9 && $4 <= 3.5 && $5 == 9)}' \
  || { echo "RECAPTURA REPROVADA no critério; finalize não foi chamado" >> $L; fim 2; }
echo "RECAPTURA APROVADA" >> $L
mkdir -p $A/work-pad; echo "$RTT" > $A/work-pad/dos-rtt
bash $A/finalize_pad.sh >> $A/finalize-pad.out 2>&1
fim $?
