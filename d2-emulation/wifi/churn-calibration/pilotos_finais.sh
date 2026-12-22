#!/bin/bash
# Pilotos da configuração final da rodada v3, em sequência: XRCE e Zenoh com atraso de descida no DiscoveryFlood,
# 2º IPv4 do broker, machine-id e PID de 4 dígitos no Agent. Log: /root/analise/pilotos-finais.log
cd /root/testbed-d2wifi/d2-emulation
export DF_DOWNLINK="2700,500,15" BROKER_IP2_OCT=110 BROKER_MACHINE_ID=fd3a44272fc74ff04ceffddc963021df BROKER_MIN_PID=1000
for p in xrce zenoh; do
  wifi/churn-calibration/churn_pilot.sh fin-$p $p
  PC=wifi/runs/fin-$p/capture/$p.pcap
  echo "== $p: UDP 7400 saindo do broker: origem, conteúdo (B), pacotes"
  tcpdump -nn -r $PC 'udp dst port 7400 and not src host 10.0.0.102 and not src host 10.0.1.102' 2>/dev/null | awk '{split($3,a,"."); print a[1]"."a[2]"."a[3]"."a[4], $NF}' | sort | uniq -c | sort -rn | head -8
  grep -E "machine-id|segundo IPv4" /root/analise/fin-$p.run.log | cut -c1-200
done
echo PILOTOS_FINAIS_FIM
