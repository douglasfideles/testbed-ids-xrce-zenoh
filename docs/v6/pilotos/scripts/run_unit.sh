#!/bin/bash
# roda dentro do conteiner: cria dummy d0 e mede pps pelo contador de TX
set -e
ip link add d0 type dummy; ip addr add 10.9.9.1/24 dev d0; ip link set d0 up
export IFACE=d0
for spec in "$@"; do
  mod=${spec%%:*}; rest=${spec#*:}; pps=${rest%%:*}; dur=${rest#*:}
  t0=$(cat /sys/class/net/d0/statistics/tx_packets); s0=$(date +%s.%N)
  echo "== $mod alvo=$pps dur=$dur"
  python3 /b6/paced_unit.py $mod $pps $dur
  t1=$(cat /sys/class/net/d0/statistics/tx_packets); s1=$(date +%s.%N)
  python3 -c "print('   TX d0: %d pacotes em %.1fs = %.1f pps = %.4fx o alvo' % ($t1-$t0, $s1-$s0, ($t1-$t0)/($s1-$s0), ($t1-$t0)/($s1-$s0)/$pps))"
done
