#!/bin/bash
# Amostrador leve (10 s) p/ medir o custo das fatias Wi-Fi: CPU% total, steal% (CPU roubada pelo
# hipervisor — importa em VM de CPU compartilhada), load, RAM usada, nº de contêineres mn.* e de
# rádios hwsim. Uso: vps_stats.sh <arquivo_saida>  (parar: kill)
OUT=${1:?arquivo}; echo "ts cpu_pct steal_pct load1 ram_used_MB containers radios" > "$OUT"
read -r _ u1 n1 s1 i1 w1 x1 y1 t1 _ < /proc/stat
while sleep 10; do
  read -r _ u2 n2 s2 i2 w2 x2 y2 t2 _ < /proc/stat
  busy=$(( (u2+n2+s2+x2+y2) - (u1+n1+s1+x1+y1) )); st=$(( t2 - t1 )); tot=$(( busy + st + (i2+w2) - (i1+w1) ))
  cpu=$(( tot>0 ? 100*busy/tot : 0 )); stp=$(( tot>0 ? 100*st/tot : 0 ))
  u1=$u2; n1=$n2; s1=$s2; i1=$i2; w1=$w2; x1=$x2; y1=$y2; t1=$t2
  echo "$(date -u +%T) $cpu $stp $(cut -d' ' -f1 /proc/loadavg) $(free -m | awk 'NR==2{print $3}') $(docker ps -q --filter name=mn. 2>/dev/null | wc -l) $(ls /sys/class/ieee80211 2>/dev/null | grep -c phy)" >> "$OUT"
done
