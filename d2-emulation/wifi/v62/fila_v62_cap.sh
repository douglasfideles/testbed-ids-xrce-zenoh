#!/bin/bash
# Piloto v6.2, segunda parte (ADENDO-v6.1 seção 23.1). Espera o fim dos três braços e roda UM braço de controle com
# tcpdump também na interface do atacante (por fora, via nsenter; nada do repositório congelado nem da sombra muda).
V=/root/testbed-d2wifi/d2-emulation/wifi/v62; D=/root/runs/v6/pilotos/V62/L2; C=mn.s154-atk
until grep -q "### piloto v6.2 fim" /root/runs/v6/pilotos/V62/fila-v62.log 2>/dev/null; do sleep 120; done
mkdir -p "$D"; exec > "$D/../fila-v62-cap.log" 2>&1
echo "### piloto v6.2 captura no atacante inicio $(date -u '+%F %T') UTC"
[ "$(df --output=avail -BG /root | tail -1 | tr -dc 0-9)" -ge 4 ] || { echo "menos de 4 GB livres; não rodo"; exit 1; }
md5sum "$V"/lote-v62-cap.spec "$V"/fila_v62_cap.sh
bash /root/testbed-d2wifi/d2-emulation/wifi/v61/lote_v61.sh "$D" "$V/lote-v62-cap.spec" & L=$!
n=0
while kill -0 $L 2>/dev/null; do
  pid=$(docker inspect -f '{{.State.Pid}}' $C 2>/dev/null)
  if [ -n "$pid" ] && [ "$pid" != 0 ] && ! pgrep -f "atk-lado-" > /dev/null; then
    n=$((n+1)); echo "$(date -u '+%T') captura $n no netns do $C (pid $pid)"
    nsenter -t "$pid" -n tcpdump -i any -n -s 96 -B 32768 -w "$D/atk-lado-$n.pcap" 'tcp port 7447' > "$D/atk-lado-$n.log" 2>&1 &
  fi
  sleep 3
done
sleep 5; pkill -INT -f "atk-lado-" 2>/dev/null; sleep 3
ls -la "$D"/atk-lado-* ; tail -n 3 "$D"/atk-lado-*.log
echo "### piloto v6.2 captura no atacante fim $(date -u '+%F %T') UTC"
