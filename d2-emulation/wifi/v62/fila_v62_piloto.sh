#!/bin/bash
# Piloto v6.2 (ADENDO-v6.1 seção 23), na fila DEPOIS das réplicas da Vultr. Não muda o repositório congelado nem a sombra:
# constrói duas imagens derivadas do atacante (d2/attacker:v62a, v62b) e roda 3 fatias-piloto pelo lote_v61.sh.
V=/root/testbed-d2wifi/d2-emulation/wifi/v62; D=/root/runs/v6/pilotos/V62/L1
until grep -q "fila-replicas fim" /root/runs/v6/fila-replicas.log 2>/dev/null; do sleep 120; done
mkdir -p "$D"; exec > "$D/../fila-v62.log" 2>&1
echo "### piloto v6.2 inicio $(date -u '+%F %T') UTC"
for x in a b; do docker build -q -t d2/attacker:v62$x --build-arg VAR=$x "$V" || { echo "build v62$x falhou"; exit 1; }; done
docker images --no-trunc --format '{{.Repository}}:{{.Tag}} {{.ID}}' | grep 'attacker:v6'
md5sum "$V"/*.py "$V"/lote-v62.spec
bash /root/testbed-d2wifi/d2-emulation/wifi/v61/lote_v61.sh "$D" "$V/lote-v62.spec"
echo "### piloto v6.2 fim $(date -u '+%F %T') UTC"
