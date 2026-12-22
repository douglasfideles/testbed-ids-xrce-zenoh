#!/bin/bash
# Acerta o relógio do Raspberry pelo relógio do PC (rede TESTBED não tem NTP externo).
# Mede a diferença PC − Pi ANTES de pedir a senha do sudo e aplica no Pi como deslocamento
# relativo ao relógio do próprio Pi: o tempo que você leva para digitar a senha não entra.
# O Orange sincroniza pelo Pi e acompanha sozinho (conferido no final).
set -e
PI=${PI:-dfidele@192.168.0.101}; KEY=${KEY:-$HOME/.ssh/raspb4private}
OR=${OR:-douglorange@192.168.0.102}; OKEY=${OKEY:-$HOME/.ssh/orange_zero2w}

PC=$(date +%s); PIS=$(ssh -i "$KEY" -o BatchMode=yes "$PI" 'date +%s')
DELTA=$((PC - PIS))
echo "PC  : $(date -u -d @$PC '+%F %T') UTC"
echo "Pi  : $(date -u -d @$PIS '+%F %T') UTC   (diferença: ${DELTA}s)"
[ "${DELTA#-}" -le 1 ] && { echo "Relógio do Pi já está certo."; exit 0; }

ssh -t -i "$KEY" "$PI" "sudo -v && sudo date -u -s \"@\$(( \$(date +%s) + $DELTA ))\" >/dev/null \
  && sudo touch /var/lib/systemd/timesync/clock && echo \"Pi acertado: \$(date -u '+%F %T') UTC\""

echo "PC agora: $(date -u '+%F %T') UTC"
sleep 20
echo "Orange: $(ssh -i "$OKEY" -o BatchMode=yes "$OR" "date -u '+%F %T'") UTC (deve seguir o Pi em até alguns minutos)"
