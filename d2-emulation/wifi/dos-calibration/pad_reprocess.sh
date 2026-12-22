#!/bin/bash
# Reextrai os fluxos do D2-wifi com o padding Ethernet de 60 B (processing/pad_frames.py): as 24
# fatias da rodada e as duas recapturas de Scan. Saída em <fatia>/data-pad/ (a original, em data/,
# não é tocada) e junção em /root/runs/d2-wifi/<proto>/data-pad/dataset-<proto>-emu.csv.
# Espera os pilotos de DoS terminarem para não disputar CPU com a emulação.
A=/root/analise; D2=/root/testbed-d2wifi/d2-emulation; BASE=/root/runs/d2-wifi; LOG=$A/pad-reprocess.log
log(){ echo "[$(date -u +%H:%M:%S)] $*" >> $LOG; }
log "esperando os pilotos de DoS"
while ! grep -q DOSPILOTOS_FIM $A/dos-pilot.log 2>/dev/null; do sleep 30; done
log "reextração com padding (3 por vez)"
for pr in xrce zenoh; do
  [ $pr = zenoh ] && IPBP=10.0.1 || IPBP=10.0.0
  export pr IPBP D2
  { ls -d $BASE/$pr/slice*; echo $D2/wifi/runs/scanfix-$pr; } | xargs -P 3 -I{} bash -c \
    'RUNDIR="{}" IPB="$IPBP" PAD_FRAMES=1 DATA_SUB=data-pad "$D2/process_emu.sh" "$pr" > "{}/process-pad.log" 2>&1 || echo "FALHOU: {}"' >> $LOG 2>&1
  args=()
  for i in $(seq 1 12); do f=$BASE/$pr/slice$i/data-pad/dataset-$pr-emu.csv; [ -s $f ] && args+=("$i=$f"); done
  mkdir -p $BASE/$pr/data-pad
  python3 $D2/merge_slices.py $pr $BASE/$pr/data-pad/dataset-$pr-emu.csv "${args[@]}" >> $LOG 2>&1
  log "$pr: ${#args[@]} de 12 fatias juntadas; recaptura de Scan: $(ls -la $D2/wifi/runs/scanfix-$pr/data-pad/dataset-$pr-emu.csv 2>/dev/null | awk '{print $5}') bytes"
done
log "fim"; echo PAD_REPROC_FIM >> $LOG
