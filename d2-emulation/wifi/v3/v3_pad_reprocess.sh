#!/bin/bash
# Rodada v3: reextrai os fluxos com o padding Ethernet de 60 B (processing/pad_frames.py): as 24 fatias e as duas
# recapturas de Scan. Saída em <fatia>/data-pad/ e junção em /root/runs/d2-wifi-v3/<proto>/data-pad/.
# Log: /root/analise/v3-pad-reprocess.log (fim: V3_PAD_FIM <rc>)
A=/root/analise; D2=/root/testbed-d2wifi/d2-emulation; BASE=/root/runs/d2-wifi-v3; LOG=$A/v3-pad-reprocess.log
log(){ echo "[$(date -u +%H:%M:%S)] $*" >> $LOG; }
rc=0
log "reextração com padding (4 por vez)"
for pr in xrce zenoh; do
  [ $pr = zenoh ] && IPBP=10.0.1 || IPBP=10.0.0
  export pr IPBP D2
  { ls -d $BASE/$pr/slice*/DONE | sed 's#/DONE$##'; echo $D2/wifi/runs/scanfix3-$pr; } | xargs -P 4 -I{} bash -c \
    '[ -s "{}/data-pad/dataset-$pr-emu.csv" ] || RUNDIR="{}" IPB="$IPBP" PAD_FRAMES=1 DATA_SUB=data-pad "$D2/process_emu.sh" "$pr" > "{}/process-pad.log" 2>&1 || echo "FALHOU: {}"' >> $LOG 2>&1
  args=()
  for i in $(seq 1 12); do f=$BASE/$pr/slice$i/data-pad/dataset-$pr-emu.csv; [ -s $f ] && args+=("$i=$f"); done
  mkdir -p $BASE/$pr/data-pad
  python3 $D2/merge_slices.py $pr $BASE/$pr/data-pad/dataset-$pr-emu.csv "${args[@]}" >> $LOG 2>&1
  log "$pr: ${#args[@]} de 12 fatias juntadas; recaptura de Scan: $(ls -la $D2/wifi/runs/scanfix3-$pr/data-pad/dataset-$pr-emu.csv 2>/dev/null | awk '{print $5}') bytes"
  [ ${#args[@]} = 12 ] && [ -s $BASE/$pr/data-pad/dataset-$pr-emu.csv ] && [ -s $D2/wifi/runs/scanfix3-$pr/data-pad/dataset-$pr-emu.csv ] || rc=1
done
grep -q "^FALHOU" $LOG && rc=1
log "fim"; echo "V3_PAD_FIM $rc" >> $LOG; exit $rc
