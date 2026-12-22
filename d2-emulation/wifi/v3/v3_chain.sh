#!/bin/bash
# Encadeia o pós-processamento da rodada v3 do D2-wifi, sem intervenção:
#   espera a rodada (captura + extração) -> recapturas (Scan x2, DoS-Heavy) -> reextração com padding
#   -> montagem/limpeza/análise/conferência/pacote -> transferência + SHAP
# Log: /root/analise/v3-chain.log (fim: V3_CHAIN_FIM <motivo>)
A=/root/analise; B=/root/runs/d2-wifi-v3; L=$A/v3-chain.log
log(){ echo "[$(date -u '+%m-%d %H:%M:%S')] $*" >> $L; }
cd $A
log "esperando a rodada ($B)"
until grep -q "### fim" $B/launcher.log 2>/dev/null && ! pgrep -f "d2_wifi_full.sh 36 12" >/dev/null; do sleep 60; done
nd=$(ls $B/{xrce,zenoh}/slice*/DONE 2>/dev/null | wc -l)
log "rodada terminou: $nd/24 fatias aceitas; $(tail -1 $B/tempos.log)"
[ "$nd" = 24 ] || { log "V3_CHAIN_FIM parado: faltam fatias"; exit 1; }
for p in xrce zenoh; do [ -s $B/$p/data/dataset-$p-emu.csv ] || { log "V3_CHAIN_FIM parado: falta o dataset $p da rodada"; exit 1; }; done
log "recapturas"; bash $A/v3_recapturas.sh; rc=$?; log "recapturas rc=$rc: $(tail -1 $A/v3-recapturas.log)"
[ $rc = 0 ] || { log "V3_CHAIN_FIM parado: recapturas"; exit 1; }
log "padding"; bash $A/v3_pad_reprocess.sh; rc=$?; log "padding rc=$rc"
[ $rc = 0 ] || { log "V3_CHAIN_FIM parado: padding"; exit 1; }
log "montagem"; bash $A/v3_finalize.sh > $A/v3-finalize.out 2>&1; rc=$?; log "montagem rc=$rc: $(grep -c REPROVOU $A/docs/analise-d2-wifi/QUALIDADE-v3.md 2>/dev/null) reprovações na conferência"
{ [ $rc = 0 ] || [ $rc = 2 ]; } && [ -s $A/datasets-limpos/D2-wifi/dataset-zenoh.csv ] && [ -s $A/datasets-sem-ruido/D2-wifi/dataset-xrce.csv ] || { log "V3_CHAIN_FIM parado: montagem"; exit 1; }
log "transferência + SHAP"; : > $A/xai3.log; bash $A/v3_xai.sh; rc=$?; log "xai rc=$rc: $(tail -1 $A/xai3.log)"
log "V3_CHAIN_FIM ok"
