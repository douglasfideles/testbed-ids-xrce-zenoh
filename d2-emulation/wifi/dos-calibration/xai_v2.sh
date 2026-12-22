#!/bin/bash
# Rodada de transferência + SHAP com o D2-wifi final (padding de 60 B + DoS-Heavy do Zenoh recapturado).
#   Parte A: 8 classes, igual à rodada anterior (docs/transferencia-d2-wifi), para o antes x depois.
#   Parte B: DoS-Heavy e DoS-Light como uma classe no treino, na avaliação e no SHAP (XAI_MERGE_DOS=1).
# Saída: docs/transferencia-d2-wifi-v2 (A) e docs/transferencia-d2-wifi-v2/dos-unido (B). Log: xai2.log (fim: XAI2_FIM).
set -u
A=/root/analise; O=docs/transferencia-d2-wifi-v2; OB=$O/dos-unido; OLD=docs/transferencia-d2-wifi; SC="D1 D2-wifi D2 D1-r2"
log(){ echo "[$(date -u +%H:%M:%S)] $*" >> $A/xai2.log; }
run(){ docker run --rm --name "analise-xai-$1-$$" -v $A:$A -w $A -e ANALYSIS_ROOT=$A -e PYTHONDONTWRITEBYTECODE=1 -e MPLBACKEND=Agg ${2:-} --entrypoint "" d2/xai python3 -W ignore -u "${@:3}"; }
junta(){ # $1 = dir de saída com _xrce e _zenoh
  run merge "" -c "
import json, pandas as pd
O='$1'
pd.concat([pd.read_csv(f'{O}/_{p}/metricas.csv') for p in ('xrce','zenoh')]).to_csv(f'{O}/metricas.csv', index=False)
cm={}
[cm.update(json.load(open(f'{O}/_{p}/matrizes_confusao.json'))) for p in ('xrce','zenoh')]
json.dump(cm, open(f'{O}/matrizes_confusao.json','w'))
" >> xai2.log 2>&1
  cp $1/_xrce/versoes-train.json $1/versoes-train.json; }
cd $A; mkdir -p $O $OB xai2-logs
[ -s datasets-limpos/D2-wifi/dataset-zenoh.csv ] && [ -d pre-pad/datasets-limpos/D2-wifi ] || { log "ERRO: o D2-wifi final não está no lugar"; echo "XAI2_FIM 1" >> xai2.log; exit 1; }
# modelos da rodada anterior: procedência
[ -d pre-pad/xai-models ] || { mv xai/models pre-pad/xai-models; mv xai/models-grupo pre-pad/xai-models-grupo; }

log "preparo do D2-wifi (os outros cenários não mudaram)"
run prep "" processing/transfer_xai.py prep --scenarios D2-wifi --force > xai2-logs/prep.log 2>&1 || { log "ERRO no preparo"; echo "XAI2_FIM 1" >> xai2.log; exit 1; }
G="-e XAI_FAMILY=sem-ruido -e XAI_XRCE_57=1 -e XAI_TAG=grupo"
run gp "$G" -c "
import sys; sys.path.insert(0,'processing'); import transfer_xai as t
i=t.prep_one('D2-wifi','xrce',True); print('D2-wifi', i['linhas'], i['treino'], i['teste'], i['janelas_treino'], i['janelas_teste'], i['fluxos_por_classe'])" > xai2-logs/prep-grupo.log 2>&1 || log "ERRO prep do grupo"

# ---------------- Parte A: 8 classes
log "A: treino (os dois protocolos lado a lado)"
for p in xrce zenoh; do run a$p "-e XAI_JOBS=3" processing/transfer_xai.py train --scenarios $SC --protos $p --out $O/_$p > xai2-logs/train-$p.log 2>&1 & done; wait
grep -q TREINO_FIM xai2-logs/train-xrce.log && grep -q TREINO_FIM xai2-logs/train-zenoh.log || { log "ERRO no treino A"; echo "XAI2_FIM 1" >> xai2.log; exit 1; }
junta $O
log "A: shap"
run shap "" processing/transfer_xai.py shap --scenarios $SC --out $O > xai2-logs/shap.log 2>&1 || log "AVISO: shap A falhou"
log "A: antes x depois"
run ad "-e PYTHONPATH=$A/processing" processing/compare_rounds.py --old $OLD --new $O --out $O/ANTES-DEPOIS.md --old-name "captura (02/12)" --new-name "padding + DoS-Heavy" > xai2-logs/antes-depois.log 2>&1 || log "AVISO: antes x depois falhou"
log "A_PARCIAL: tabelas principais prontas"
log "A: sementes extras (XGBoost, conjunto A)"
for sd in 1 2; do
  for p in xrce zenoh; do run s$sd$p "-e XAI_JOBS=3 -e XAI_MODEL_SEED=$sd" processing/transfer_xai.py train --scenarios $SC --protos $p --models xgb --fsets A --out $O/seeds/s$sd-$p > xai2-logs/seed$sd-$p.log 2>&1 & done; wait
  mkdir -p $O/seeds/s$sd
  run m$sd "" -c "
import pandas as pd
pd.concat([pd.read_csv('$O/seeds/s$sd-'+p+'/metricas.csv') for p in ('xrce','zenoh')]).to_csv('$O/seeds/s$sd/metricas.csv', index=False)" >> xai2.log 2>&1
done
log "A: configuração do grupo (sem-ruído, 57 features, XRCE-DDS)"
run gt "$G" processing/transfer_xai.py train --scenarios $SC --protos xrce --fsets A --out $O/config-grupo > xai2-logs/grupo-train.log 2>&1 || log "ERRO treino do grupo"
log "A: entregas no formato de 24/11 e relatório"
run ent "" processing/entregas_2411.py --out $O --ref D1 --new D2-wifi --only codex > xai2-logs/entregas.log 2>&1 || log "ERRO entregas A"
run rep "" processing/report_transfer_xai.py $O --ref D1 --new D2-wifi --others D2 --floor D1-r2 --scores docs/analise-d2-wifi/scores.csv --prev agentes/codex/metricas.csv > xai2-logs/report.log 2>&1 || log "ERRO relatório A"
log "A_FIM"

# ---------------- Parte B: DoS unido
M="-e XAI_MERGE_DOS=1"
log "B: treino com DoS unido"
for p in xrce zenoh; do run b$p "-e XAI_JOBS=3 $M" processing/transfer_xai.py train --scenarios $SC --protos $p --out $OB/_$p > xai2-logs/dos1-train-$p.log 2>&1 & done; wait
if grep -q TREINO_FIM xai2-logs/dos1-train-xrce.log && grep -q TREINO_FIM xai2-logs/dos1-train-zenoh.log; then
  junta $OB
  log "B: shap"
  run shapb "$M" processing/transfer_xai.py shap --scenarios $SC --out $OB > xai2-logs/dos1-shap.log 2>&1 || log "AVISO: shap B falhou"
  log "B: configuração do grupo"
  run gtb "$G $M" processing/transfer_xai.py train --scenarios $SC --protos xrce --fsets A --out $OB/config-grupo > xai2-logs/dos1-grupo-train.log 2>&1 || log "ERRO treino do grupo B"
  log "B: entregas e relatório"
  run entb "$M" processing/entregas_2411.py --out $OB --ref D1 --new D2-wifi --only codex > xai2-logs/dos1-entregas.log 2>&1 || log "ERRO entregas B"
  run repb "$M" processing/report_transfer_xai.py $OB --ref D1 --new D2-wifi --others D2 --floor D1-r2 --scores docs/analise-d2-wifi/scores.csv > xai2-logs/dos1-report.log 2>&1 || log "ERRO relatório B"
else log "ERRO no treino B"; fi
rm -rf $O/_xrce $O/_zenoh $OB/_xrce $OB/_zenoh $O/seeds/s?-xrce $O/seeds/s?-zenoh
mkdir -p $O/logs; cp xai2-logs/*.log xai2.log $O/logs/ 2>/dev/null
tar -czf datasets-upload/transferencia-d2-wifi-v2.tgz -C docs transferencia-d2-wifi-v2
log "fim"; echo "XAI2_FIM 0" >> xai2.log
