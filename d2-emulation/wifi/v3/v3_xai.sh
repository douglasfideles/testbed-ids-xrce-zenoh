#!/bin/bash
# Rodada de transferência + SHAP com o D2-wifi da rodada v3 (atraso de descida no DiscoveryFlood, anúncio do broker).
#   Parte A: 8 classes, igual às rodadas anteriores, para o antes x depois (antes = docs/transferencia-d2-wifi-v2).
#   Parte B: DoS-Heavy e DoS-Light como uma classe no treino, na avaliação e no SHAP (XAI_MERGE_DOS=1).
# Saída: docs/transferencia-d2-wifi-v3 (A) e .../dos-unido (B). Log: xai3.log (fim: XAI3_FIM <rc>).
set -u
A=/root/analise; O=docs/transferencia-d2-wifi-v3; OB=$O/dos-unido; OLD=docs/transferencia-d2-wifi-v2; SC="D1 D2-wifi D2 D1-r2"
LG=xai3-logs
log(){ echo "[$(date -u +%H:%M:%S)] $*" >> $A/xai3.log; }
run(){ docker run --rm --name "analise-xai-$1-$$" -v $A:$A -w $A -e ANALYSIS_ROOT=$A -e PYTHONDONTWRITEBYTECODE=1 -e MPLBACKEND=Agg ${2:-} --entrypoint "" d2/xai python3 -W ignore -u "${@:3}"; }
junta(){ # $1 = dir de saída com _xrce e _zenoh
  run merge "" -c "
import json, pandas as pd
O='$1'
pd.concat([pd.read_csv(f'{O}/_{p}/metricas.csv') for p in ('xrce','zenoh')]).to_csv(f'{O}/metricas.csv', index=False)
cm={}
[cm.update(json.load(open(f'{O}/_{p}/matrizes_confusao.json'))) for p in ('xrce','zenoh')]
json.dump(cm, open(f'{O}/matrizes_confusao.json','w'))
" >> xai3.log 2>&1
  cp $1/_xrce/versoes-train.json $1/versoes-train.json; }
cd $A; mkdir -p $O $OB $LG
[ -s datasets-limpos/D2-wifi/dataset-zenoh.csv ] && [ -d pre-v3/datasets-limpos/D2-wifi ] || { log "ERRO: o D2-wifi da rodada v3 não está no lugar"; echo "XAI3_FIM 1" >> xai3.log; exit 1; }
# modelos da rodada anterior: procedência
if [ ! -d pre-v3/xai-models ]; then for m in models models-grupo models-dos1 models-grupo-dos1; do [ -d xai/$m ] && mv xai/$m pre-v3/xai-$m; done; fi

log "preparo do D2-wifi (os outros cenários não mudaram)"
run prep "" processing/transfer_xai.py prep --scenarios D2-wifi --force > $LG/prep.log 2>&1 || { log "ERRO no preparo"; echo "XAI3_FIM 1" >> xai3.log; exit 1; }
G="-e XAI_FAMILY=sem-ruido -e XAI_XRCE_57=1 -e XAI_TAG=grupo"
run gp "$G" -c "
import sys; sys.path.insert(0,'processing'); import transfer_xai as t
i=t.prep_one('D2-wifi','xrce',True); print('D2-wifi', i['linhas'], i['treino'], i['teste'], i['janelas_treino'], i['janelas_teste'], i['fluxos_por_classe'])" > $LG/prep-grupo.log 2>&1 || log "ERRO prep do grupo"

# ---------------- Parte A: 8 classes
log "A: treino (os dois protocolos lado a lado)"
for p in xrce zenoh; do run a$p "-e XAI_JOBS=3" processing/transfer_xai.py train --scenarios $SC --protos $p --out $O/_$p > $LG/train-$p.log 2>&1 & done; wait
grep -q TREINO_FIM $LG/train-xrce.log && grep -q TREINO_FIM $LG/train-zenoh.log || { log "ERRO no treino A"; echo "XAI3_FIM 1" >> xai3.log; exit 1; }
junta $O
log "A: shap"
run shap "" processing/transfer_xai.py shap --scenarios $SC --out $O > $LG/shap.log 2>&1 || log "AVISO: shap A falhou"
log "A: antes x depois"
run ad "-e PYTHONPATH=$A/processing" processing/compare_rounds.py --old $OLD --new $O --out $O/ANTES-DEPOIS.md --old-name "rodada de 02/12 (final)" --new-name "rodada v3" > $LG/antes-depois.log 2>&1 || log "AVISO: antes x depois falhou"
log "A_PARCIAL: tabelas principais prontas"
log "A: configuração do grupo (sem-ruído, 57 features, XRCE-DDS)"
run gt "$G" processing/transfer_xai.py train --scenarios $SC --protos xrce --fsets A --out $O/config-grupo > $LG/grupo-train.log 2>&1 || log "ERRO treino do grupo"

# ---------------- Parte B: DoS unido (a métrica combinada com o grupo; vem antes das sementes)
M="-e XAI_MERGE_DOS=1"
log "B: treino com DoS unido"
for p in xrce zenoh; do run b$p "-e XAI_JOBS=3 $M" processing/transfer_xai.py train --scenarios $SC --protos $p --out $OB/_$p > $LG/dos1-train-$p.log 2>&1 & done; wait
if grep -q TREINO_FIM $LG/dos1-train-xrce.log && grep -q TREINO_FIM $LG/dos1-train-zenoh.log; then
  junta $OB
  log "B: configuração do grupo"
  run gtb "$G $M" processing/transfer_xai.py train --scenarios $SC --protos xrce --fsets A --out $OB/config-grupo > $LG/dos1-grupo-train.log 2>&1 || log "ERRO treino do grupo B"
  log "B_PARCIAL: tabelas com DoS unido e configuração do grupo prontas"
  log "B: shap"
  run shapb "$M" processing/transfer_xai.py shap --scenarios $SC --out $OB > $LG/dos1-shap.log 2>&1 || log "AVISO: shap B falhou"
  run adb "-e PYTHONPATH=$A/processing $M" processing/compare_rounds.py --old $OLD/dos-unido --new $OB --out $OB/ANTES-DEPOIS.md --old-name "rodada de 02/12 (final)" --new-name "rodada v3" > $LG/dos1-antes-depois.log 2>&1 || log "AVISO: antes x depois B falhou"
  log "B: entregas e relatório"
  run entb "$M" processing/entregas_2411.py --out $OB --ref D1 --new D2-wifi --only codex > $LG/dos1-entregas.log 2>&1 || log "ERRO entregas B"
  run repb "$M" processing/report_transfer_xai.py $OB --ref D1 --new D2-wifi --others D2 --floor D1-r2 --scores docs/analise-d2-wifi/scores.csv > $LG/dos1-report.log 2>&1 || log "ERRO relatório B"
else log "ERRO no treino B"; fi

# ---------------- Parte A, complemento: entregas, relatório e sementes extras
log "A: entregas no formato de 24/11 e relatório"
run ent "" processing/entregas_2411.py --out $O --ref D1 --new D2-wifi --only codex > $LG/entregas.log 2>&1 || log "ERRO entregas A"
log "A: sementes extras (XGBoost, conjunto A)"
for sd in 1 2; do
  for p in xrce zenoh; do run s$sd$p "-e XAI_JOBS=3 -e XAI_MODEL_SEED=$sd" processing/transfer_xai.py train --scenarios $SC --protos $p --models xgb --fsets A --out $O/seeds/s$sd-$p > $LG/seed$sd-$p.log 2>&1 & done; wait
  mkdir -p $O/seeds/s$sd
  run m$sd "" -c "
import pandas as pd
pd.concat([pd.read_csv('$O/seeds/s$sd-'+p+'/metricas.csv') for p in ('xrce','zenoh')]).to_csv('$O/seeds/s$sd/metricas.csv', index=False)" >> xai3.log 2>&1
done
run rep "" processing/report_transfer_xai.py $O --ref D1 --new D2-wifi --others D2 --floor D1-r2 --scores docs/analise-d2-wifi/scores.csv --prev agentes/codex/metricas.csv > $LG/report.log 2>&1 || log "ERRO relatório A"
log "A_FIM"
mkdir -p $O/logs; cp $LG/*.log xai3.log $O/logs/ 2>/dev/null
tar -czf datasets-upload/transferencia-d2-wifi-v3.tgz --exclude='_xrce' --exclude='_zenoh' --exclude='s?-xrce' --exclude='s?-zenoh' -C docs transferencia-d2-wifi-v3
# intermediários por protocolo (já juntados acima); caminhos literais
rm -rf docs/transferencia-d2-wifi-v3/_xrce docs/transferencia-d2-wifi-v3/_zenoh docs/transferencia-d2-wifi-v3/dos-unido/_xrce docs/transferencia-d2-wifi-v3/dos-unido/_zenoh
rm -rf docs/transferencia-d2-wifi-v3/seeds/s1-xrce docs/transferencia-d2-wifi-v3/seeds/s1-zenoh docs/transferencia-d2-wifi-v3/seeds/s2-xrce docs/transferencia-d2-wifi-v3/seeds/s2-zenoh
log "fim"; echo "XAI3_FIM 0" >> xai3.log
