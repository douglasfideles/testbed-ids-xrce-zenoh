#!/bin/bash
# Testes do item 9 (transfer_xai.py) na Linode (host de análise), em /root/v6-c4, contêiner d2/xai.
# Lê /root/analise/datasets-limpos (só leitura); escreve só em /root/v6-c4.
set -u
B=/root/v6-c4
cd $B
for r in r-orig r-new; do
  mkdir -p $B/$r/processing
  ln -sfn /root/analise/datasets-limpos $B/$r/datasets-limpos
  ln -sfn /root/analise/datasets-sem-ruido $B/$r/datasets-sem-ruido
done
cp $B/transfer_xai.py.orig-v6 $B/r-orig/processing/transfer_xai.py
cp $B/transfer_xai.py $B/r-new/processing/transfer_xai.py
SC="D1-proto-par D1-proto-impar"
D="docker run --rm --cpus 4 -e XAI_JOBS=4 -e XAI_WIN_GAP_MS=150000 -v $B:$B -v /root/analise:/root/analise:ro -w $B"
run() { local root=$1; shift; $D -e ANALYSIS_ROOT=$B/$root "$@"; }

echo "### T1: sem variáveis, prep + train (xgb, rf; A) orig × novo"
for r in r-orig r-new; do
  run $r d2/xai python $B/$r/processing/transfer_xai.py prep --scenarios $SC
  run $r d2/xai python $B/$r/processing/transfer_xai.py train --scenarios $SC --models xgb rf --fsets A --out t1
done
for f in xai/prep/D1-proto-par_xrce.json xai/prep/D1-proto-impar_zenoh.json t1/metricas.csv t1/matrizes_confusao.json; do
  cmp -s r-orig/$f r-new/$f && echo "IGUAL $f" || echo "DIFERENTE $f"
done
$D d2/xai python -c "
import pandas as pd
for s in ['D1-proto-par','D1-proto-impar']:
  for p in ['xrce','zenoh']:
    a=pd.read_parquet('$B/r-orig/xai/prep/'+s+'_'+p+'.parquet'); b=pd.read_parquet('$B/r-new/xai/prep/'+s+'_'+p+'.parquet')
    print('parquet', s, p, 'IGUAL' if a.equals(b) else 'DIFERENTE', len(a))"
ls r-new/xai/prep/ | grep -c janelas && echo "ERRO: janelas.csv sem XAI_SPLIT_SEED" || echo "ok: nenhum janelas.csv sem XAI_SPLIT_SEED"
ls r-new/xai

echo "### T2: XAI_SPLIT_SEED=20261123 (= padrão) dá o mesmo parquet"
run r-new -e XAI_SPLIT_SEED=20261123 d2/xai python $B/r-new/processing/transfer_xai.py prep --scenarios $SC
$D d2/xai python -c "
import pandas as pd
a=pd.read_parquet('$B/r-orig/xai/prep/D1-proto-par_zenoh.parquet'); b=pd.read_parquet('$B/r-new/xai/prep/D1-proto-par_zenoh.parquet')
print('parquet seed explícita', 'IGUAL' if a.equals(b) else 'DIFERENTE')"

echo "### T3: XAI_SPLIT_SEED=20261210: pasta própria, janelas.csv, subcomando janelas"
run r-new -e XAI_SPLIT_SEED=20261210 d2/xai python $B/r-new/processing/transfer_xai.py prep --scenarios $SC
run r-new -e XAI_SPLIT_SEED=20261210 d2/xai python $B/r-new/processing/transfer_xai.py janelas --scenarios D1-proto-par --split train --out t3/janelas-cal-par.csv
run r-new d2/xai python $B/r-new/processing/transfer_xai.py janelas --scenarios D1-proto-par --out t3/x.csv; echo "rc sem semente=$? (esperado 1)"
ls r-new/xai
$D d2/xai python -c "
import pandas as pd, json
for p in ['xrce','zenoh']:
  w=pd.read_csv('$B/r-new/xai/prep-split20261210/D1-proto-par_'+p+'.janelas.csv')
  d=pd.read_parquet('$B/r-new/xai/prep-split20261210/D1-proto-par_'+p+'.parquet')
  o=pd.read_parquet('$B/r-new/xai/prep/D1-proto-par_'+p+'.parquet')
  tw=set(w[w.split=='train'].janela); ew=set(w[w.split=='test'].janela)
  print(p,'janelas',len(w),'treino',len(tw),'teste',len(ew),'interseção',len(tw&ew),
        'fluxos_csv==parquet',int(w.fluxos.sum())==len(d),
        'mesmas janelas que o split antigo', set(d.janela)==set(o.janela),
        'split mudou em', int((d.split!=o.split).sum()),'fluxos')
  i=json.load(open('$B/r-new/xai/prep-split20261210/D1-proto-par_'+p+'.json')); print('  info.semente_split', i.get('semente_split'))
print(pd.read_csv('$B/r-new/t3/janelas-cal-par.csv').head(3).to_string())"

echo "### T4: XAI_TEST_SCENARIO_WHOLE"
run r-new -e XAI_SPLIT_SEED=20261210 -e XAI_TEST_SCENARIO_WHOLE=D1-proto-impr d2/xai python $B/r-new/processing/transfer_xai.py train --scenarios $SC --models xgb --fsets A --out t4err; echo "rc nome errado=$? (esperado 1)"
run r-new -e XAI_SPLIT_SEED=20261210 -e XAI_TEST_SCENARIO_WHOLE=D1-proto-impar d2/xai python $B/r-new/processing/transfer_xai.py train --scenarios $SC --models xgb --fsets A --out t4
run r-new -e XAI_SPLIT_SEED=20261210 d2/xai python $B/r-new/processing/transfer_xai.py train --scenarios $SC --models xgb --fsets A --out t4; echo "rc misturar=$? (esperado 1)"
run r-new -e XAI_SPLIT_SEED=20261210 d2/xai python $B/r-new/processing/transfer_xai.py train --scenarios $SC --models xgb --fsets A --out t4split
$D d2/xai python -c "
import pandas as pd
m=pd.read_csv('$B/r-new/t4/metricas.csv'); s=pd.read_csv('$B/r-new/t4split/metricas.csv')
tot={(sc,p):len(pd.read_parquet('$B/r-new/xai/prep-split20261210/'+sc+'_'+p+'.parquet')) for sc in ['D1-proto-par','D1-proto-impar'] for p in ['xrce','zenoh']}
te={(sc,p):int((pd.read_parquet('$B/r-new/xai/prep-split20261210/'+sc+'_'+p+'.parquet').split=='test').sum()) for sc in ['D1-proto-par','D1-proto-impar'] for p in ['xrce','zenoh']}
mm=m[m.classe=='macro']; ss=s[s.classe=='macro']
for _,r in mm.iterrows():
  esp = tot[(r.teste,r.protocolo)] if r.teste_inteiro else te[(r.teste,r.protocolo)]
  r2 = ss[(ss.protocolo==r.protocolo)&(ss.avaliacao==r.avaliacao)].iloc[0]
  print(r.protocolo, r.avaliacao, 'inteiro' if r.teste_inteiro else 'split', 'n_teste', r.n_teste, 'esperado', esp, 'OK' if r.n_teste==esp else 'ERRO',
        'F1 %.4f (split: %.4f, n %d)'%(r.f1, r2.f1, r2.n_teste))"
cat r-new/t4/versoes-train.json | head -12
echo "### FIM"
