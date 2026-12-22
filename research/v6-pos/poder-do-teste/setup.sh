#!/bin/bash
# Estrutura da trilha na Linode: ANALYSIS_ROOT próprio com LINKS (só leitura) para os CSV e os preparos da abertura.
set -eu
P=/root/analise/v6-abertura/pos/st2/poder-do-teste; R=$P/root; A=/root/analise
mkdir -p $R/datasets-limpos/D2-wifi-v6z $R/xai/prep-split20261210 $R/xai/prep-ctx-v6 $P/out $P/logs
for s in D1-v6 D1-r2 D2-wifi-v6f D3-wifi-v6f D2 D2-netimpair D2-wifi D3-wifi; do ln -sfn $A/datasets-limpos/$s $R/datasets-limpos/$s; done
for s in D1-v6 D1-r2 D2-wifi-v6f D3-wifi-v6f; do
  for p in xrce zenoh; do for e in parquet json janelas.csv; do ln -sfn $A/xai/prep-split20261210/${s}_$p.$e $R/xai/prep-split20261210/${s}_$p.$e; done; done
  for e in parquet json; do ln -sfn $A/xai/prep-ctx-v6/${s}_xrce.$e $R/xai/prep-ctx-v6/${s}_xrce.$e; done
done
ls -la $R/datasets-limpos $R/xai/prep-split20261210 $R/xai/prep-ctx-v6 | head -60
