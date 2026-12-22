#!/bin/bash
# Incorpora as janelas de Scan recapturadas ao D2-wifi: o resultado passa a ser O D2-wifi (um dataset só).
# Pré-requisito: scan_recapture.sh (xrce e zenoh) e scan_splice_analyze.sh concluídos, aceite APROVADO
# (processing/quality_scanfix.py). A captura original e o cenário de aceite vão para $A/pre-scan/.
set -u
A=/root/analise; W=$A/work-scan; R=/root/testbed-d2wifi/d2-emulation/wifi/runs; NEW=D2-wifi
PRE=$A/pre-scan; LABREL=d2-emulation/runs/d2-wifi-final; UP=$A/datasets-upload/d2-wifi
mkdir -p "$W" "$PRE"; log(){ echo "[$(date -u +%H:%M:%S)] $*" | tee -a "$A/finalize.log"; }
fim(){ log "FINALIZE_FIM $1"; exit "$1"; }
py(){ docker run --rm --cpus 4 --name "analise-$$-$RANDOM" -v $A:$A -v /root/runs:/root/runs:ro -v /root/testbed-d2wifi:/root/testbed-d2wifi:ro -w $A -e PYTHONDONTWRITEBYTECODE=1 --entrypoint "" d2/analysis "$@"; }

if [ -z "${SO_PACOTE:-}" ]; then   # SO_PACOTE=1: pula a montagem e a análise, refaz só a conferência e o pacote
# 0) guarda a captura original e o cenário de aceite; tira os caches que ficariam desatualizados
if [ ! -d $PRE/datasets-sem-ruido/D2-wifi ]; then
  log "guardando a captura original em ${PRE#$A/}"
  for v in limpos sem-ruido; do
    mkdir -p $PRE/datasets-$v
    mv $A/datasets-$v/D2-wifi $PRE/datasets-$v/D2-wifi || fim 1
    mv $A/datasets-$v/D2-wifi-scan $PRE/datasets-$v/D2-wifi-scan || fim 1
  done
  mv $A/docs/analise-d2-wifi $PRE/analise-d2-wifi-original
  mv $A/datasets-upload/d2-wifi $PRE/upload-d2-wifi-original
  mv $A/datasets-upload/d2-wifi-scan $PRE/upload-d2-wifi-scan
fi
rm -rf $A/analysis-cache/*/D2-wifi-xrce $A/analysis-cache/*/D2-wifi-zenoh $A/analysis-cache/*/D2-wifi-scan-xrce $A/analysis-cache/*/D2-wifi-scan-zenoh

# 1) splice (MAC da fatia original, inserção na posição da janela, rótulos ajustados) + limpeza
rm -rf "$A/$LABREL"
for p in xrce zenoh; do
  log "splice $p"
  py python3 processing/splice_windows.py --orig /root/runs/d2-wifi/$p/data/dataset-$p-emu.mitm.csv \
     --orig-labels "/root/runs/d2-wifi/$p/slice*/labels/labels-$p-emu.v.csv" --orig-tz -3 \
     --new $R/scanfix-$p/data/dataset-$p-emu.csv --new-labels $R/scanfix-$p/labels/labels-$p-emu.csv --new-tz 0 \
     --tipo port_scan --rotulo Scan --out $W/dataset-$p-emu.scan.csv --report $W/splice-$p.json \
     --labels-out "$A/$LABREL/$p" 2>&1 | tee -a "$A/finalize.log"
  [ -s $W/dataset-$p-emu.scan.csv ] || { log "ERRO: splice $p não gerou saída"; fim 1; }
  for v in limpos:protocolo sem-ruido:sem-ruido; do
    o=$A/datasets-${v%%:*}/$NEW; mkdir -p $o
    py python3 processing/clean_dataset.py --in $W/dataset-$p-emu.scan.csv --out $o/dataset-$p.csv --scenario D2 \
       --report $o/dataset-$p.report.json --modo ${v#*:} >> "$A/finalize.log" 2>&1 || { log "ERRO: clean $p ${v#*:}"; fim 1; }
    cp $W/splice-$p.json $o/splice-$p.json
  done
  log "ok $p: $(wc -l < $A/datasets-sem-ruido/$NEW/dataset-$p.csv) linhas no sem-ruído"
done
rm -f "$W"/dataset-*.csv
for v in limpos sem-ruido; do cat > $A/datasets-$v/$NEW/LEIA-ME.md <<TXT
# D2-wifi

Cenário emulado com Wi-Fi 802.11g (Mininet-WiFi + mac80211_hwsim): 12 fatias XRCE-DDS e 12 Zenoh,
mesmo cronograma do D1, capturado em 02/12/2026.

## Janelas de Scan recapturadas

Na captura original o nmap ficou em cerca de 970 sondas/s, e o Scan saiu com 0,37x (XRCE-DDS) e 0,32x
(Zenoh) dos fluxos do D1. As 9 janelas de port_scan de cada protocolo foram recapturadas no mesmo dia,
na mesma topologia, com a taxa mínima do nmap fixada (--min-rate: XRCE-DDS $(cat $W/rate-xrce 2>/dev/null)/s, Zenoh $(cat $W/rate-zenoh 2>/dev/null)/s),
e substituem as originais neste dataset. O Scan passou a 0,90x (XRCE-DDS) e 0,99x (Zenoh) do D1.

- Todo fluxo que começa dentro de uma janela de Scan, ataque ou benigno, vem da recaptura.
- Os carimbos de tempo foram deslocados para o horário da janela original; a coluna \`fatia\` e o MAC
  são os da fatia original. Cada janela dura o que durou na recaptura (cerca de 2 min).
- As demais classes são idênticas às da captura original.
- Contagens por janela: splice-xrce.json e splice-zenoh.json (processing/splice_windows.py).
- Aceite e conferência: QUALIDADE.md, no pacote analise_D2-wifi.tgz.
- Rótulos: rodada_D2-wifi.tgz traz os da captura original; os ajustados (fim da janela de Scan) e os
  registros da recaptura estão em scanfix_D2-wifi.tgz.
- Os pcaps da rodada completa contêm as janelas de Scan ORIGINAIS; os das janelas recapturadas estão
  em pcaps-scan_D2-wifi.tgz.
TXT
done

# 2) análise final (mesma composição da análise original: D1, D1-r2, D2, D2-netimpair, D2-wifi)
cd $A && NEW=$NEW OTHER_SCENARIOS="D2 D2-netimpair" LABDIR=$LABREL PY_OPTS="--cpus 4" \
  bash processing/vm_analysis.sh cache analyze >> "$A/finalize.log" 2>&1
[ -s $A/docs/analise-d2-wifi/RESUMO.md ] || { log "ERRO: análise final não gerou RESUMO.md"; fim 1; }

fi

# 3) conferência do dataset final contra o cenário aceito
log "conferência"
py python3 processing/verify_scan_merge.py --root $A --pre pre-scan --labels $LABREL 2>&1 | tee -a "$A/finalize.log"
[ "${PIPESTATUS[0]}" = 0 ] || { log "CONFERÊNCIA REPROVADA: pacote não foi gerado"; fim 2; }

# 4) pacote
NEW=$NEW bash processing/vm_analysis.sh pack >> "$A/finalize.log" 2>&1 || fim 1
S=$W/scanfix; rm -rf $S; mkdir -p $S/recaptura $S/labels-finais $S/logs $S/scripts
for p in xrce zenoh; do
  mkdir -p $S/recaptura/$p
  ( cd $R/scanfix-$p && find . \( -path './labels/*' -o -path './campaigns/*' -o -name '*.campaign.yaml' -o -name '*.log' \
        -o -name 'state.json' -o -name '*-sink.csv' -o -name '*.report.json' \) -type f -print0 | tar --null -cf - -T - ) | tar -xf - -C $S/recaptura/$p
  cp $W/splice-$p.json $S/
done
cp -r $A/$LABREL/. $S/labels-finais/
cp $A/recapture.log $A/scanfix.log $A/finalize.log $A/scanrate-*.log $A/scanfix-*.yaml $A/scanfix-*.run.log $S/logs/ 2>/dev/null
cp $A/scan_*.sh $A/processing/splice_windows.py $A/processing/quality_scanfix.py $A/processing/verify_scan_merge.py $A/orchestrator_emu.scanrate.py $S/scripts/ 2>/dev/null
cp -r $A/docs/analise-d2-wifi-scan $S/aceite-analise
tar -czf $UP/scanfix_D2-wifi.tgz -C $W scanfix || fim 1
tar -czf $UP/pcaps-scan_D2-wifi.tgz -C $R scanfix-xrce/capture/xrce.pcap scanfix-zenoh/capture/zenoh.pcap || log "AVISO: pcaps da recaptura não empacotados"
( cd $UP && sha256sum *.zip *.tgz *.tar > SHA256SUMS.txt && ls -la ) | tee -a "$A/finalize.log"
fim 0
