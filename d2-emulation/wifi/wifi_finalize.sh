#!/bin/bash
# =====================================================================
# wifi_finalize.sh — finalização de UMA rodada de cenário (chamado pelo wifi_round.sh, ou à mão).
#
#   [PY='python3'] [LABEL_TZ=0] wifi_finalize.sh <cenario.env> <base_dir>
#
# Cadeia (um protocolo, o do cenário):
#   1. padding Ethernet em cada fatia das duas passagens (process_emu.sh PAD_FRAMES=1 -> data-pad);
#   2. junção das fatias com padding da passagem A (contenção) -> dataset "orig" (merge_slices.py);
#   3. junção da passagem B (meio desligado) num par dataset+rótulos ordenado (concat_recap.py),
#      usado como "recaptura" (--new) do splice;
#   4. para cada linha de SPLICE_SPECS (tipo|Attack_Type|rotulo_janela|vizinho|vizinho_max), troca
#      no "orig" as janelas daquela classe pelas da passagem B (splice_windows.py), encadeando;
#   5. limpeza nos dois modos -> datasets-{limpos,sem-ruido}/<DATASET_NAME>/dataset-<proto>.csv.
#
# Sem FLOOD_ROTULOS/SPLICE_SPECS: pula 3-4 e o "orig" já é o dataset final (regressão/P1).
# PY permite rodar o Python dentro de um contêiner na VM (ex.: PY='docker run ... d2/analysis').
# Falha ALTO em qualquer divergência (contagem de janelas etc.): nada de dataset silenciosamente torto.
#
# v6 (PLANO-V6 2.3 item 4 e 3.1):
#   2b. relabel_mitm.py no "orig" antes do splice (como o v3_finalize.sh), com conferência: o esperado
#       no emulado é 0 rerrotulados; se der mais que RELABEL_MITM_MAX (padrão 0), a finalização PARA.
#       RELABEL_MITM=0 pula o passo (como até a v5). Com 0 rerrotulados o dataset sai byte a byte igual.
#   3.  se a passagem compacta tiver o fix de bordas (post_compact.sh -> <fonte>/<p>/fix/flood-<classe>.csv),
#       o --new do splice é o arquivo da classe; e o splice confere "inseridos" DO PRÓPRIO rótulo (> 0).
#   KEEP_VPCAP=0: depois que o data-pad de uma fatia existe, apaga capture/<p>.v.pcap (fica o cru e o .v.pad).
#   manifesto: <base>/MANIFEST-v6-<p>.json (host, kernel, CPU, hipervisor, sentinela de congelamento,
#       aceite por fatia, md5 do código, imagens, wmediumd, sha256 do cenário e do PREREG), copiado para
#       datasets-{limpos,sem-ruido}/<DATASET_NAME>/. MANIFEST_V6=0 desliga.
# =====================================================================
set -u
HERE=$(cd "$(dirname "$0")" && pwd); D2=$(dirname "$HERE"); REPO=$(dirname "$D2")
SCN=${1:?uso: wifi_finalize.sh <cenario.env> <base_dir>}; BASE=${2:?base_dir}
[ -f "$SCN" ] || { echo "ERRO: cenário não encontrado: $SCN"; exit 1; }
BASE=$(cd "$BASE" && pwd)
PY=${PY:-}   # prefixo opcional (ex.: 'docker run ... d2/analysis'); vazio = python3 do host
LABEL_TZ=${LABEL_TZ:-0}
CONCAT="$HERE/v4/linode/concat_recap.py"
set -a; source "$SCN"; set +a
P=${PROTO:?}; NNODES=${NNODES:-3}; SPAN=${SPAN:?}; NSLICES=${NSLICES:?}
DATASET_NAME=${DATASET_NAME:?o cenário precisa definir DATASET_NAME (ex.: NetSecBed-wifi)}
CLEAN_SCENARIO=${CLEAN_SCENARIO:-D2}
ipb() { [ "$P" = xrce ] && echo 10.0.0 || echo 10.0.1; }
IPB=$(ipb)
SEG_H=$(python3 -c "print($SPAN/$NSLICES)")
W="$BASE/work"; mkdir -p "$W"
FL="$BASE/finalize.log"; log() { echo "[$(date -u +%H:%M:%S)] $*" | tee -a "$FL"; }
die() { log "ERRO: $*"; echo "WIFI_FINALIZE_FIM 1"; exit 1; }
# Trava manual: <base>/HOLD_FINALIZE segura a finalização (ex.: passagem de contenção a refazer).
[ -f "$BASE/HOLD_FINALIZE" ] && { log "finalização SEGURA por $BASE/HOLD_FINALIZE: $(cat "$BASE/HOLD_FINALIZE")"; echo "WIFI_FINALIZE_FIM 2"; exit 2; }

# escolhe labels-<p>-emu.v.csv se existir, senão labels-<p>-emu.csv (glob p/ o splice)
lab_glob() { local d=$1; local v="$d/slice*[0-9]/labels/labels-$P-emu.v.csv";
  compgen -G "$v" >/dev/null 2>&1 && echo "$v" || echo "$d/slice*[0-9]/labels/labels-$P-emu.csv"; }
lab_file() { local R=$1; [ -s "$R/labels/labels-$P-emu.v.csv" ] && echo "$R/labels/labels-$P-emu.v.csv" || echo "$R/labels/labels-$P-emu.csv"; }

pad_slices() { # $1 = dir da passagem (.../$P)
  local dir=$1 R
  for R in "$dir"/slice*[0-9]; do
    [ -d "$R" ] || continue
    [ -s "$R/data-pad/dataset-$P-emu.csv" ] && continue
    RUNDIR="$R" IPB="$IPB" PAD_FRAMES=1 DATA_SUB=data-pad "$D2/process_emu.sh" "$P" \
      > "$R/process-pad.log" 2>&1 || die "padding falhou em $R (ver $R/process-pad.log)"
  done
  [ "${KEEP_VPCAP:-1}" = 0 ] && drop_vpcap "$dir"/slice*[0-9]
  return 0
}
drop_vpcap() { # v6 KEEP_VPCAP=0: apaga <R>/capture/<p>.v.pcap de cada R que já tem data-pad
  local R n=0 b=0
  for R in "$@"; do
    [ -f "$R/capture/$P.v.pcap" ] && [ -s "$R/data-pad/dataset-$P-emu.csv" ] && [ -s "$R/capture/$P.v.pad.pcap" ] || continue
    b=$((b + $(stat -c %s "$R/capture/$P.v.pcap"))); rm -f "$R/capture/$P.v.pcap" && n=$((n + 1))
  done
  [ "$n" = 0 ] || log "KEEP_VPCAP=0: $n arquivo(s) $P.v.pcap apagado(s), $((b / 1048576)) MB"
}
merge_pad() { # $1 = dir da passagem, $2 = csv de saída
  local dir=$1 out=$2 i f args=()
  for i in $(seq 1 "$NSLICES"); do
    f="$dir/slice$i/data-pad/dataset-$P-emu.csv"; [ -s "$f" ] && args+=("$i=$f")
  done
  [ ${#args[@]} -gt 0 ] || die "nenhuma fatia com padding em $dir"
  python3 "$D2/merge_slices.py" "$P" "$out" "${args[@]}" 2>&1 | tee -a "$FL" || die "merge_slices em $dir"
}

MAIN="$BASE/main/$P"; FLOODD="$BASE/flood/$P"
[ -d "$MAIN" ] || die "falta a passagem de contenção: $MAIN"
log "### finalize $DATASET_NAME / $P  (SPAN=${SPAN}h NSLICES=$NSLICES seg=${SEG_H}h LABEL_TZ=$LABEL_TZ)"

# 1-2) padding + junção da passagem de contenção -> orig
log "padding + junção (contenção)"
pad_slices "$MAIN"
ORIG="$W/orig-$P.csv"; merge_pad "$MAIN" "$ORIG"
ORIG_LAB=$(lab_glob "$MAIN")

# 2b) v6: relabel do MitM no orig (conferência: esperado 0 no emulado)
if [ "${RELABEL_MITM:-1}" != 0 ]; then
  log "relabel_mitm.py no orig (atacante $IPB.102; máximo aceito ${RELABEL_MITM_MAX:-0})"
  $PY python3 "$REPO/processing/relabel_mitm.py" --in "$ORIG" --out "$W/orig-$P.mitm.csv" --attacker "$IPB.102" \
    --report "$W/orig-$P.mitm.report.json" 2>&1 | tee -a "$FL"
  [ "${PIPESTATUS[0]}" = 0 ] && [ -s "$W/orig-$P.mitm.csv" ] || die "relabel_mitm falhou"
  nmitm=$(python3 -c "import json,sys; print(json.load(open(sys.argv[1]))['rerrotulados_Benign_para_MitM'])" "$W/orig-$P.mitm.report.json" 2>/dev/null)
  [ -n "$nmitm" ] || die "relabel_mitm sem relatório ($W/orig-$P.mitm.report.json)"
  log "    relabel_mitm: $nmitm fluxo(s) Benign -> MitM"
  [ "$nmitm" -le "${RELABEL_MITM_MAX:-0}" ] || die "relabel_mitm rerrotulou $nmitm fluxos (esperado <= ${RELABEL_MITM_MAX:-0}; ver $W/orig-$P.mitm.report.json). Investigar antes de aceitar; RELABEL_MITM_MAX=$nmitm aceita"
  ORIG="$W/orig-$P.mitm.csv"
fi

# 3) capturas compactas (PILOT, uma BSS, janelas back-to-back na ordem da campanha) usadas como
#    "recaptura" (--new) do splice, sem concat_recap. Fontes: flood (meio desligado, FLOOD_ROTULOS)
#    e recap (meio normal, RECAP_ROTULOS — reparo de uma classe). O 6º campo do spec escolhe a fonte.
# fuso dos rótulos: os *.v.csv estão no tempo VIRTUAL da campanha (UTC-3, como o D1); os *.csv
# crus estão no relógio da VM (UTC, ou LABEL_TZ). Errar isto desloca as janelas 3 h e o splice
# remove benigno do lugar errado e não insere nada (aconteceu na 1ª finalização do XRCE, 05/12).
tz_of() { case "$1" in *.v.csv) echo -3;; *) echo "$LABEL_TZ";; esac; }
src_pair() { # $1 = flood|recap  [$2 = classe] -> ecoa "dataset|labels" (faz o padding se faltar)
  local d="$BASE/$1/$P"
  [ -d "$d/capture" ] || die "spec pede a fonte '$1' mas falta a captura: $d/capture"
  if [ ! -s "$d/data-pad/dataset-$P-emu.csv" ]; then
    log "padding ($1, captura única)" >&2
    RUNDIR="$d" IPB="$IPB" PAD_FRAMES=1 DATA_SUB=data-pad "$D2/process_emu.sh" "$P" \
      > "$d/process-pad.log" 2>&1 || die "padding de $1 falhou (ver $d/process-pad.log)"
  fi
  [ "${KEEP_VPCAP:-1}" = 0 ] && drop_vpcap "$d" >&2
  local l; l=$(lab_file "$d")
  [ -s "$d/data-pad/dataset-$P-emu.csv" ] && [ -s "$l" ] || die "fonte $1 sem dataset/rótulos"
  # v6: passagem com mais de uma classe -> arquivo da classe com as bordas corrigidas (post_compact.sh)
  if [ -n "${2:-}" ] && [ -s "$d/fix/flood-$2.csv" ]; then
    log "    fonte $1: usando fix/flood-$2.csv (bordas corrigidas)" >&2
    echo "$d/fix/flood-$2.csv|$l"; return 0
  fi
  if [ -n "${2:-}" ] && [ -f "$d/fix/fix-flood-labels.json" ]; then
    die "fonte $1 tem fix/ mas não tem fix/flood-$2.csv (classe sem fluxo?)"
  fi
  echo "$d/data-pad/dataset-$P-emu.csv|$l"
}
ALL_SPECS="${SPLICE_SPECS:-}"
[ -n "${EXTRA_SPLICE_SPECS:-}" ] && ALL_SPECS="$ALL_SPECS
$EXTRA_SPLICE_SPECS"

# 4) emenda por classe (SPLICE_SPECS), encadeando o orig
FINAL="$ORIG"
if [ -n "$(echo "$ALL_SPECS" | tr -d '[:space:]')" ]; then
  stage=0; cur="$ORIG"; curlab="$ORIG_LAB"
  while IFS='|' read -r tipo rotulo rjan viz vmax src; do
    [ -n "$tipo" ] || continue
    cls=${rjan#ATTACK-}; [ -n "$cls" ] || cls=$rotulo
    pair=$(src_pair "${src:-flood}" "$cls") || exit 1
    NEW=${pair%%|*}; NEW_LAB=${pair#*|}
    stage=$((stage + 1)); out="$W/stage$stage-$P.csv"; labout="$W/lab$stage-$P"
    extra=(); [ -n "$rjan" ] && extra+=(--rotulo-janela "$rjan")
    [ -n "$viz" ] && extra+=(--vizinho "$viz"); [ -n "$vmax" ] && extra+=(--vizinho-max-pkts "$vmax")
    log "splice $rotulo (tipo=$tipo rotulo-janela=${rjan:-—} fonte=${src:-flood})"
    $PY python3 "$REPO/processing/splice_windows.py" \
      --orig "$cur" --orig-labels "$curlab" --orig-tz "$(tz_of "$curlab")" \
      --new "$NEW" --new-labels "$NEW_LAB" --new-tz "$(tz_of "$NEW_LAB")" \
      --tipo "$tipo" --rotulo "$rotulo" "${extra[@]}" \
      --out "$out" --report "$W/splice-$P-$rotulo.json" --labels-out "$labout" \
      2>&1 | tee -a "$FL"
    [ "${PIPESTATUS[0]}" = 0 ] || die "splice $rotulo (ver $FL)"
    [ -s "$out" ] || die "splice $rotulo não gerou dataset"
    ins=$(python3 -c "import json,sys; print(sum(json.load(open(sys.argv[1])).get('inseridos',{}).values()))" "$W/splice-$P-$rotulo.json" 2>/dev/null)
    [ "${ins:-0}" -gt 0 ] || die "splice $rotulo inseriu 0 fluxos (janelas não casaram no tempo? ver $W/splice-$P-$rotulo.json)"
    # v6: "inseridos" por rótulo — a classe do spec tem de entrar (senão o splice trocou janelas por benigno)
    insr=$(python3 -c "import json,sys; print(json.load(open(sys.argv[1])).get('inseridos',{}).get(sys.argv[2],0))" "$W/splice-$P-$rotulo.json" "$rotulo" 2>/dev/null)
    [ "${insr:-0}" -gt 0 ] || die "splice $rotulo: 0 fluxos com o rótulo $rotulo entre os inseridos ($(python3 -c "import json,sys; print(json.load(open(sys.argv[1])).get('inseridos'))" "$W/splice-$P-$rotulo.json" 2>/dev/null))"
    log "    $rotulo: $ins fluxos inseridos ($insr com o rótulo $rotulo)"
    cur="$out"; curlab="$labout/slice*[0-9]/labels/labels-$P-emu.v.csv"
    compgen -G "$curlab" >/dev/null 2>&1 || curlab="$labout/slice*[0-9]/labels/labels-$P-emu.csv"
  done <<< "$ALL_SPECS"
  FINAL="$cur"
fi

# 5) limpeza nos dois modos
log "limpeza (limpo e sem-ruído)"
for v in limpos:protocolo sem-ruido:sem-ruido; do
  o="$REPO/datasets-${v%%:*}/$DATASET_NAME"; mkdir -p "$o"
  $PY python3 "$REPO/processing/clean_dataset.py" --in "$FINAL" --out "$o/dataset-$P.csv" \
    --scenario "$CLEAN_SCENARIO" --report "$o/dataset-$P.report.json" --modo "${v#*:}" \
    >> "$FL" 2>&1 || die "clean $P ${v#*:}"
  cp "$W"/splice-$P-*.json "$o"/ 2>/dev/null || true
done
log "ok $P: $(wc -l < "$REPO/datasets-sem-ruido/$DATASET_NAME/dataset-$P.csv") linhas no sem-ruído"

# v6: manifesto da rodada (não reprova nada; só registra)
if [ "${MANIFEST_V6:-1}" != 0 ]; then
  python3 "$HERE/diag/manifest_v6.py" "$REPO" "$BASE" "$P" "$SCN" "${STALL_LOG:-}" 2>&1 | tee -a "$FL"
  for v in limpos sem-ruido; do
    cp -f "$BASE/MANIFEST-v6-$P.json" "$REPO/datasets-$v/$DATASET_NAME/" 2>/dev/null || true
    [ "${RELABEL_MITM:-1}" != 0 ] && cp -f "$W/orig-$P.mitm.report.json" "$REPO/datasets-$v/$DATASET_NAME/relabel-mitm-$P.json" 2>/dev/null
  done
fi
echo "WIFI_FINALIZE_FIM 0"
