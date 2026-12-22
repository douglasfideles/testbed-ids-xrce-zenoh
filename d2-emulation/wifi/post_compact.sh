#!/bin/bash
# =====================================================================
# post_compact.sh — pós-processamento AUTOMÁTICO de uma passagem compacta (flood/recap/recap_extra),
# logo depois da captura (v6, PLANO-V6 2.3 item 3 e 3.1 passo 4). Chamado pelo wifi_round.sh
# (compact_capture) e pelo recap_extra.sh; pode ser rodado à mão. Idempotente (marca POST_OK).
#
#   post_compact.sh <base_dir> <xrce|zenoh> <nome_da_passagem>
#
#   1. padding (process_emu.sh PAD_FRAMES=1 DATA_SUB=data-pad), se ainda não houver;
#   2. extração cortada por janela (reextract_split.sh) e troca data-pad -> data-pad.fundido,
#      data-pad-split -> data-pad (o wifi_finalize.sh lê data-pad). REEXTRACT_SPLIT=0 desliga.
#      Com folga entre janelas (pilot_gap_s da campanha >= 10 s; o padrão da v6 é 20) o corte é no início
#      rotulado (SPLIT_NO_ATACANTE=1); sem folga, mantém o ajuste pela porta do atacante (como no D3).
#   3. se a passagem tem MAIS DE UMA classe (rótulos distintos), fix_flood_labels.py -> <passagem>/fix/
#      flood-<classe>.csv + fix-flood-labels.json; o wifi_finalize.sh usa o arquivo da classe como --new.
#      FIX_FLOOD_LABELS=0 desliga.
#   4. KEEP_VPCAP=0: apaga capture/<p>.v.pcap (o .v.pad.pcap e o pcap cru ficam).
# Falha alto (rc 1) em qualquer passo; a rodada para antes da finalização.
# Base não-v6 (campanha da passagem sem a chave pilot_gap_s, ou sem campanha): RECUSA e não mexe em nada
# (rc 2), para que rodar o wifi_round.sh/recap_extra.sh de novo sobre uma base entregue (v5, com DONE) não
# troque o data-pad dela. POST_COMPACT_LEGACY=1 força (só para regressão consciente sobre cópia).
# =====================================================================
set -u
HERE=$(cd "$(dirname "$0")" && pwd); D2=$(dirname "$HERE"); REPO=$(dirname "$D2")
BASE=${1:?base_dir}; P=${2:?xrce|zenoh}; NAME=${3:?nome da passagem}
BASE=$(cd "$BASE" && pwd); d="$BASE/$NAME/$P"
[ "$P" = xrce ] && IPB=10.0.0 || IPB=10.0.1
say() { echo "$(date -u '+%F %T') [post $NAME] $*" | tee -a "$BASE/round.log"; }
fim() { say "POST_COMPACT_FIM $1"; exit "$1"; }
[ -f "$d/DONE" ] || { say "passagem sem DONE: $d"; fim 1; }
[ -f "$d/POST_OK" ] && { say "já feito ($(cat "$d/POST_OK"))"; exit 0; }
# folga REAL da captura: a chave pilot_gap_s da campanha usada (sem a chave = 0, janelas coladas, como até a v5);
# só sem campanha nenhuma cai no FLOOD_GAP_S do ambiente (padrão 20).
GAP=""; CAMP=""
for c in "$d/capture/$P.campaign.yaml" "$d/campaign-full.yaml"; do
  [ -f "$c" ] || continue
  CAMP=$c; GAP=$(sed -n 's/^pilot_gap_s: *//p' "$c" | head -1); break
done
if [ -z "$GAP" ] && [ "${POST_COMPACT_LEGACY:-0}" != 1 ]; then
  say "RECUSADO: ${CAMP:-sem campanha} não tem pilot_gap_s (base anterior à v6); nada foi alterado. POST_COMPACT_LEGACY=1 força"
  say "POST_COMPACT_FIM 2"; exit 2
fi
[ -n "$CAMP" ] && GAP=${GAP:-0}
GAP=${GAP:-${FLOOD_GAP_S:-20}}

# 1) padding
if [ ! -s "$d/data-pad/dataset-$P-emu.csv" ] && [ ! -s "$d/data-pad.fundido/dataset-$P-emu.csv" ]; then
  say "padding"
  RUNDIR="$d" IPB="$IPB" PAD_FRAMES=1 DATA_SUB=data-pad "$D2/process_emu.sh" "$P" > "$d/process-pad.log" 2>&1 \
    || { say "padding falhou (ver $d/process-pad.log)"; fim 1; }
fi
LAB="$d/labels/labels-$P-emu.v.csv"; [ -s "$LAB" ] || LAB="$d/labels/labels-$P-emu.csv"
TZ_H=$(sed -n 's/^tz_virtual_h: *//p' "$d/capture/$P.campaign.yaml" 2>/dev/null); TZ_H=${TZ_H:--3}
case "$LAB" in *.v.csv) ;; *) TZ_H=${LABEL_TZ:-0};; esac
NCLS=$(tail -n +2 "$LAB" | awk -F, '{print $NF}' | tr -d '\r' | sort -u | grep -c .)
NWIN=$(( $(wc -l < "$LAB") - 1 ))
say "janelas=$NWIN classes=$NCLS ($(tail -n +2 "$LAB" | awk -F, '{print $NF}' | tr -d '\r' | sort | uniq -c | tr -s ' ' | tr '\n' ';'))"

# 2) corte por janela
if [ "${REEXTRACT_SPLIT:-1}" != 0 ] && [ "$NWIN" -gt 1 ]; then
  if [ -s "$d/data-pad.fundido/dataset-$P-emu.csv" ] && [ -s "$d/data-pad/dataset-$P-emu.csv" ]; then
    say "corte por janela já trocado (data-pad.fundido existe)"
  else
    noatk=0; [ "${GAP%.*}" -ge 10 ] 2>/dev/null && noatk=1
    [ -n "${SPLIT_NO_ATACANTE:-}" ] && noatk=$SPLIT_NO_ATACANTE
    say "corte por janela (reextract_split.sh, folga=${GAP}s, SPLIT_NO_ATACANTE=$noatk)"
    SPLIT_NO_ATACANTE=$noatk bash "$HERE/reextract_split.sh" "$BASE" "$P" "$NAME" > "$d/reextract.log" 2>&1
    rc=$?
    grep -q '^REEXTRACT_OK' "$d/reextract.log" && [ $rc = 0 ] && [ -s "$d/data-pad-split/dataset-$P-emu.csv" ] \
      || { say "reextract_split falhou (rc=$rc; ver $d/reextract.log)"; fim 1; }
    a=$(( $(wc -l < "$d/data-pad/dataset-$P-emu.csv") - 1 )); b=$(( $(wc -l < "$d/data-pad-split/dataset-$P-emu.csv") - 1 ))
    say "fluxos: inteiro=$a cortado=$b; $(grep -E '^ *Attack_Type:' "$d/reextract.log" | tail -1 | tr -s ' ')"
    mv "$d/data-pad" "$d/data-pad.fundido" && mv "$d/data-pad-split" "$d/data-pad" || { say "troca data-pad falhou"; fim 1; }
  fi
fi

# 3) bordas rotuladas como a janela vizinha (só com mais de uma classe)
if [ "${FIX_FLOOD_LABELS:-1}" != 0 ] && [ "$NCLS" -gt 1 ]; then
  say "fix_flood_labels.py ($NCLS classes)"
  rm -rf "$d/fix"
  python3 "$REPO/processing/fix_flood_labels.py" --in "$d/data-pad/dataset-$P-emu.csv" --labels "$LAB" \
    --tz "$TZ_H" --atacante "$IPB.102" --out-dir "$d/fix" > "$d/fix-flood-labels.log" 2>&1 \
    || { say "fix_flood_labels falhou (ver $d/fix-flood-labels.log)"; fim 1; }
  chk=$(python3 - "$d/fix/fix-flood-labels.json" "$LAB" 2>&1 <<'PY'
import csv, json, sys
r = json.load(open(sys.argv[1]))
cls = {x["rotulo"].replace("ATTACK-", "") for x in csv.DictReader(open(sys.argv[2]))}
falta = sorted(c for c in cls if r["arquivos"].get(c, {}).get("fluxos", 0) == 0)
print("    fix: trocas=%s caudas=%s fora=%s por_classe=%s" % (
    r["trocas"], r["caudas"], r["fora"], {c: v["por_rotulo"] for c, v in r["arquivos"].items()}))
if falta:
    print("    !!! classes sem fluxo depois do fix: %s" % falta); sys.exit(1)
PY
); rc=$?
  echo "$chk" | tee -a "$BASE/round.log"
  [ $rc = 0 ] || fim 1
fi

# 4) disco
if [ "${KEEP_VPCAP:-1}" = 0 ] && [ -s "$d/data-pad/dataset-$P-emu.csv" ] && [ -f "$d/capture/$P.v.pcap" ]; then
  say "KEEP_VPCAP=0: apagando $(du -h "$d/capture/$P.v.pcap" | cut -f1) de $d/capture/$P.v.pcap"
  rm -f "$d/capture/$P.v.pcap"
fi
echo "$(date -u '+%F %T') janelas=$NWIN classes=$NCLS corte=${REEXTRACT_SPLIT:-1} fix=$([ "$NCLS" -gt 1 ] && echo "${FIX_FLOOD_LABELS:-1}" || echo nao-se-aplica)" > "$d/POST_OK"
fim 0
