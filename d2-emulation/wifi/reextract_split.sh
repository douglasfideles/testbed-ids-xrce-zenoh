#!/bin/bash
# Reextrai os fluxos de uma captura compacta (flood ou recap) cortando o pcap na fronteira de cada
# janela, para o NFStream não fundir o fim de uma janela com o começo da seguinte (ver
# processing/split_pcap_windows.py). Não recaptura nada e não toca no pcap original.
#
#   reextract_split.sh <base_dir> <xrce|zenoh> <flood|recap> [rotulo]
#
# Entrada:  <base>/<fonte>/<proto>/capture/<proto>.v.pad.pcap e labels/labels-<proto>-emu.v.csv
# Saída:    <base>/<fonte>/<proto>/data-pad-split/dataset-<proto>-emu.csv  (mesmo formato do data-pad)
# Depois de conferir, troque data-pad por data-pad-split e rode o wifi_finalize.sh de novo.
# (v6: o post_compact.sh faz isso sozinho logo depois de cada passagem compacta.)
set -eu
HERE=$(cd "$(dirname "$0")" && pwd); D2=$(dirname "$HERE"); REPO=$(dirname "$D2")
BASE=${1:?base_dir}; P=${2:?xrce|zenoh}; SRC=${3:?flood|recap}; ROT=${4:-}
[ "$P" = xrce ] && IPB=10.0.0 || IPB=10.0.1
R="$BASE/$SRC/$P"; PCAP="$R/capture/$P.v.pad.pcap"; LAB="$R/labels/labels-$P-emu.v.csv"
[ -s "$PCAP" ] && [ -s "$LAB" ] || { echo "falta $PCAP ou $LAB"; exit 1; }
TZ_H=$(sed -n 's/^tz_virtual_h: *//p' "$R/capture/$P.campaign.yaml"); TZ_H=${TZ_H:--3}
S="$R/capture-split"; O="$R/data-pad-split"; rm -rf "${S:?}" "${O:?}"; mkdir -p "$S" "$O/flows"
echo "== 1) corte do pcap por janela (tz $TZ_H) =="
# SPLIT_NO_ATACANTE=1 (v6): corta exatamente no início rotulado de cada janela, sem o ajuste pela volta da
# sequência de portas do atacante. O ajuste foi feito para janelas COLADAS; com folga entre janelas
# (FLOOD_GAP_S >= 10 s) a fronteira rotulada já cai no silêncio da folga, e o ajuste só arriscaria achar
# um "reinício" falso dentro da janela nova (ferramentas de porta aleatória) e partir um fluxo em dois.
ATK_ARG=(--atacante "$IPB.102"); [ "${SPLIT_NO_ATACANTE:-0}" = 1 ] && ATK_ARG=()
python3 "$REPO/processing/split_pcap_windows.py" --pcap "$PCAP" --labels "$LAB" --tz "$TZ_H" --out-dir "$S" "${ATK_ARG[@]}" ${ROT:+--rotulo "$ROT"}
echo "== 2) fluxos por janela, junção e rotulagem =="
docker run --rm -v "$REPO/processing":/ps:ro -v "$S":/cap:ro -v "$R/labels":/labels:ro -v "$O":/data d2/processing bash -lc "
set -e
python3 /ps/extract_features.py --pcap-dir /cap --out-dir /data/flows
python3 - <<'PYX'
import csv, glob
fs = sorted(glob.glob('/data/flows/*.w[0-9][0-9].flows.csv'))
n = 0
with open('/data/flows/$P.v.pad.flows.csv', 'w', newline='') as g:
    w = None
    for f in fs:
        with open(f, newline='') as h:
            rd = csv.reader(h); hd = next(rd)
            if w is None:
                w = csv.writer(g); w.writerow(hd); kid = hd.index('id') if 'id' in hd else -1
            for r in rd:
                if kid >= 0: r[kid] = str(n)
                w.writerow(r); n += 1
print('fluxos:', n, 'de', len(fs), 'arquivos')
PYX
python3 /ps/label_flows.py --flows /data/flows/$P.v.pad.flows.csv --labels /labels/labels-$P-emu.v.csv \
    --out /data/dataset-$P-emu.csv --attacker $IPB.102 --broker $IPB.101 --label-tz-hours $TZ_H
python3 - /data/dataset-$P-emu.csv <<'PYX'
import csv, sys, collections
at = collections.Counter(); pk = collections.Counter()
for r in csv.DictReader(open(sys.argv[1])):
    at[r['Attack_Type']] += 1
    if r['Attack_Type'] != 'Benign': pk[(r['Attack_Type'], r['bidirectional_packets'])] += 1
print('  Attack_Type:', dict(at)); print('  pacotes por fluxo (ataques):', sorted(pk.items(), key=lambda x: -x[1])[:8])
PYX
rm -f /data/flows/*.w[0-9][0-9].flows.csv
"
rm -rf "${S:?}"
echo "REEXTRACT_OK $O/dataset-$P-emu.csv"
