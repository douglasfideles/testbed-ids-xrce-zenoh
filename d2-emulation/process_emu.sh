#!/bin/bash
# Processa o pcap emulado de um protocolo com o MESMO pipeline do D1
# (processing/extract_features.py via nfstream + processing/label_flows.py),
# gerando data/dataset-<proto>-emu.csv — comparável par-a-par com o D1.
#
#   process_emu.sh <xrce|zenoh>
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(dirname "$HERE")
PROTO=${1:?xrce|zenoh}
IPB=${IPB:-10.0.0}   # base dos IPs emulados (casa com run_campaign.sh)

RUNDIR=${RUNDIR:-$HERE}   # mesma base de saída do run_campaign.sh
CAP="$RUNDIR/capture/$PROTO.pcap"
LABELS="$RUNDIR/labels/labels-$PROTO-emu.csv"
[ -s "$CAP" ]    || { echo "pcap ausente/vazio: $CAP"; exit 1; }
[ -s "$LABELS" ] || { echo "rótulos ausentes: $LABELS"; exit 1; }
DATA_SUB=${DATA_SUB:-data}   # subpasta de saída (ex.: data-pad para a versão com padding, sem tocar na original)
mkdir -p "$RUNDIR/$DATA_SUB/flows"

# Tempo virtual: se a campanha registrou t0_virtual (rodada fiel = cronograma do D1,
# ou rodada ACELERADA com time_scale=k), reescala pcap e rótulos para t_v = T0v+(t-T0r)*k.
# Com k=1 é só um deslocamento: o dataset sai na mesma linha do tempo do D1.
CAMPY="$RUNDIR/capture/$PROTO.campaign.yaml"
PCAPN=$PROTO.pcap; LABN=labels-$PROTO-emu.csv; TZ_H=0
if [ -s "$CAMPY" ] && grep -q '^t0_virtual:' "$CAMPY"; then
    echo '== 0) reescala para o tempo virtual =='
    python3 "$REPO/processing/rescale_time.py" --campaign "$CAMPY" \
        --pcap-in "$CAP" --pcap-out "$RUNDIR/capture/$PROTO.v.pcap" \
        --labels-in "$LABELS" --labels-out "$RUNDIR/labels/labels-$PROTO-emu.v.csv"
    PCAPN=$PROTO.v.pcap; LABN=labels-$PROTO-emu.v.csv
    TZ_H=$(sed -n 's/^tz_virtual_h: *//p' "$CAMPY")
fi

# Padding Ethernet (PAD_FRAMES=1): completa até 60 B os quadros recebidos pelo broker, como na
# captura física do D1 (ver processing/pad_frames.py). O pcap original não é alterado.
if [ "${PAD_FRAMES:-0}" = 1 ]; then
    echo '== 0b) padding dos quadros recebidos (60 B) =='
    python3 "$REPO/processing/pad_frames.py" --in "$RUNDIR/capture/$PCAPN" \
        --out "$RUNDIR/capture/${PCAPN%.pcap}.pad.pcap" --local-ip "$IPB.101" \
        --report "$RUNDIR/$DATA_SUB/pad-$PROTO.report.json"
    PCAPN=${PCAPN%.pcap}.pad.pcap
fi

# Tudo roda dentro do container d2/processing (nfstream), sem poluir o host.
docker run --rm \
    -v "$REPO/processing":/ps:ro \
    -v "$RUNDIR/capture":/cap:ro \
    -v "$RUNDIR/labels":/labels:ro \
    -v "$RUNDIR/$DATA_SUB":/data \
    d2/processing bash -lc "
set -e
echo '== 1) fluxos (nfstream) =='
python3 /ps/extract_features.py --pcaps /cap/$PCAPN --out-dir /data/flows
echo '== 2) rotulagem (assinatura-primeiro, IPs do D2) =='
python3 /ps/label_flows.py \
    --flows /data/flows/${PCAPN%.pcap}.flows.csv \
    --labels /labels/$LABN \
    --out /data/dataset-$PROTO-emu.csv \
    --attacker $IPB.102 --broker $IPB.101 --label-tz-hours $TZ_H
echo '== 3) resumo =='
python3 - /data/dataset-$PROTO-emu.csv <<'PYX'
import csv,sys,collections
f=sys.argv[1]; at=collections.Counter(); lab=collections.Counter()
for r in csv.DictReader(open(f)): at[r['Attack_Type']]+=1; lab[r['Label']]+=1
print('  Label:', dict(lab)); print('  Attack_Type:', dict(at))
PYX
"
echo "*** dataset emulado: $RUNDIR/$DATA_SUB/dataset-$PROTO-emu.csv"
