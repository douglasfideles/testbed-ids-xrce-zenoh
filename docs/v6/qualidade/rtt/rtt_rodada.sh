#!/bin/bash
# RTT de handshake (TCP) de uma rodada v6, nos pcaps em tempo virtual de todas as fatias. Mesmo script do P1
# (rtt_handshake.py), sem --udp-porta: a troca UDP do XRCE é tempo de aplicação e não serve de critério (P1.md).
# Os rótulos em tempo virtual (labels-<p>-emu.v.csv) estão no horário do cronograma do D1 (BRT) e os pcaps .v em UTC:
# as janelas entram em epoch ms com TZ_H horas somadas (3). Conferido: Scan da fatia 1 do D2 XRCE às 22:33 no rótulo
# e SYN-ACK às 01:33 UTC no pcap.
#   rtt_rodada.sh <base da rodada> <proto> <cenario> <broker> <atacante> <dir saída> <rtt_handshake.py> [TZ_H=3]
B=$1; P=$2; C=$3; BRK=$4; ATK=$5; OUT=$6; TOOL=$7; TZ_H=${8:-3}
mkdir -p "$OUT"; L="$OUT/janelas-$C-$P.csv"; echo "classe,t_ini_ms,t_fim_ms,fatia" > "$L"; pc=""
for s in $(ls -d $B/main/$P/slice* | grep -E "/slice[0-9]+$" | sort -V); do
  f=$s/labels/labels-$P-emu.v.csv; [ -s "$f" ] || { echo "sem labels v em $s"; exit 1; }
  python3 - "$f" "$TZ_H" "$(basename $s)" >> "$L" <<'PY'
import csv, sys, datetime
f, tz, fat = sys.argv[1], int(sys.argv[2]), sys.argv[3]
ep = lambda x: int((datetime.datetime.fromisoformat(x).replace(tzinfo=datetime.timezone.utc).timestamp() + tz * 3600) * 1000)
for r in csv.DictReader(open(f, newline="")):
    print("%s,%d,%d,%s" % (r["rotulo"].strip().replace("ATTACK-", ""), ep(r["inicio"]), ep(r["fim"]), fat))
PY
  [ -s $s/capture/$P.v.pcap ] || { echo "sem pcap v em $s"; exit 1; }
  pc="$pc${pc:+,}/r/${s#$B/}/capture/$P.v.pcap"
done
echo "janelas: $(($(wc -l < "$L") - 1)); classes: $(tail -n +2 "$L" | cut -d, -f1 | sort | uniq -c | tr '\n' ' ')"
docker run --rm --network none --cpus 1 -v "$B":/r:ro -v "$OUT":/out -v "$TOOL":/rtt_handshake.py:ro --entrypoint python3 d2/analysis \
  /rtt_handshake.py --pcaps "$pc" --janelas /out/$(basename "$L") --cenario "$C" --protocolo "$P" --broker "$BRK" --atacante "$ATK" \
  --out /out/rtt-$C-$P.csv --detalhe /out/rtt-$C-$P-det.csv
echo "rc=$?"; cat "$OUT/rtt-$C-$P.csv"
