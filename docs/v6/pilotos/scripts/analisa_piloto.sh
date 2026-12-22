#!/bin/bash
# Analisa um piloto do pilot_multi.sh (OVH): saúde do host no intervalo em que TODAS as fatias estão com a
# campanha rodando (do último início ao primeiro fim de janela), silence2.py em cada pcap, métricas
# por janela (medir_xrce.py) e o netlink do wmediumd (stall.wmd.log) em cada janela de Fuzzing.
#   analisa_piloto.sh <tag>
set -u
TAG=${1:?tag}; P=/root/runs/v6/pilotos; O=$P/$TAG; BIN=$P/bin
D=/home/ubuntu/testbed-d2wifi/d2-emulation/wifi
cd "$O" || exit 1
# janelas por fatia (rótulos do orquestrador, hora UTC do contêiner, resolução de 1 s)
python3 - "$O" > "$O/janelas.txt" <<'PY'
import csv, glob, os, sys, datetime
O = sys.argv[1]
def ep(s): return datetime.datetime.fromisoformat(s).replace(tzinfo=datetime.timezone.utc).timestamp()
ini, fim = [], []
for d in sorted(glob.glob(O + "/s*/")):
    f = d + "labels/labels-xrce-emu.csv"
    if not os.path.exists(f): print("SEM_ROTULOS", d); continue
    rows = list(csv.DictReader(open(f)))
    a = [r for r in rows]
    ini.append(ep(a[0]["inicio"])); fim.append(ep(a[-1]["fim"]))
    with open(d + "janelas-medir.csv", "w") as w:
        for i, r in enumerate(a):
            c = r["rotulo"].replace("ATTACK-", "")
            w.write("%s,%s_%d,%.3f,%.3f\n" % (c, c, i, ep(r["inicio"]), ep(r["fim"])))
    print("FATIA", os.path.basename(d.rstrip("/")), len(a), a[0]["inicio"], a[-1]["fim"])
print("CARGA_PLENA %.0f %.0f" % (max(ini), min(fim)))
PY
cat "$O/janelas.txt"
read -r _ T0 T1 < <(grep CARGA_PLENA "$O/janelas.txt")
python3 "$BIN/resumo_saude.py" "$P/stall.jsonl" "$O/stats.txt" "$T0" "$T1" > "$O/saude.json"; cat "$O/saude.json"
for d in "$O"/s*/; do
  s=$(basename "$d"); cap="$d/capture/xrce.pcap"
  [ -s "$cap" ] || { echo "$s sem pcap"; continue; }
  docker run --rm --network none -e ATK=102 -e BRK=101 -v "$D/diag":/diag:ro -v "$d":/o -v "$d/capture":/cap:ro \
    --entrypoint python3 d2/analysis /diag/silence2.py /o/silencio /cap/xrce.pcap > "$d/silencio.json" 2> "$d/silencio.err"
  echo "SIL $s $(cat "$d/silencio.json")"
  python3 "$BIN/medir_xrce.py" --janelas "$d/janelas-medir.csv" --atk 10.0.0.102 --brk 10.0.0.101 --out "$d/medidas.json" "$cap" | sed "s/^/MED $s /"
  # netlink do wmediumd da fatia (sid = 200 + i): pedido, rb e descartes antes/depois de cada janela de Fuzzing
  sid=$((200 + ${s#s}))
  python3 - "$P/stall.wmd.log" "d2s$sid" "$d/janelas-medir.csv" <<'PY' | sed "s/^/NL $s /"
import sys, re
log, ns, jan = sys.argv[1], sys.argv[2], sys.argv[3]
am = []
for l in open(log):
    f = l.split()
    if len(f) >= 7 and f[0] == "T" and f[2] == ns:
        kv = dict(x.split("=", 1) for x in f[3:] if "=" in x)
        am.append((int(f[1]), kv))
if not am: print("sem amostras do wmediumd"); sys.exit()
print("amostras=%d pedido=%s rb=%s d_final=%s exe=%s" % (len(am), am[-1][1].get("pedido"), am[-1][1].get("rb"), am[-1][1].get("d"), am[-1][1].get("exe")))
for l in open(jan):
    c, j, t0, t1 = l.strip().split(","); t0 = float(t0); t1 = float(t1)
    ante = [a for a in am if a[0] <= t0]; dep = [a for a in am if a[0] >= t1 + 10]
    di = lambda v: int(v) if str(v).isdigit() else None
    b = di(ante[-1][1].get("d")) if ante else 0
    e = di(dep[0][1].get("d")) if dep else None
    if b is None: b = 0
    print("%s descartes=%s (antes %s, depois %s)" % (j, (e - b) if e is not None else "SEM-AMOSTRA-DEPOIS/ILEGIVEL", b, e))
PY
done
echo ANALISE_FIM
