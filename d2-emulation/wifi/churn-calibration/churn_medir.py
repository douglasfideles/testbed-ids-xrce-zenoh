#!/usr/bin/env python3
"""Mede as reconexões de sessão XRCE num pcap (capturado no broker), por janela de ataque dos rótulos.
Só biblioteca padrão. uso: churn_medir.py <pcap> <labels.csv> [porta=8888]
Alvo do D1 (run4, janela de 2 min de discovery_flood): ~31 reconexões na janela (20-36), ~10 por nó;
CREATE_CLIENT: 3 tentativas na maioria (média 3,0-3,4); DELETE: média 4,0-4,8; publicações ~2,6/s por nó
(10/s fora da janela); nenhuma reconexão fora de janela de ataque."""
import sys, struct, csv, collections, datetime, calendar
pcap, labels = sys.argv[1], sys.argv[2]
PORT = int(sys.argv[3]) if len(sys.argv) > 3 else 8888
N = {0: "CC", 1: "CREATE", 2: "PING", 3: "DELETE", 7: "W"}

def ts(s):
    s = s.strip().replace("T", " ").replace("Z", "")
    for f in ("%Y-%m-%d %H:%M:%S.%f", "%Y-%m-%d %H:%M:%S"):
        try:
            return calendar.timegm(datetime.datetime.strptime(s, f).timetuple()) + (float("0." + s.split(".")[1]) if "." in s else 0)
        except ValueError:
            pass
    raise ValueError(s)

wins = []
for r in csv.DictReader(open(labels)):
    wins.append((ts(r["inicio"]), ts(r["fim"]), r["tipo"]))

ev = collections.defaultdict(list)   # nó -> [(t, tipo)]
f = open(pcap, "rb"); gh = f.read(24)
magic = struct.unpack("<I", gh[:4])[0]
ns = magic in (0xa1b23c4d,); lt = struct.unpack("<I", gh[20:24])[0]
t0 = t1 = None
while True:
    h = f.read(16)
    if len(h) < 16: break
    sec, frac, incl, orig = struct.unpack("<IIII", h)
    d = f.read(incl); t = sec + frac / (1e9 if ns else 1e6)
    if t0 is None: t0 = t
    t1 = t
    if lt != 1 or len(d) < 42 or d[12:14] != b"\x08\x00" or d[23] != 17: continue
    ihl = (d[14] & 15) * 4; u = 14 + ihl
    sp, dp = struct.unpack(">HH", d[u:u + 4])
    if dp != PORT: continue
    raw = d[u + 8:]
    if len(raw) < 8: continue
    off = 8 if raw[0] < 128 else 4
    if off >= len(raw): continue
    src = ".".join(str(b) for b in d[26:30])
    ev[src].append((t, N.get(raw[off], "o")))

def runs(seq):
    out = collections.defaultdict(list); prev = None; n = 0
    for k in seq + [None]:
        if k == prev: n += 1
        else:
            if prev: out[prev].append(n)
            prev, n = k, 1
    return out

print("pcap %.0f s; linktype %d; nós vistos: %s" % (t1 - t0, lt, {k: len(v) for k, v in ev.items()}))
nodes = sorted(k for k, v in ev.items() if len(v) > 100)
fora = [(t0, wins[0][0], "antes")] if wins else []
spans = fora + wins + ([(wins[-1][1], t1, "depois")] if wins else [(t0, t1, "tudo")])
for a, b, tipo in spans:
    dur = max(b - a, 1e-9); tot = 0; lines = []
    for nd in nodes:
        L = [(t, k) for t, k in ev[nd] if a <= t < b]
        r = runs([k for t, k in L if k != "W"])
        w = sum(1 for t, k in L if k == "W")
        rec = len(r["CREATE"]); tot += rec
        fmt = lambda x: ("%d séries, média %.2f, dist %s" % (len(x), sum(x) / len(x), dict(sorted(collections.Counter(x).items())))) if x else "0"
        lines.append("   %-12s reconexões=%2d  pub=%.1f/s  PING: %s | DELETE: %s | CREATE_CLIENT: %s"
                     % (nd, rec, w / dur, fmt(r["PING"]), fmt(r["DELETE"]), fmt(r["CC"])))
    print("%-16s %6.1f s  reconexões na janela = %d" % (tipo, dur, tot))
    if tot or tipo == "discovery_flood":
        print("\n".join(lines))
