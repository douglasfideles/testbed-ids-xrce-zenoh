#!/usr/bin/env python3
"""Perfil do tráfego Zenoh (TCP 7447) em intervalos de 10 s num pcap capturado no broker, com as janelas dos rótulos.
Só biblioteca padrão. uso: zenoh_df_medir.py <pcap> <labels.csv> [ip_broker_final=.101]
Alvo do D1 (run5, janela de discovery_flood de 04/11 18:23): fora da janela ~290 segmentos de dados nó→broker por
10 s (3 nós), 0 retransmissões, atraso de descida (dado do broker até o ACK do nó) ~90 ms; dentro: 55-95 segmentos
por 10 s, 15-50 retransmissões por 10 s no começo, atraso de descida de 5-7 s (mediana), e um episódio de RST/SYN
(reconexão TCP) por janela."""
import sys, struct, csv, collections, datetime, calendar
pcap, labels = sys.argv[1], sys.argv[2]
BR = sys.argv[3] if len(sys.argv) > 3 else ".101"

def ts(s):
    s = s.strip().replace("T", " ").replace("Z", "")
    return calendar.timegm(datetime.datetime.strptime(s[:19], "%Y-%m-%d %H:%M:%S").timetuple())
wins = [(ts(r["inicio"]), ts(r["fim"]), r["tipo"]) for r in csv.DictReader(open(labels))]
def janela(t):
    for a, b, k in wins:
        if a <= t < b: return k
    return ""

f = open(pcap, "rb"); gh = f.read(24)
ns = struct.unpack("<I", gh[:4])[0] == 0xa1b23c4d; lt = struct.unpack("<I", gh[20:24])[0]
B = collections.defaultdict(collections.Counter); rtt = collections.defaultdict(list)
seen = collections.defaultdict(set); pend = collections.defaultdict(dict)   # fluxo -> {seq_fim: t}
t0 = None
while True:
    h = f.read(16)
    if len(h) < 16: break
    sec, frac, incl, orig = struct.unpack("<IIII", h)
    d = f.read(incl); t = sec + frac / (1e9 if ns else 1e6)
    if t0 is None: t0 = t
    if lt != 1 or len(d) < 54 or d[12:14] != b"\x08\x00": continue
    ihl = (d[14] & 15) * 4; u = 14 + ihl; proto = d[23]
    src = ".".join(map(str, d[26:30])); dst = ".".join(map(str, d[30:34]))
    b = int((t - t0) // 10) * 10
    if proto == 17:
        if dst.startswith("224.") or dst.startswith("239."): B[b]["flood"] += 1
        continue
    if proto != 6: continue
    sp, dp, seq, ack = struct.unpack(">HHII", d[u:u + 12])
    if 7447 not in (sp, dp): continue
    doff = (d[u + 12] >> 4) * 4; fl = d[u + 13]
    tot = struct.unpack(">H", d[16:18])[0]; ln = tot - ihl - doff
    up = dst.endswith(BR) and dp == 7447
    key = (src, sp, dst, dp)
    if fl & 2: B[b]["SYN" if up else "SYNACK"] += 1
    if fl & 4: B[b]["RST"] += 1
    if ln > 0:
        B[b]["nó→br dados" if up else "br→nó dados"] += 1
        if seq in seen[key]: B[b]["nó→br retx" if up else "br→nó retx"] += 1
        else:
            seen[key].add(seq)
            if not up: pend[key][(seq + ln) & 0xffffffff] = t
    if up and fl & 16:
        rk = (dst, dp, src, sp); p = pend.get(rk)
        if p:
            for e in [e for e in p if ((ack - e) & 0xffffffff) < 0x7fffffff]:
                rtt[int((p[e] - t0) // 10) * 10].append((t - p[e]) * 1000); del p[e]
cols = ["flood", "nó→br dados", "nó→br retx", "br→nó dados", "br→nó retx", "SYN", "RST"]
print("t(s)   " + "  ".join("%11s" % c for c in cols) + "   atraso de descida p50/p90 (ms)   janela")
for b in sorted(B):
    r = sorted(rtt[b]); q = lambda p: r[int(p * (len(r) - 1))] if r else float("nan")
    print("%5d  " % b + "  ".join("%11d" % B[b][c] for c in cols) + "   %.0f / %.0f (n=%d)   %s" % (q(.5), q(.9), len(r), janela(t0 + b + 5)))
