#!/usr/bin/env python3
"""taxa_nos.py <pcap> <labels.csv> <proto> <ipb> <out.json> — D3-100 (PILOTO-ESCADA.md, C1/C3/C4).
Conta, só dentro das janelas BENIGN, os pacotes nó -> broker (Zenoh 7447/TCP, XRCE 8888/UDP) por IP de origem
e devolve pacotes/s por nó. Só biblioteca padrão + tcpdump (o python do host não tem pandas)."""
import csv, json, subprocess, sys, statistics
from datetime import datetime, timezone
pcap, lab, proto, ipb, out = sys.argv[1:6]
broker = ipb + ".101"; att = ipb + ".102"
filt = "dst host %s and %s" % (broker, "tcp dst port 7447" if proto == "zenoh" else "udp dst port 8888")
def ts(s):
    s = s.replace("T", " ").split("+")[0].rstrip("Z")
    return datetime.strptime(s[:19], "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc).timestamp() + (float("0" + s[19:]) if len(s) > 19 else 0)
W = [(ts(r["inicio"]), ts(r["fim"])) for r in csv.DictReader(open(lab, newline="")) if r.get("rotulo", "").startswith("BENIGN")]
dur = sum(b - a for a, b in W)
cnt, todos = {}, set()
p = subprocess.Popen(["tcpdump", "-tt", "-nn", "-r", pcap, filt], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
for ln in p.stdout:
    f = ln.split()
    if len(f) < 3 or f[1] != "IP": continue
    t = float(f[0]); src = f[2].rsplit(".", 1)[0]
    if not src.startswith(ipb + ".") or src in (broker, att): continue
    todos.add(src)
    if any(a <= t < b for a, b in W): cnt[src] = cnt.get(src, 0) + 1
taxas = sorted(c / dur for c in cnt.values()) if dur > 0 else []
def pct(v, q): return v[max(0, min(len(v) - 1, int(round(q * (len(v) - 1)))))] if v else None
res = {"pcap": pcap, "janelas_benign": len(W), "dur_benign_s": round(dur, 1), "nos_com_pacote": len(todos),
       "nos_no_benign": len(cnt), "mediana_pps": statistics.median(taxas) if taxas else None,
       "p5_pps": pct(taxas, 0.05), "min_pps": taxas[0] if taxas else None, "max_pps": taxas[-1] if taxas else None}
json.dump(res, open(out, "w"), indent=1); print(json.dumps(res))
