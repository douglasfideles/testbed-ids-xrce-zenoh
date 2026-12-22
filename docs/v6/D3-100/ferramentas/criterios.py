#!/usr/bin/env python3
"""criterios.py <dir_escada> — aplica C1-C4 do PILOTO-ESCADA.md (fixados antes) e a regra de decisão."""
import json, os, sys, glob
D = sys.argv[1]
def fatias(p): return sorted(x for x in glob.glob(os.path.join(D, p, "f*")) if os.path.isdir(x))
def load(f):
    try: return json.load(open(os.path.join(f, "taxa.json")))
    except Exception: return None
def aceita(f):
    try: return open(os.path.join(f, "ACCEPT")).read().startswith("ACEITA")
    except Exception: return False
N = {"E10": 10, "E30": 30, "E50": 50, "E100": 100, "A100": 100, "P2": 100}
ref = load((fatias("E10") or [""])[0]); ref_m = ref and ref.get("mediana_pps")
ok = {}
for p, n in N.items():
    fs = fatias(p)
    if not fs: print("%-5s SEM DADOS" % p); ok[p] = False; continue
    res = []
    for f in fs:
        t = load(f) or {}
        c1 = t.get("nos_com_pacote") == n; c2 = aceita(f)
        if p == "A100" or not ref_m:
            c3 = c4 = True
        else:
            m, q = t.get("mediana_pps") or 0, t.get("p5_pps") or 0
            c3 = 0.90 <= m / ref_m <= 1.10; c4 = q >= 0.80 * ref_m
        res.append(c1 and c2 and c3 and c4)
        print("%-5s %s C1=%s(%s/%d) C2=%s C3=%s(%.3f) C4=%s(%.3f)" % (p, os.path.basename(f), c1, t.get("nos_com_pacote"), n, c2, c3,
              (t.get("mediana_pps") or 0) / ref_m if ref_m else 0, c4, (t.get("p5_pps") or 0) / ref_m if ref_m else 0))
    ok[p] = all(res); print("%-5s -> %s" % (p, "PASSA" if ok[p] else "REPROVA"))
if ok.get("E100") and ok.get("A100"):
    print("DECISAO: D3-100 com 1 AP, P=%d" % (2 if ok.get("P2") else 1))
elif ok.get("E50"):
    print("DECISAO: NAO LANCAR; levar ao Douglas (varios APs ou N=50)")
else:
    print("DECISAO: NAO LANCAR; nem N=50 passa")
