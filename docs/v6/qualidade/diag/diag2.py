# Em que momento aparecem os fluxos Benign com segmento > 200 B (D2-wifi-v6 Zenoh)? Cruza com as janelas de ataque.
import pandas as pd, numpy as np
p = "/root/analise/datasets-sem-ruido/D2-wifi-v6/dataset-zenoh.csv"
BIN = 10000
occ = {}
for ch in pd.read_csv(p, usecols=["Attack_Type", "bidirectional_first_seen_ms", "bidirectional_last_seen_ms"], chunksize=1000000):
    for c, g in ch[ch.Attack_Type != "Benign"].groupby("Attack_Type"):
        a = (g.bidirectional_first_seen_ms.to_numpy() // BIN); b = (g.bidirectional_last_seen_ms.to_numpy() // BIN)
        s = occ.setdefault(c, set()); s.update(np.unique(a).tolist()); s.update(np.unique(b).tolist())
d = pd.read_pickle("/out/diag-D2-wifi-v6.pkl")
b = d[(d.label == "Benign") & (d.protocol == 6) & ((d.dst_port == 7447) | (d.src_port == 7447))].copy()
def quem(r):
    bins = set(range(int(r.bidirectional_first_seen_ms // BIN), int(r.bidirectional_last_seen_ms // BIN) + 1))
    best, n = "nenhum ataque", 0
    for c, s in occ.items():
        k = len(bins & s)
        if k > n: best, n = c, k
    return best
b["janela"] = b.apply(quem, axis=1)
b["grande"] = b.bidirectional_max_ps > 200
t = b.groupby("janela").agg(fluxos=("grande", "size"), grandes=("grande", "sum"))
t["%"] = (100 * t.grandes / t.fluxos).round(1)
print(t.sort_values("grandes", ascending=False).to_string())
print("duração dos fluxos Benign (s): quantis", (b.bidirectional_duration_ms / 1000).quantile([.1, .5, .9]).round(0).tolist())
g = b[b.grande]
print("nº de pacotes > 200 B não disponível por fluxo; max_ps ida quantis:", g.src2dst_max_ps.quantile([.25, .5, .75]).tolist())
