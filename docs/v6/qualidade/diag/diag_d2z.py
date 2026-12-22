# Diagnóstico das 2 reprovações do verify no D2-wifi-v6 Zenoh (só D1-v6 como referência; não lê D1-r2).
import pandas as pd, numpy as np, sys
R = "/root/analise/datasets-sem-ruido"
cols = None
def load(p, want):
    h = pd.read_csv(p, nrows=0).columns.tolist()
    lab = "Attack_Type"
    use = [c for c in want if c in h] + [lab]
    out = []
    for ch in pd.read_csv(p, usecols=use, chunksize=500000):
        out.append(ch[ch[lab].isin(["Benign", "DiscoveryFlood"])])
    d = pd.concat(out); d = d.rename(columns={lab: "label"}); return d
want = ["src_ip","dst_ip","src_port","dst_port","protocol","bidirectional_first_seen_ms","bidirectional_last_seen_ms",
        "bidirectional_packets","bidirectional_bytes","bidirectional_max_ps","src2dst_max_ps","dst2src_max_ps","bidirectional_duration_ms",
        "src2dst_packets","dst2src_packets"]
for nome in ("D2-wifi-v6", "D1-v6"):
    d = load(f"{R}/{nome}/dataset-zenoh.csv", want)
    print("=" * 20, nome, len(d))
    df = d[d.label == "DiscoveryFlood"]
    g = df.groupby(["protocol", "dst_ip", "dst_port"]).agg(n=("src_ip", "size"), pk=("bidirectional_packets", "median"), srcs=("src_ip", "nunique")).sort_values("n", ascending=False)
    print("DiscoveryFlood por (proto, dst, porta):"); print(g.head(12).to_string())
    g2 = df.groupby(["src_ip"]).size().sort_values(ascending=False); print("DF por origem:", g2.head(8).to_dict())
    b = d[(d.label == "Benign") & (d.protocol == 6) & ((d.dst_port == 7447) | (d.src_port == 7447))].copy()
    big = b[b.bidirectional_max_ps > 200]
    print(f"Benign TCP 7447: {len(b)}; com max_ps>200: {len(big)} ({100*len(big)/max(len(b),1):.2f} %)")
    if len(big):
        print("  max_ps (ida) quantis:", big.src2dst_max_ps.quantile([.1,.5,.9,1]).round(0).tolist(), " (volta):", big.dst2src_max_ps.quantile([.1,.5,.9,1]).round(0).tolist())
        print("  qual direção passa de 200: ida", int((big.src2dst_max_ps>200).sum()), "volta", int((big.dst2src_max_ps>200).sum()))
        print("  por origem:", big.src_ip.value_counts().head(6).to_dict())
        print("  duração (s) mediana: grandes", round(big.bidirectional_duration_ms.median()/1000,1), "todos", round(b.bidirectional_duration_ms.median()/1000,1))
        print("  pacotes mediana: grandes", big.bidirectional_packets.median(), "todos", b.bidirectional_packets.median())
        print("  valores de max_ps mais comuns:", big.bidirectional_max_ps.value_counts().head(8).to_dict())
    print("  max_ps de todos, mais comuns:", b.bidirectional_max_ps.value_counts().head(8).to_dict())
    d.to_pickle(f"/out/diag-{nome}.pkl")
