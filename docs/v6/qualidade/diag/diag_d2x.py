# Diagnóstico da reprovação da contagem do DiscoveryFlood no D2-wifi-v6 XRCE (só D1-v6 como referência; não lê D1-r2).
import pandas as pd
R = "/root/analise/datasets-sem-ruido"
want = ["src_ip","dst_ip","src_port","dst_port","protocol","bidirectional_first_seen_ms","bidirectional_packets",
        "bidirectional_bytes","bidirectional_duration_ms","src2dst_packets","dst2src_packets","Attack_Type"]
for nome in ("D2-wifi-v6", "D1-v6"):
    p = f"{R}/{nome}/dataset-xrce.csv"
    h = pd.read_csv(p, nrows=0).columns.tolist()
    out = []
    for ch in pd.read_csv(p, usecols=[c for c in want if c in h], chunksize=500000):
        out.append(ch[ch.Attack_Type == "DiscoveryFlood"])
    df = pd.concat(out)
    print("=" * 20, nome, len(df))
    g = df.groupby(["protocol", "src_ip", "dst_ip", "dst_port"]).agg(n=("src_ip", "size"), pk=("bidirectional_packets", "median"),
         dur=("bidirectional_duration_ms", "median")).sort_values("n", ascending=False)
    print(g.head(20).to_string())
    df["jan"] = (df.bidirectional_first_seen_ms // 3600000)
    print("fluxos por hora (janela):", df.groupby("jan").size().describe()[["count","min","50%","max"]].to_dict())
    print("pacotes: longos (>1000):", int((df.bidirectional_packets > 1000).sum()), " curtos:", int((df.bidirectional_packets <= 1000).sum()))
    print("curtos por (proto,dst_port):", df[df.bidirectional_packets <= 1000].groupby(["protocol","dst_port"]).size().sort_values(ascending=False).head(8).to_dict())
