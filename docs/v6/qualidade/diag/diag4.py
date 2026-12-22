# Fluxos auxiliares do DiscoveryFlood no Zenoh (D2-wifi-v6 x D1-v6; não lê D1-r2)
import pandas as pd
for nome in ("D2-wifi-v6", "D1-v6"):
    d = pd.read_pickle(f"/out/diag-{nome}.pkl"); df = d[d.label == "DiscoveryFlood"].copy()
    print("=" * 10, nome, len(df))
    df["bpp"] = (df.bidirectional_bytes / df.bidirectional_packets).round(0)
    g = df.groupby(["protocol", "src_ip", "dst_ip", "dst_port"]).agg(n=("bpp", "size"), pk=("bidirectional_packets", "median"), pkmax=("bidirectional_packets", "max"),
        ida=("src2dst_packets", "median"), volta=("dst2src_packets", "median"), bpp=("bpp", "median"), dur=("bidirectional_duration_ms", "median")).sort_values("n", ascending=False)
    print(g.head(12).to_string())
    df["h"] = df.bidirectional_first_seen_ms // 3600000
    for nm, m in (("icmp", df.protocol == 1), ("resp_udp", (df.protocol == 17) & (~df.dst_ip.astype(str).str.startswith("224.")))):
        s = df[m].groupby("h").size()
        print(nm, "janelas com >=1:", len(s), " por janela:", s.value_counts().sort_index().to_dict())
    x = df[(df.protocol == 17) & (~df.dst_ip.astype(str).str.startswith("224."))]
    print("resp_udp portas de origem:", x.src_port.value_counts().head(4).to_dict(), " portas destino distintas:", x.dst_port.nunique())
