# Pergunta 3, passo 0: há ICMP na família limpos? Há timestamp TCP e padding (quadro mínimo de 60 B)?
import pandas as pd
A = "/root/analise/datasets-limpos"
SC = ["D1-v6", "D1-r2", "D2-wifi-v6f", "D3-wifi-v6f", "D1-proto", "NetSecBed-wifi-v6f"]
cols = ["protocol", "Attack_Type", "src2dst_packets", "dst2src_packets", "src2dst_min_ps", "dst2src_min_ps", "src2dst_max_ps", "dst2src_max_ps"]
for p in ["xrce", "zenoh"]:
    for sc in SC:
        d = pd.read_csv(f"{A}/{sc}/dataset-{p}.csv", usecols=cols)
        print(f"\n### {p} {sc}: {len(d)} fluxos")
        print("protocolo x classe:", d.groupby(["protocol", "Attack_Type"]).size().to_dict())
        for proto_l4, nome in [(6, "TCP"), (17, "UDP"), (1, "ICMP")]:
            g = d[d.protocol == proto_l4]
            if not len(g):
                continue
            for dr in ["src2dst", "dst2src"]:
                h = g[g[f"{dr}_packets"] > 0]
                vc = h[f"{dr}_min_ps"].value_counts()
                tot = len(h)
                print(f"  {nome} {dr}_min_ps (n={tot}): " + ", ".join(f"{int(k)}:{v/tot:.3f}" for k, v in vc.head(8).items())
                      + f" | <60: {(h[f'{dr}_min_ps'] < 60).mean():.4f}  >=66: {(h[f'{dr}_min_ps'] >= 66).mean():.4f}")
            if proto_l4 == 6:   # timestamp por classe: fração de direções com min_ps >= 66
                t = g.assign(ts_s=g.src2dst_min_ps >= 66, ts_d=(g.dst2src_min_ps >= 66) & (g.dst2src_packets > 0))
                print("  TCP min_ps>=66 por classe (src2dst, dst2src):",
                      {k: (round(v.ts_s.mean(), 3), round(v.ts_d.mean(), 3)) for k, v in t.groupby("Attack_Type")})
print("PASSO0_FIM")
