# Pergunta 5: o que a porta de origem identifica (só dados, sem modelo).
import sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import numpy as np, pandas as pd
import ztr as Z

pd.set_option("display.width", 250); pd.set_option("display.max_columns", 30)
D = {}
for sc in Z.SCEN:
    df, meta = Z.load(sc)
    meta = meta.assign(cls=df.Attack_Type.to_numpy(), split=df.split.to_numpy())
    D[sc] = meta
    print(f"\n=== {sc}: src_port por classe")
    g = meta.groupby("cls")
    t = pd.DataFrame({"fluxos": g.size(), "portas_unicas": g.src_port.nunique(), "min": g.src_port.min(),
                      "p50": g.src_port.median(), "max": g.src_port.max(),
                      "frac_32768_60999": g.src_port.apply(lambda s: ((s >= 32768) & (s <= 60999)).mean()),
                      "frac_lt_1024": g.src_port.apply(lambda s: (s < 1024).mean()),
                      "top3": g.src_port.apply(lambda s: str(s.value_counts().head(3).to_dict())),
                      "dst_port_top": g.dst_port.apply(lambda s: str(s.value_counts().head(3).to_dict()))})
    print(t.to_string())
    for c in ["MitM", "RoguePublisher", "Scan", "DiscoveryFlood"]:
        m = meta[meta.cls == c]
        print(f"  {c}: src_ip {m.src_ip.value_counts().head(4).to_dict()} dst_ip {m.dst_ip.value_counts().head(4).to_dict()} "
              f"dst_port {m.dst_port.value_counts().head(4).to_dict()}")
    b = meta[meta.cls == "Benign"]
    print("  Benign src_ip:", b.src_ip.value_counts().head(8).to_dict())
    print("  Benign (src_ip, dst_port):", b.groupby(["src_ip", "dst_port"]).size().sort_values(ascending=False).head(8).to_dict())

print("\n=== MitM do D1-r2: porta de origem e se ela existe no TREINO do D1-v6 (mesma porta; classe de quem a usa)")
tr = D["D1-v6"][D["D1-v6"].split == "train"]
pc = tr.groupby("src_port").cls.agg(lambda s: s.value_counts().to_dict())
m = D["D1-r2"][D["D1-r2"].cls == "MitM"]
for _, r in m.iterrows():
    print(f"  {r.src_ip}:{r.src_port} -> {r.dst_ip}:{r.dst_port}  t={r.bidirectional_first_seen_ms}  porta no treino D1-v6: {pc.get(r.src_port, '-')}")
print("\nMitM D1-v6 treino, portas:", sorted(tr[tr.cls == "MitM"].src_port.tolist()))
print("MitM D1-r2, portas:", sorted(m.src_port.tolist()))
for sc in Z.SCEN:
    mm = D[sc][D[sc].cls == "MitM"]
    print(f"{sc} MitM: src_port min/med/max {mm.src_port.min()}/{mm.src_port.median()}/{mm.src_port.max()}; dst_port {mm.dst_port.value_counts().to_dict()}")
Z.log("Q5PORTAS_FIM")
