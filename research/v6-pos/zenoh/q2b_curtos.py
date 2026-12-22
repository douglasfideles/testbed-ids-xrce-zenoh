# Pergunta 2, volta 2: os Benign errados são sessões curtas de nó (~34 pacotes, ~18 ms) logo depois do início do DiscoveryFlood.
# Quantos Benign curtos existem em cada cenário, quando ocorrem (relativo às janelas de ataque) e de que nó.
import sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import numpy as np, pandas as pd
import ztr as Z

pd.set_option("display.width", 250)
rows = []
for sc in Z.SCEN:
    df, meta = Z.load(sc)
    W = pd.read_csv(f"/root/analise/xai/prep-split20261210/{sc}_zenoh.janelas.csv")
    A = W[W.classe != "Benign"].sort_values("t_ini_ms").reset_index(drop=True)
    b = (df.Attack_Type == "Benign").to_numpy()
    curto = b & (df.bidirectional_duration_ms.to_numpy() < 1000) & (df.bidirectional_packets.to_numpy() <= 60)
    t = df.t.to_numpy()
    j = np.searchsorted(A.t_ini_ms.to_numpy(), t, side="right") - 1
    prev_cls = np.where(j >= 0, A.classe.to_numpy()[np.clip(j, 0, None)], "nenhum")
    dt = np.where(j >= 0, (t - A.t_ini_ms.to_numpy()[np.clip(j, 0, None)]) / 1000, np.nan)
    dur = np.where(j >= 0, (A.t_fim_ms.to_numpy() - A.t_ini_ms.to_numpy())[np.clip(j, 0, None)] / 1000, np.nan)
    dentro = dt <= dur + 30
    tr = (df.split == "train").to_numpy()
    c = pd.DataFrame({"prev": prev_cls[curto], "dentro": dentro[curto], "src": meta.src_ip.to_numpy()[curto], "tr": tr[curto],
                      "dport": meta.dst_port.to_numpy()[curto], "pk": df.bidirectional_packets.to_numpy()[curto]})
    ndf = int((A.classe == "DiscoveryFlood").sum())
    df_com = len(np.unique(j[curto & (prev_cls == "DiscoveryFlood") & dentro]))
    rows.append(dict(cenario=sc, benign=int(b.sum()), benign_curtos=int(curto.sum()), curtos_treino=int(c.tr.sum()),
                     curtos_dentro_DF=int(((c.prev == "DiscoveryFlood") & c.dentro).sum()), janelas_DF=ndf, janelas_DF_com_curto=df_com,
                     curtos_por_ataque_anterior=str(c[c.dentro].prev.value_counts().to_dict()), curtos_fora_de_janela=int((~c.dentro).sum()),
                     por_no=str(c.src.value_counts().head(6).to_dict()), dst_7447=int((c.dport == 7447).sum()),
                     pacotes_p50=float(c.pk.median()) if len(c) else np.nan))
    if len(c):
        print(sc, "atraso dos curtos em relação ao início do DF (s), quantis:",
              np.round(np.nanpercentile(dt[curto & (prev_cls == "DiscoveryFlood") & dentro], [0, 25, 50, 75, 100]), 1) if df_com else "-")
R = pd.DataFrame(rows); R.to_csv(f"{Z.OUT}/q2b_curtos.csv", index=False)
print(R.T.to_string())
# RF D2: dos Benign curtos do D1-r2, quantos viram RP, por semente
SEEDS = Z.avail()
df, meta = Z.load("D1-r2"); classes = sorted(df.Attack_Type.unique())
y = df.Attack_Type.to_numpy(); curto = (y == "Benign") & (df.bidirectional_duration_ms.to_numpy() < 1000) & (df.bidirectional_packets.to_numpy() <= 60)
for s in SEEDS:
    z = np.load(f"{Z.OUT}/preds/orig-seed-{s}.npz")
    for k in ["RandomForest|D2-wifi-v6f", "RandomForest|D1-v6", "XGBoost|D2-wifi-v6f", "RandomForest|D3-wifi-v6f"]:
        p = np.array(classes)[z[f"pred|{k}->D1-r2"]]
        print(s, k, "Benign curtos", int(curto.sum()), "-> previstos:", pd.Series(p[curto]).value_counts().to_dict(),
              "| Benign longos errados:", int(((y == "Benign") & ~curto & (p != "Benign")).sum()))
Z.log("Q2B_FIM")
