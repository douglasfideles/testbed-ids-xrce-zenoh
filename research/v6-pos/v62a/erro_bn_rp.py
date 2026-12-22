#!/usr/bin/env python3
"""v62a: (1) Benign do D1-r2 previstos como RoguePublisher, por treino/modelo/semente, a partir das matrizes por janela
do poder.py (cmw[janela, verdadeira, prevista], convenção do sklearn); (2) resíduos de RST no Benign de cada dataset de
treino (mesma regra do diag21: ≥2 RST, ≤60 pacotes, sem FIN)."""
import sys
from pathlib import Path
import numpy as np, pandas as pd
P = Path("/root/analise/v6-abertura/pos/st2/poder-do-teste"); OUT = P / "out" / "zenoh-dos1"
A = Path("/root/analise")
TRS = ["D1-v6", "D2-wifi-v6f", "D2-wifi-v6f-r2", "D2-wifi-v6f-r3", "D2-wifi-v62f", "D2-wifi-v62f-r2", "D2-wifi-v62f-r3", "D2-wifi-v62f-r4", "D2-wifi-v62f-r5"]
print("(1) Benign do D1-r2 -> RoguePublisher (linha = verdadeira)")
rows = []
for sd in sorted(OUT.glob("seed-*")):
    al = np.load(sd / "alvo.npz", allow_pickle=True); cl = [str(c) for c in al["classes"]]
    b, r = cl.index("Benign"), cl.index("RoguePublisher")
    for tr in TRS:
        for m in ("xgb", "rf"):
            f = sd / f"{tr}_{m}.npz"
            if f.exists():
                cm = np.load(f)["cmw"].sum(axis=0)
                rows.append(dict(semente=sd.name[5:], treino=tr, modelo=m, bn_para_rp=int(cm[b, r]), rp_para_bn=int(cm[r, b]),
                                 rp_acertos=int(cm[r, r]), bn_total=int(cm[b].sum())))
t = pd.DataFrame(rows)
print(t.pivot_table(index=["treino", "modelo"], columns="semente", values="bn_para_rp").to_string())
print("\nRP recuperados (min por treino/modelo):"); print(t.groupby(["treino", "modelo"]).rp_acertos.min().to_string())
print("\n(2) resíduos de RST no Benign do treino (≥2 RST, ≤60 pk, sem FIN)")
DS = {"D1-v6": "D1-v6", "D1-r2": "D1-r2", "D2-wifi-v6.1": "D2-wifi-v6.1", "D2-wifi-v6.1-r2": "D2-wifi-v6.1-r2",
      "D2-wifi-v6.1-r3": "D2-wifi-v6.1-r3", "D2-wifi-v6.2": "D2-wifi-v6.2", "D2-wifi-v6.2-r2": "D2-wifi-v6.2-r2",
      "D2-wifi-v6.2-r3": "D2-wifi-v6.2-r3",
      "D2-wifi-v6.2-r4": "D2-wifi-v6.2-r4", "D2-wifi-v6.2-r5": "D2-wifi-v6.2-r5"}
C = ["bidirectional_packets", "bidirectional_rst_packets", "bidirectional_fin_packets", "Attack_Type"]
for k, d in DS.items():
    f = A / "datasets-limpos" / d / "dataset-zenoh.csv"
    if not f.exists():
        continue
    x = pd.read_csv(f, usecols=C)
    bn = x[x.Attack_Type == "Benign"]
    res = ((bn.bidirectional_rst_packets >= 2) & (bn.bidirectional_packets <= 60) & (bn.bidirectional_fin_packets == 0)).sum()
    print(f"  {k:18s} Benign={len(bn):7d} residuos={res}")
print("ERRO_BN_RP_FIM")
