# conferência leve dos splits (sem treino)
import sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import numpy as np, pandas as pd
import ztr as Z
for sc in Z.SCEN:
    df, _ = Z.load(sc)
    s0 = df.split.to_numpy(); s1, j1 = Z.split_by_class(df, 20261210); assert (s0 == s1).all()
    st, jt = Z.split_by_time(df, 20261210)
    cls = df.Attack_Type.to_numpy()
    t = pd.crosstab(cls, st); t["jan_teste"] = pd.Series(jt[st == "test"]).groupby(cls[st == "test"]).nunique()
    print(sc, "split por tempo:\n", t.to_string())
    # Benign que muda de lado
    b = cls == "Benign"
    print("  Benign: mesmo lado nos dois splits", round(float((s0[b] == st[b]).mean()), 3), "| blocos Benign de teste", len(np.unique(jt[b & (st == "test")])))
    # coincidência no split original: Benign de teste dentro do intervalo de uma janela de ataque de treino
    tt = df.t.to_numpy(); att = ~pd.Series(df.janela.astype(str)).str.startswith("Benign_").to_numpy()
    w = pd.DataFrame({"j": df.janela.astype(str)[att], "t": tt[att], "s": s0[att]}).groupby("j").agg(a=("t", "min"), z=("t", "max"), s=("s", "first"))
    wt = w[w.s == "train"]
    bt = tt[b & (s0 == "test")]
    inside = np.zeros(len(bt), bool)
    for a, z in zip(wt.a, wt.z): inside |= (bt >= a) & (bt <= z + 1)
    print("  split original: Benign de teste começando dentro de janela de ataque de TREINO:", int(inside.sum()), "de", len(bt))
