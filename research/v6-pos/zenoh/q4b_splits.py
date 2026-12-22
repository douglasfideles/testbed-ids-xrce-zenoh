# Pergunta 4, controle do sorteio: teto (treino e teste no mesmo cenário) com o split por classe e o split por tempo,
# sementes de split 1 e 2 (além da 20261210 do q_train), só XGBoost, semente do modelo = XAI_MODEL_SEED.
import sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import numpy as np, pandas as pd
import ztr as Z
from sklearn.metrics import f1_score

rows = []
for sc in ["D1-v6", "D2-wifi-v6f"]:
    df, _ = Z.load(sc)
    classes = sorted(df.Attack_Type.unique()); idx = {c: i for i, c in enumerate(classes)}
    X = df[Z.COLS].to_numpy(np.float32); y = df.Attack_Type.map(idx).to_numpy(np.int32)
    for ss in [1, 2]:
        for kind, fn in [("classe", Z.split_by_class), ("tempo", Z.split_by_time)]:
            split, _ = fn(df, ss); tr = split == "train"
            m = Z.fit("XGBoost", X[tr], y[tr], len(classes)); p = Z.predict(m, X[~tr])
            f = f1_score(y[~tr], p, labels=list(range(len(classes))), average=None, zero_division=0)
            rows.append(dict(cenario=sc, semente_split=ss, split=kind, n_teste=int((~tr).sum()), macro=float(f.mean()),
                             **{c: float(f[i]) for i, c in enumerate(classes)}, n_benign_teste=int((y[~tr] == idx["Benign"]).sum())))
            Z.log(sc, ss, kind, f"macro {f.mean():.4f} Benign {f[idx['Benign']]:.4f} MitM {f[idx['MitM']]:.4f}")
            pd.DataFrame(rows).to_csv(f"{Z.OUT}/q4b_splits.csv", index=False)
    del df, X
Z.log("Q4B_FIM")
