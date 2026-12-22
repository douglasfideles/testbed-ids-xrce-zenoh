# Pergunta 3: vetores A idênticos entre teste e treino; macro-F1 reavaliado (a) com cada (vetor, classe) único uma vez e
# (b) só nos fluxos de teste cujo vetor não existe no treino do modelo; (c) no subconjunto comum: vetor ausente do treino de D1-v6, D2 e D3.
import sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import numpy as np, pandas as pd
import ztr as Z
SEEDS = Z.avail(); print("sementes disponíveis:", SEEDS)

pd.set_option("display.width", 250)
H, Y, TR = {}, {}, {}
for sc in Z.SCEN:
    df, _ = Z.load(sc)
    classes = sorted(df.Attack_Type.unique())
    H[sc] = np.load(f"{Z.CACHE}/{sc}_hashA.npy"); Y[sc] = df.Attack_Type.map({c: i for i, c in enumerate(classes)}).to_numpy(np.int64)
    TR[sc] = df.split.to_numpy() == "train"
n = len(classes)

def f1s(y, p, keep=None):
    return Z.f1_from_cm(np.bincount(y * n + p, minlength=n * n).reshape(n, n), keep)

# 1) fração de fluxos de teste com vetor no treino, por classe
print("=== fração do teste cujo vetor A aparece no treino (qualquer rótulo | mesmo rótulo | só com outro rótulo)")
cells = [("D1-v6", "D1-r2", True), ("D2-wifi-v6f", "D1-r2", True), ("D3-wifi-v6f", "D1-r2", True),
         ("D1-r2", "D1-r2", False), ("D1-v6", "D1-v6", False), ("D2-wifi-v6f", "D2-wifi-v6f", False)]
out = []
for tr_sc, te_sc, whole in cells:
    te = np.ones(len(H[te_sc]), bool) if whole else ~TR[te_sc]
    htr, ytr = H[tr_sc][TR[tr_sc]], Y[tr_sc][TR[tr_sc]]
    s_any = set(htr.tolist()); s_lab = set(zip(htr.tolist(), ytr.tolist()))
    hte, yte = H[te_sc][te], Y[te_sc][te]
    any_ = np.fromiter((h in s_any for h in hte.tolist()), bool, len(hte))
    lab = np.fromiter(((h, c) in s_lab for h, c in zip(hte.tolist(), yte.tolist())), bool, len(hte))
    for c in range(n):
        k = yte == c
        out.append(dict(treino=tr_sc, teste=te_sc + (" inteiro" if whole else " (teste do split)"), classe=classes[c], n=int(k.sum()),
                        vetores_unicos=len(np.unique(hte[k])), no_treino=float(any_[k].mean()), mesmo_rotulo=float(lab[k].mean()),
                        so_outro_rotulo=float((any_ & ~lab)[k].mean())))
    out.append(dict(treino=tr_sc, teste=te_sc + (" inteiro" if whole else " (teste do split)"), classe="TODOS", n=len(hte),
                    vetores_unicos=len(np.unique(hte)), no_treino=float(any_.mean()), mesmo_rotulo=float(lab.mean()), so_outro_rotulo=float((any_ & ~lab).mean())))
O = pd.DataFrame(out); O.to_csv(f"{Z.OUT}/q3_frac.csv", index=False)
print(O.round(4).to_string())

# 2) reavaliação
yr, hr = Y["D1-r2"], H["D1-r2"]
iM = classes.index("MitM"); keep6 = np.array([i for i in range(n) if i != iM])
intr = {}
for tr_sc in ["D1-v6", "D2-wifi-v6f", "D3-wifi-v6f"]:
    s_any = set(H[tr_sc][TR[tr_sc]].tolist()); intr[tr_sc] = np.fromiter((h in s_any for h in hr.tolist()), bool, len(hr))
novo_todos = ~(intr["D1-v6"] | intr["D2-wifi-v6f"] | intr["D3-wifi-v6f"])
print("\nfluxos do D1-r2 com vetor ausente do treino dos três:", int(novo_todos.sum()), "por classe",
      {classes[c]: int((novo_todos & (yr == c)).sum()) for c in range(n)})
# dedupe: primeiro fluxo de cada (vetor, classe)
key = pd.DataFrame({"h": hr, "y": yr}); first = ~key.duplicated().to_numpy()
print("pares (vetor, classe) únicos no D1-r2:", int(first.sum()), "por classe", {classes[c]: int((first & (yr == c)).sum()) for c in range(n)})
rows = []
for s in SEEDS:
    z = np.load(f"{Z.OUT}/preds/orig-seed-{s}.npz")
    for model in ["XGBoost", "RandomForest"]:
        for tr_sc in ["D1-v6", "D2-wifi-v6f", "D3-wifi-v6f"]:
            p = z[f"pred|{model}|{tr_sc}->D1-r2"].astype(np.int64)
            # previsão constante dentro de cada (vetor, classe)? (modelo determinístico: tem de ser)
            cons = pd.DataFrame({"h": hr, "p": p}).groupby("h").p.nunique().max()
            for sub, mk in [("tudo", np.ones(len(yr), bool)), ("unicos", first), ("ausente_treino_proprio", ~intr[tr_sc]),
                            ("ausente_treino_dos_tres", novo_todos)]:
                f = f1s(yr[mk], p[mk])
                present = np.array([(yr[mk] == c).any() for c in range(n)])
                rows.append(dict(semente=s, modelo=model, treino=tr_sc, subconjunto=sub, n=int(mk.sum()),
                                 macro7=float(f.mean()), macro_classes_presentes=float(f[present].mean()),
                                 macro6_sem_mitm=float(f[keep6].mean()), classes_presentes=int(present.sum()),
                                 **{classes[c]: float(f[c]) for c in range(n)}, prev_por_vetor_max=int(cons)))
R = pd.DataFrame(rows); R.to_csv(f"{Z.OUT}/q3_reaval.csv", index=False)
g = R.groupby(["modelo", "subconjunto", "treino"])[["n", "macro7", "macro_classes_presentes", "macro6_sem_mitm"] + classes].mean()
print("\n=== macro-F1 reavaliado (média de 5 sementes)"); print(g.round(4).to_string())
print("\nmáximo de previsões distintas para um mesmo vetor:", R.prev_por_vetor_max.max())
# diferença para o piso nos subconjuntos, por semente
D = R.pivot_table(index=["modelo", "subconjunto", "semente"], columns="treino", values="macro7")
D["D2-D1"] = D["D2-wifi-v6f"] - D["D1-v6"]; D["D3-D1"] = D["D3-wifi-v6f"] - D["D1-v6"]
print("\n=== diferença para o piso (macro de 7) por subconjunto, média e min/max das sementes")
print(D.groupby(level=[0, 1])[["D2-D1", "D3-D1"]].agg(["mean", "min", "max"]).round(4).to_string())
Z.log("Q3_FIM")
