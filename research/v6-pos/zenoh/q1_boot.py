# Pergunta 1: bootstrap PAREADO de janelas do D1-r2 inteiro: Δ = macro(D2) − macro(D1-v6) e macro(D3) − macro(D1-v6).
# versões: a) 7 classes; b) média de 6 classes sem MitM (fluxos MitM ficam no teste); c) fluxos MitM retirados, 6 classes.
import sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import numpy as np, pandas as pd
import ztr as Z
SEEDS = Z.avail(); print("sementes disponíveis:", SEEDS)

df, _ = Z.load("D1-r2")
classes = sorted(df.Attack_Type.unique()); n = len(classes); iM = classes.index("MitM")
y = df.Attack_Type.map({c: i for i, c in enumerate(classes)}).to_numpy(np.int64)
jan = df.janela.to_numpy().astype(str)
keep6 = np.array([i for i in range(n) if i != iM])
rows = []
for s in SEEDS:
    z = np.load(f"{Z.OUT}/preds/orig-seed-{s}.npz")
    for model in ["XGBoost", "RandomForest"]:
        P = {k: z[f"pred|{model}|{k}->D1-r2"].astype(np.int64) for k in ["D1-v6", "D2-wifi-v6f", "D3-wifi-v6f"]}
        for ver in ["a7", "b6", "c6"]:
            if ver == "c6":
                mk = y != iM; yy, jj, PP, keep = y[mk], jan[mk], {k: v[mk] for k, v in P.items()}, keep6
            else:
                yy, jj, PP, keep = y, jan, P, (keep6 if ver == "b6" else None)
            pt = {k: Z.f1_from_cm(np.bincount(yy * n + v, minlength=n * n).reshape(n, n), keep).mean() for k, v in PP.items()}
            for nb in [2000, 500]:
                B = Z.paired_boot(yy, PP, jj, n, nb, keep=keep)
                for k in ["D2-wifi-v6f", "D3-wifi-v6f"]:
                    d = B[k] - B["D1-v6"]
                    lo, hi = np.percentile(d, [2.5, 97.5])
                    rows.append(dict(semente=s, modelo=model, versao=ver, n_boot=nb, treino=k, macro_piso=pt["D1-v6"], macro_treino=pt[k],
                                     delta=pt[k] - pt["D1-v6"], ic_lo=lo, ic_hi=hi, exclui_zero=bool(lo > 0 or hi < 0),
                                     frac_delta_neg=float((d < 0).mean()), piso_ic=tuple(np.percentile(B["D1-v6"], [2.5, 97.5]).round(4)),
                                     treino_ic=tuple(np.percentile(B[k], [2.5, 97.5]).round(4))))
            Z.log(s, model, ver, {k: round(v, 4) for k, v in pt.items()})
R = pd.DataFrame(rows)
R.to_csv(f"{Z.OUT}/q1_boot.csv", index=False)
pd.set_option("display.width", 250)
r = R[R.n_boot == 2000]
print(r[["semente", "modelo", "versao", "treino", "macro_piso", "macro_treino", "delta", "ic_lo", "ic_hi", "exclui_zero"]].round(4).to_string())
print("\nResumo (2000 reamostragens): média de Δ e nº de sementes com IC que exclui 0")
print(r.groupby(["modelo", "versao", "treino"]).agg(delta_medio=("delta", "mean"), delta_min=("delta", "min"), delta_max=("delta", "max"),
      ic_lo_min=("ic_lo", "min"), ic_hi_max=("ic_hi", "max"), sementes_exclui0=("exclui_zero", "sum")).round(4).to_string())
r5 = R[R.n_boot == 500]
print("\nCom 500 reamostragens: sementes com IC que exclui 0")
print(r5.groupby(["modelo", "versao", "treino"]).exclui_zero.sum().to_string())
Z.log("Q1_FIM")
