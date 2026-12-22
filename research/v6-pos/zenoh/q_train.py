# Treina XGB e RF (conjunto A, DoS unido) por semente e guarda as previsões, para as perguntas 1 a 4.
# uso: q_train.py <modo>   modo = orig (split da abertura) | time (split por blocos de tempo, pergunta 4)
# A semente do modelo vem de XAI_MODEL_SEED (T.XGB_PARAMS / T.RF_PARAMS).
import sys, os, json, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import numpy as np, pandas as pd
import ztr as Z
from ztr import T
from sklearn.metrics import f1_score

mode = sys.argv[1]
TRAINS = sys.argv[2].split(",") if len(sys.argv) > 2 else Z.SCEN   # cenários de treino (padrão: os 4)
seed = T.MODEL_SEED
assert T.XGB_PARAMS["random_state"] == seed and T.RF_PARAMS["random_state"] == seed
JOBS = T.JOBS
os.makedirs(f"{Z.OUT}/preds", exist_ok=True)
outp = f"{Z.OUT}/preds/{mode}-seed-{seed}.npz"
data = {sc: Z.load(sc)[0] for sc in Z.SCEN}
classes = sorted(data["D1-v6"].Attack_Type.unique())
for sc, df in data.items():
    assert sorted(df.Attack_Type.unique()) == classes
idx = {c: i for i, c in enumerate(classes)}
Z.log("semente", seed, "modo", mode, "classes", classes)

S = {}
for sc, df in data.items():
    if mode == "orig":
        split, jan = df.split.to_numpy(), df.janela.to_numpy().astype(str)
        s2, _ = Z.split_by_class(df, 20261210)          # conferência: reimplementação do split = split do preparo
        assert (s2 == split).all(), f"split reimplementado difere em {sc}"
    else:
        split, jan = Z.split_by_time(df, 20261210)
    tr = split == "train"
    X = df[Z.COLS].to_numpy(np.float32)
    y = df.Attack_Type.map(idx).to_numpy(np.int8)
    S[sc] = dict(tr=tr, X=X, y=y, jan=jan)
    Z.log(sc, mode, "treino", int(tr.sum()), "teste", int((~tr).sum()),
          "por classe no teste", pd.Series(y[~tr]).map(dict(enumerate(classes))).value_counts().to_dict())
del data

res, save, info = [], {}, {}
for sc in Z.SCEN:
    s = S[sc]
    save[f"split|{sc}"] = s["tr"]
    save[f"jan|{sc}"] = s["jan"]
for model in ["XGBoost", "RandomForest"]:
    for tr_sc in TRAINS:
        s = S[tr_sc]
        t1 = time.time()
        m = Z.fit(model, s["X"][s["tr"]], s["y"][s["tr"]].astype(np.int32), len(classes))
        fit_s = time.time() - t1
        info[f"{model}|{tr_sc}|importancia"] = dict(zip(Z.COLS, map(float, m.feature_importances_)))
        tests = [(tr_sc, ~s["tr"])] + ([("D1-r2", None)] if tr_sc != "D1-r2" else [])
        for te_sc, mask in tests:
            Xt = S[te_sc]["X"] if mask is None else S[te_sc]["X"][mask]
            yt = S[te_sc]["y"] if mask is None else S[te_sc]["y"][mask]
            if model == "RandomForest" and tr_sc == "D2-wifi-v6f" and te_sc == "D1-r2" and mask is None:
                pr = m.predict_proba(Xt)
                p = np.argmax(pr, axis=1).astype(np.int8)
                br = np.isin(yt, [idx["Benign"], idx["RoguePublisher"]])
                save["proba_rf_d2_br|idx"] = np.flatnonzero(br)
                save["proba_rf_d2_br|p"] = pr[br].astype(np.float32)
                # importância por permutação, só nos fluxos Benign+RoguePublisher do D1-r2: quantos Benign viram RoguePublisher
                Xb = Xt[br].copy(); yb = yt[br]
                base = int(((p[br] == idx["RoguePublisher"]) & (yb == idx["Benign"])).sum())
                rng = np.random.default_rng(0); perm = {}
                for j, c in enumerate(Z.COLS):
                    Xp = Xb.copy(); Xp[:, j] = rng.permutation(Xp[:, j])
                    pp = m.predict(Xp)
                    perm[c] = int(((pp == idx["RoguePublisher"]) & (yb == idx["Benign"])).sum())
                info["perm_rf_d2_benign_para_rp"] = dict(base=base, por_feature=perm)
            else:
                p = Z.predict(m, Xt)
            save[f"pred|{model}|{tr_sc}->{te_sc}"] = p
            f1c = f1_score(yt, p, labels=list(range(len(classes))), average=None, zero_division=0)
            res.append(dict(modo=mode, semente=seed, modelo=model, treino=tr_sc, teste=te_sc, inteiro=mask is None,
                            macro=float(f1c.mean()), **{c: float(f1c[i]) for i, c in enumerate(classes)}, n=len(yt)))
            Z.log(f"{model} {tr_sc}->{te_sc} (fit {fit_s:.0f}s) macro {f1c.mean():.4f}")
        del m
        np.savez_compressed(outp, **save)
        pd.DataFrame(res).to_csv(f"{Z.OUT}/preds/{mode}-seed-{seed}.csv", index=False)
        json.dump(info, open(f"{Z.OUT}/preds/{mode}-seed-{seed}.info.json", "w"))

# conferência contra a abertura (só no modo orig)
if mode == "orig":
    ab = pd.read_csv(f"/root/analise/v6-abertura/zenoh-dos1/seed-{seed}/metricas.csv")
    ab = ab[ab.conjunto == "A"]
    worst = 0.0
    for r in res:
        a = ab[(ab.modelo == r["modelo"]) & (ab.treino == r["treino"]) & (ab.teste == r["teste"])]
        for c in ["macro"] + classes:
            v = a[a.classe == c].f1.to_numpy()
            assert len(v) == 1, (r, c)
            worst = max(worst, abs(v[0] - r[c]))
    Z.log("CONFERENCIA maior diferença absoluta contra a abertura:", worst)
Z.log("QTRAIN_FIM", mode, seed)
