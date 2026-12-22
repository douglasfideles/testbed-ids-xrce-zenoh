# Volta 2 — Pergunta 2: SHAP de 5 sementes no NetSecBed (XRCE 7 classes sem DiscoveryPoison + Zenoh)
# com piso par/ímpar 50%/50% real (sem o segundo split 70/30 do §24.1 item 4) e ruído de semente do D1-proto.
# Somente leitura em /root/analise e /root/testbed-d2wifi; grava só em os.environ["OUT"].
import itertools
import os
import sys
import time
from math import comb
from pathlib import Path

import numpy as np
import pandas as pd
import shap
from sklearn.utils.class_weight import compute_sample_weight
from xgboost import XGBClassifier

sys.path.insert(0, "/root/testbed-d2wifi/processing")
import transfer_xai as T  # noqa: E402

OUT = Path(os.environ["OUT"])
OUT.mkdir(parents=True, exist_ok=True)
SEEDS = [20261123, 1, 2, 3, 4]
K, EQ, RHO = 10, 0.99, 0.99
t0 = time.time()


def log(*a):
    print(f"[{time.strftime('%H:%M:%S')} {(time.time() - t0)/60:5.1f} min]", *a, flush=True)


def real_windows(df):
    return df["janela"].astype(str).str.extract(r"_[wb](\d+)$", expand=False).astype(np.int64).to_numpy()


def amostra_tx(split, label, classes):
    te = np.flatnonzero(split == "test")
    lt = label[te]
    rng = np.random.default_rng(T.SEED)
    parts = []
    for c in classes:
        i = np.flatnonzero(lt == c)
        parts.append(np.sort(rng.choice(i, size=400, replace=False)) if len(i) > 400 else i)
    return te[np.concatenate(parts)]


def explica(m, X, y, classes):
    sv = shap.TreeExplainer(m).shap_values(X)
    if isinstance(sv, list):
        sv = np.stack(sv, axis=-1)
    assert sv.shape == (len(X), X.shape[1], len(classes)), sv.shape
    ma_all = np.full((X.shape[1], len(classes)), np.nan, np.float64)
    ma_own = ma_all.copy()
    for j, c in enumerate(classes):
        ma_all[:, j] = np.abs(sv[:, :, j]).mean(0)
        if (y == c).any():
            ma_own[:, j] = np.abs(sv[y == c, :, j]).mean(0)
    return ma_all, ma_own


def grupos(X):
    n = X.shape[1]
    pai = list(range(n))

    def acha(i):
        while pai[i] != i:
            pai[i] = pai[pai[i]]
            i = pai[i]
        return i

    var = np.array([np.unique(X[:, j]).size > 1 for j in range(n)])
    R = np.abs(pd.DataFrame(X[:, var].astype(np.float64)).rank().corr().to_numpy()) if var.sum() > 1 else None
    idx = np.flatnonzero(var)
    pos = {j: k for k, j in enumerate(idx)}
    for a, b in itertools.combinations(range(n), 2):
        eq = np.mean(X[:, a] == X[:, b]) >= EQ
        rh = var[a] and var[b] and R is not None and R[pos[a], pos[b]] >= RHO
        if eq or rh:
            pai[acha(a)] = acha(b)
    return np.array([acha(i) for i in range(n)])


def top(ma, g=None):
    if g is None:
        return set(np.argsort(-ma)[:K].tolist())
    s = pd.Series(ma).groupby(g).sum()
    return set(s.sort_values(ascending=False, kind="stable").index[:K].tolist())


def top_pos(ma):
    return {int(j) for j in np.argsort(-ma)[:K] if ma[j] > 0}


def top_mapeado(ma, g):
    return {int(g[j]) for j in np.argsort(-ma)[:K]}


def jac(a, b):
    return len(a & b) / len(a | b) if (a | b) else np.nan


def exact_base(ua, ub):
    ua, ub = set(ua), set(ub)
    ka, kb = min(K, len(ua)), min(K, len(ub))
    if not ka or not kb:
        return np.nan, len(ua), len(ub)
    M = len(ua & ub)
    na, nb = len(ua), len(ub)
    ca, cb = comb(na, ka), comb(nb, kb)
    exp = 0.0
    for r in range(max(0, ka - (na - M)), min(ka, M) + 1):
        pr = comb(M, r) * comb(na - M, ka - r) / ca
        for j in range(max(0, kb - (nb - r)), min(kb, r) + 1):
            exp += pr * (comb(r, j) * comb(nb - r, kb - j) / cb) * (j / (ka + kb - j))
    return float(exp), na, nb


def fit_xgb(X, y, n_classes, seed):
    m = XGBClassifier(num_class=n_classes, **{**T.XGB_PARAMS, "random_state": seed})
    m.fit(X, y, sample_weight=compute_sample_weight("balanced", y).astype(np.float32))
    return m


rows = []
for proto in ["xrce", "zenoh"]:
    feats = T.feature_sets(proto)["A"]
    d1 = T.load_prep("D1-proto", proto)
    emu = T.load_prep("NetSecBed-wifi-v6f", proto)
    d1["Attack_Type"] = d1["Attack_Type"].astype(str)
    emu["Attack_Type"] = emu["Attack_Type"].astype(str)

    # Em XRCE, remove DiscoveryPoison (1 janela só, 0 fluxos no teste) para espaço homogêneo de 7 classes
    if proto == "xrce":
        d1_7 = d1[d1.Attack_Type != "XRCE-DiscoveryPoison"].reset_index(drop=True)
        emu_7 = emu[emu.Attack_Type != "XRCE-DiscoveryPoison"].reset_index(drop=True)
    else:
        d1_7, emu_7 = d1, emu

    classes = sorted(d1_7.Attack_Type.unique().tolist())
    assert sorted(emu_7.Attack_Type.unique().tolist()) == classes
    c2i = {c: i for i, c in enumerate(classes)}

    # Mesma amostra de teste do D1-proto (amostra_tx)
    lab1 = d1_7.Attack_Type.to_numpy()
    itx = amostra_tx(d1_7.split.to_numpy(), lab1, classes)
    Xtx = d1_7.iloc[itx][feats].to_numpy(np.float32)
    ytx = lab1[itx]

    # Metades reais 50/50 pelas janelas (sem segundo split 70/30)
    w1 = real_windows(d1_7)
    par_mask = (w1 % 2) == 0
    imp_mask = (w1 % 2) == 1
    assert sorted(d1_7.loc[par_mask, "Attack_Type"].unique().tolist()) == classes, "par sem todas classes"
    assert sorted(d1_7.loc[imp_mask, "Attack_Type"].unique().tolist()) == classes, "impar sem todas classes"

    splits_tr = {
        "D1-proto": (d1_7.loc[d1_7.split == "train", feats].to_numpy(np.float32),
                     d1_7.loc[d1_7.split == "train", "Attack_Type"].map(c2i).to_numpy(np.int32)),
        "NetSecBed-wifi-v6f": (emu_7.loc[emu_7.split == "train", feats].to_numpy(np.float32),
                               emu_7.loc[emu_7.split == "train", "Attack_Type"].map(c2i).to_numpy(np.int32)),
        "D1-proto-par50": (d1_7.loc[par_mask, feats].to_numpy(np.float32),
                           d1_7.loc[par_mask, "Attack_Type"].map(c2i).to_numpy(np.int32)),
        "D1-proto-impar50": (d1_7.loc[imp_mask, feats].to_numpy(np.float32),
                             d1_7.loc[imp_mask, "Attack_Type"].map(c2i).to_numpy(np.int32)),
    }
    log(f"{proto}: classes={len(classes)}, amostra tx={len(Xtx)}, tamanhos treino="
        + str({k: len(v[0]) for k, v in splits_tr.items()}))

    R = {}
    for nome_tr, (Xt, yt) in splits_tr.items():
        for seed in SEEDS:
            m = fit_xgb(Xt, yt, len(classes), seed)
            a, o = explica(m, Xtx, ytx, classes)
            R[f"all|tx|{seed}|{nome_tr}"] = a
            R[f"own|tx|{seed}|{nome_tr}"] = o
            log(f"{proto} {nome_tr} semente {seed} ok")
            del m

    np.savez_compressed(
        OUT / f"shap_ns5_{proto}.npz",
        Xtx=Xtx, ytx=ytx, feats=np.array(feats), classes=np.array(classes), **R
    )

    g_all = grupos(Xtx)
    pares = [
        ("D1-proto", "NetSecBed-wifi-v6f", "emulado"),
        ("D1-proto-par50", "D1-proto-impar50", "piso_50_50"),
        ("D1-proto", "D1-proto-par50", "D1xpar50"),
        ("D1-proto", "D1-proto-impar50", "D1ximpar50"),
    ]
    for ag in ["all", "own"]:
        for s in SEEDS:
            cand = list(pares) + ([("D1-proto", "D1-proto", "D1_sem_x_1a")] if s != 20261123 else [])
            for a_sc, b_sc, pnome in cand:
                sa = 20261123 if a_sc == b_sc else s
                A = R[f"{ag}|tx|{sa}|{a_sc}"]
                B = R[f"{ag}|tx|{s}|{b_sc}"]
                for j, c in enumerate(classes):
                    ma, mb = A[:, j], B[:, j]
                    b0, na, nb = exact_base(np.flatnonzero(ma > 0), np.flatnonzero(mb > 0))
                    sa_g = pd.Series(ma).groupby(g_all).sum()
                    sb_g = pd.Series(mb).groupby(g_all).sum()
                    bg, _, _ = exact_base(sa_g.index[sa_g > 0], sb_g.index[sb_g > 0])
                    rows.append(dict(
                        protocolo=proto,
                        agregacao=ag,
                        semente=str(s),
                        par=pnome,
                        classe=c,
                        jaccard=jac(top(ma), top(mb)),
                        jaccard_pos=jac(top_pos(ma), top_pos(mb)),
                        jaccard_grupo_amostra=jac(top(ma, g_all), top(mb, g_all)),
                        jaccard_mapeado=jac(top_mapeado(ma, g_all), top_mapeado(mb, g_all)),
                        base=b0,
                        base_grupo=bg,
                        n_pos_a=na,
                        n_pos_b=nb,
                    ))
    del d1, emu, d1_7, emu_7, splits_tr

df = pd.DataFrame(rows)
df.to_csv(OUT / "shap_ns5_variantes.csv", index=False)

M = ["jaccard", "jaccard_pos", "jaccard_grupo_amostra", "jaccard_mapeado", "base", "base_grupo"]
g = df.groupby(["protocolo", "agregacao", "par", "semente"])[M].mean().reset_index()
res_rows = []
for (proto, ag, par), h in g.groupby(["protocolo", "agregacao", "par"]):
    r = dict(protocolo=proto, agregacao=ag, par=par, n_sementes=len(h))
    for m in M:
        r[f"{m}_mean"] = round(float(h[m].mean()), 3)
        r[f"{m}_std"] = round(float(h[m].std()), 3) if len(h) > 1 else np.nan
    res_rows.append(r)
sr = pd.DataFrame(res_rows)
sr.to_csv(OUT / "shap_ns5_resumo.csv", index=False)
pd.set_option("display.width", 300)
pd.set_option("display.max_columns", 30)
print("=== RESUMO (tx, 5 sementes, 7 classes) ===")
print(sr[sr.agregacao == "all"].to_string(index=False))
print("\n=== POR CLASSE (tx/all, média entre 5 sementes) ===")
print(df[df.agregacao == "all"].groupby(["protocolo", "par", "classe"])[["jaccard", "jaccard_pos", "base", "n_pos_a", "n_pos_b"]].agg(["mean", "std"]).round(3).to_string())
log("SHAP_NS5_FIM")
