"""Biblioteca da trilha netsecbed (posterior à abertura). Reusa o transfer_xai.py congelado sem alterar."""
import json
import os
import sys
import time
from pathlib import Path

import numpy as np
import pandas as pd

sys.path.insert(0, "/root/testbed-d2wifi/processing")
import transfer_xai as T  # noqa: E402

assert os.environ.get("XAI_SPLIT_SEED") == "20261210" and os.environ.get("XAI_WIN_GAP_MS") == "150000"
assert not T.MERGE_DOS
OUT = Path("/root/analise/v6-abertura/pos/st2/netsecbed")
OUT.mkdir(parents=True, exist_ok=True)
SEEDS = [20261123, 1, 2, 3, 4]
NJ = int(os.environ.get("NSB_JOBS", "3"))
DSROOT = Path("/root/analise/datasets-limpos")


def log(*a):
    print(f"[{time.strftime('%H:%M:%S')}]", *a, flush=True)


def load(scen, proto):
    return T.load_prep(scen, proto)


def fit(model, X, y, seed, ncls):
    from sklearn.ensemble import RandomForestClassifier
    from sklearn.utils.class_weight import compute_sample_weight
    from xgboost import XGBClassifier
    if model == "xgb":
        p = dict(T.XGB_PARAMS, random_state=seed, n_jobs=NJ)
        m = XGBClassifier(num_class=ncls, **p)
        m.fit(X, y, sample_weight=compute_sample_weight("balanced", y).astype(np.float32))
    else:
        p = dict(T.RF_PARAMS, random_state=seed, n_jobs=NJ)
        m = RandomForestClassifier(**p)
        m.fit(X, y)
    return m


def xy(df, cols, idx):
    X = df[cols].to_numpy(dtype=np.float32)
    y = df["Attack_Type"].map(idx).to_numpy(dtype=np.int32)
    j = df["janela"].astype(str).to_numpy()
    return X, y, j


def run_cells(cells, proto, classes, models, seeds, tag, extra=None):
    """cells: lista de (nome, df_treino, df_teste). Devolve linhas (T.evaluate) e matrizes."""
    cols = T.feature_sets(proto)["A"]
    idx = {c: i for i, c in enumerate(classes)}
    rows, cms = [], {}
    for name, dtr, dte in cells:
        assert sorted(dtr.Attack_Type.unique()) == sorted(classes), (name, sorted(dtr.Attack_Type.unique()))
        Xtr, ytr, _ = xy(dtr, cols, idx)
        Xte, yte, jte = xy(dte, cols, idx)
        for mod in models:
            for s in seeds:
                t = time.time()
                m = fit(mod, Xtr, ytr, s, len(classes))
                base = dict(tag=tag, protocolo=proto, celula=name, modelo=mod, semente=s,
                            n_treino=len(ytr), janelas_treino=int(dtr.janela.nunique()),
                            janelas_teste=int(dte.janela.nunique()))
                if extra:
                    base.update(extra)
                r, cm = T.evaluate(m, Xte, yte, jte, classes, base)
                for rr in r:
                    if rr["classe"] != "macro":
                        rr["janelas_teste_classe"] = int(dte.loc[dte.Attack_Type == rr["classe"], "janela"].nunique())
                rows.extend(r)
                cms[f"{tag}|{proto}|{name}|{mod}|{s}"] = dict(classes=classes, cm=cm)
                log(f"{tag} {proto} {name} {mod} s={s} macro={r[0]['f1']:.4f} "
                    f"IC=[{r[0]['ic_low']:.4f};{r[0]['ic_high']:.4f}] fit={time.time() - t:.0f}s")
                del m
    return rows, cms


def save(rows, cms, stem):
    pd.DataFrame(rows).to_csv(OUT / f"{stem}_metricas.csv", index=False)
    (OUT / f"{stem}_matrizes.json").write_text(json.dumps(cms))
    log(f"gravado {stem}: {len(rows)} linhas")


def win_num(j):
    """'Zenoh-Memory_w3' -> 3; 'Benign_b5' -> 5."""
    return int(str(j).rsplit("_", 1)[1][1:])


def halves(montagem, proto):
    """Metades do piso. orig = D1-proto-par/-impar como estão (paridade da janela de 60 s, wifi_prep_cenarios.py);
    exec = D1-proto partido pela paridade da janela de 150 s do preparo (uma execução inteira por janela),
    sem as classes com menos de 4 janelas (DiscoveryPoison)."""
    if montagem == "orig":
        return load("D1-proto-par", proto), load("D1-proto-impar", proto)
    d = load("D1-proto", proto)
    nw = d.groupby("Attack_Type").janela.nunique()
    d = d[~d.Attack_Type.isin(nw[nw < 4].index)].copy()
    par = d.janela.map(win_num).to_numpy() % 2 == 0
    return d[par].copy(), d[~par].copy()
