#!/usr/bin/env python3
"""Trilha poder-do-teste (análise posterior à abertura do D1-r2; ver PLANO.md).

Treina nas janelas de treino de cada cenário e prediz o D1-r2 INTEIRO. Guarda, por treino × modelo × semente, a
matriz de confusão POR JANELA do D1-r2 (para o bootstrap pareado do analisa.py) e as métricas.
Roda no docker d2/xai com ANALYSIS_ROOT=<P>/root (links para os CSV e preparos da abertura; preparos novos ali).

  poder.py prep                       preparos novos (split 20261210, gap 150000) dos cenários antigos
  poder.py fluxo  --proto zenoh|xrce --seed S    (Zenoh: rode com XAI_MERGE_DOS=1)
  poder.py ctx    --seed S                       XRCE com as 19 features de ds_taxa_so_origem.py
"""
from __future__ import annotations

import argparse
import gc
import json
import os
import sys
import time
from pathlib import Path

import numpy as np
import pandas as pd

P = Path("/root/analise/v6-abertura/pos/st2/poder-do-teste")
REPO = Path("/root/testbed-d2wifi")
CT = Path("/root/ctx/research/contexto-temporal")
sys.path.insert(0, str(REPO / "processing"))
import transfer_xai as T  # noqa: E402  congelado, só importado

assert T.ROOT == P / "root", f"ANALYSIS_ROOT errado: {T.ROOT}"
assert T.SPLIT_SEED == 20261210 and T.WIN_GAP_MS == 150000, "defina XAI_SPLIT_SEED e XAI_WIN_GAP_MS"
TARGET = "D1-r2"
V6 = ["D1-v6", "D2-wifi-v6f", "D3-wifi-v6f"]
OLD = {"zenoh": ["D2", "D2-netimpair", "D2-wifi", "D2-wifi-v6z", "D3-wifi"],
       "xrce": ["D2", "D2-netimpair", "D2-wifi", "D3-wifi"]}
MODULE = CT / "dos-scan-diag" / "mods" / "ds_taxa_so_origem.py"
CAP_TR = 20000
OUT = P / "out"


def log(*a) -> None:
    print(f"[{time.strftime('%H:%M:%S')}]", *a, flush=True)


def window_cm(y, pred, jan, n):
    uj, inv = np.unique(jan, return_inverse=True)
    cmw = np.zeros((len(uj), n, n), dtype=np.int64)
    np.add.at(cmw, (inv, y, pred), 1)
    wcls = np.zeros(len(uj), dtype=np.int64)
    wcls[inv] = y
    return uj, wcls, cmw


def f1_from_cm(cm):
    tp = np.diag(cm).astype(np.float64)
    den = 2.0 * tp + (cm.sum(axis=0) - tp) + (cm.sum(axis=1) - tp)
    return np.divide(2.0 * tp, den, out=np.zeros_like(tp), where=den > 0)


def save_cell(d: Path, name: str, classes, y, pred, jan, extra: dict) -> dict:
    n = len(classes)
    uj, wcls, cmw = window_cm(y, pred, jan, n)
    alvo = d / "alvo.npz"
    if alvo.exists():
        a = np.load(alvo, allow_pickle=True)
        assert list(a["janelas"]) == list(uj) and list(a["classes"]) == list(classes), "alvo mudou"
    else:
        np.savez(alvo, janelas=uj, wcls=wcls, classes=np.array(classes))
    np.savez_compressed(d / f"{name}.npz", cmw=cmw)
    f1 = f1_from_cm(cmw.sum(axis=0))
    ci_m, _ = T.window_bootstrap_f1(y, pred, jan, n)
    rec = dict(extra, macro=float(f1.mean()), ic=[float(ci_m[0]), float(ci_m[1])],
               f1_classe={c: round(float(f1[i]), 4) for i, c in enumerate(classes)},
               n_teste=int(len(y)))
    (d / f"{name}.json").write_text(json.dumps(rec, ensure_ascii=False, indent=1))
    return rec


# ------------------------------------------------------------------ preparo
def cmd_prep(a) -> None:
    for proto in ("zenoh", "xrce"):
        for scen in OLD[proto]:
            out = T.PREP / f"{scen}_{proto}.parquet"
            assert not out.is_symlink(), f"{out} é link: não gravo por cima"
            if not (T.ROOT / f"datasets-{T.FAMILY}" / scen / f"dataset-{proto}.csv").exists():
                log(f"prep {scen}_{proto}: SEM CSV, pulado")
                continue
            t = time.time()
            i = T.prep_one(scen, proto, force=False)
            log(f"prep {scen}_{proto}: linhas={i['linhas']} treino={i['treino']} teste={i['teste']} "
                f"janelas={i['janelas_treino']}+{i['janelas_teste']} por classe={i['janelas_por_classe']} "
                f"({time.time() - t:.0f}s)")
    keep = T.PREP                 # prep_ctx, ao ser importado, troca T.PREP; volta no fim
    sys.path.insert(0, str(CT))
    import abertura_v6 as AV
    assert AV.tx is T
    ctxdir = T.ROOT / "xai" / "prep-ctx-v6"
    for scen in OLD["xrce"]:
        assert not (ctxdir / f"{scen}_xrce.parquet").is_symlink()
        AV.prep_v6(scen, "xrce", ctxdir, T.WIN_GAP_MS)
    T.PREP = keep
    log("PREP_FIM")


# ------------------------------------------------------------------ por fluxo (configurações a e c)
def cmd_fluxo(a) -> None:
    from sklearn.ensemble import RandomForestClassifier
    from sklearn.utils.class_weight import compute_sample_weight
    from xgboost import XGBClassifier
    assert T.MODEL_SEED == a.seed, "XAI_MODEL_SEED tem de ser a semente pedida"
    proto = a.proto
    assert T.MERGE_DOS == (proto == "zenoh"), "Zenoh com XAI_MERGE_DOS=1, XRCE sem"
    cfg = "zenoh-dos1" if proto == "zenoh" else "xrce-fluxo"
    d = OUT / cfg / f"seed-{a.seed}"
    d.mkdir(parents=True, exist_ok=True)
    cols = T.feature_sets(proto)["A"]
    te = T.load_prep(TARGET, proto)
    classes = sorted(te.Attack_Type.unique().tolist())
    idx = {c: i for i, c in enumerate(classes)}
    X_te = te[cols].to_numpy(dtype=np.float32)
    y_te = te.Attack_Type.map(idx).to_numpy(dtype=np.int32)
    j_te = te.janela.astype(str).to_numpy()
    del te
    gc.collect()
    trains = a.trains or (V6 + OLD[proto])
    for tr in trains:
        if all((d / f"{tr}_{m}.json").exists() for m in a.models):
            log(f"{cfg} {tr}: já feito")
            continue
        if not (T.PREP / f"{tr}_{proto}.parquet").exists():
            log(f"{cfg} {tr}: SEM PREPARO, pulado")
            continue
        df = T.load_prep(tr, proto)
        cl = sorted(df.Attack_Type.unique().tolist())
        assert cl == classes, f"classes diferentes em {tr}_{proto}: {cl}"
        m_tr = df.split.to_numpy() == "train"
        X = df.loc[m_tr, cols].to_numpy(dtype=np.float32)
        y = df.loc[m_tr, "Attack_Type"].map(idx).to_numpy(dtype=np.int32)
        n_win = int(df.loc[m_tr, "janela"].nunique())
        del df
        gc.collect()
        for mn in a.models:
            if (d / f"{tr}_{mn}.json").exists():
                continue
            t = time.time()
            if mn == "xgb":
                m = XGBClassifier(num_class=len(classes), **T.XGB_PARAMS)
                m.fit(X, y, sample_weight=compute_sample_weight("balanced", y).astype(np.float32))
            else:
                m = RandomForestClassifier(**T.RF_PARAMS)
                m.fit(X, y)
            fit_s = time.time() - t
            pred = np.argmax(m.predict_proba(X_te), axis=1).astype(np.int32)
            rec = save_cell(d, f"{tr}_{mn}", classes, y_te, pred, j_te,
                            dict(config=cfg, treino=tr, modelo=mn, semente=a.seed, n_treino=int(len(y)),
                                 janelas_treino=n_win, fit_s=round(fit_s)))
            log(f"{cfg} semente {a.seed} {tr:13s} {mn}: macro {rec['macro']:.4f} {rec['ic']} (fit {fit_s:.0f}s) "
                f"{rec['f1_classe']}")
            del m, pred
            gc.collect()
        del X, y
        gc.collect()
    log(f"FLUXO_FIM {cfg} {a.seed}")


# ------------------------------------------------------------------ XRCE com contexto (configuração b)
def cmd_ctx(a) -> None:
    sys.path.insert(0, str(CT))
    import abertura_v6 as AV
    H = AV.H
    assert AV.tx is T and H.tx is T
    H.PREP = T.ROOT / "xai" / "prep-ctx-v6"
    mod = H.load_idea(Path(a.module))
    cfg = a.cfg
    trains = a.trains or (V6 + OLD["xrce"])
    St = H.Scen(mod, TARGET, "xrce", rules=False)
    classes = sorted(np.unique(St.label).tolist())
    code = {c: i for i, c in enumerate(classes)}
    yt = np.array([code[c] for c in St.label], dtype=np.int32)
    for seed in a.seeds:
        d = OUT / cfg / f"seed-{seed}"
        d.mkdir(parents=True, exist_ok=True)
    for tr in trains:
        if all((OUT / cfg / f"seed-{s}" / f"{tr}_{m}.json").exists() for s in a.seeds for m in a.models):
            log(f"{cfg} {tr}: já feito")
            continue
        S = H.Scen(mod, tr, "xrce", rules=False)
        assert sorted(np.unique(S.label).tolist()) == classes, f"classes diferentes em {tr}"
        Y = np.array([code[c] for c in S.label], dtype=np.int32)
        for seed in a.seeds:
            d = OUT / cfg / f"seed-{seed}"
            itr = S.rows("", "train", CAP_TR, seed)
            Xtr, ytr = S.X(itr), Y[itr]
            ite = St.rows("", "all", None, seed)
            for kind in a.models:
                if (d / f"{tr}_{kind}.json").exists():
                    continue
                t = time.time()
                m, present = H.fit(kind, seed, Xtr, ytr)
                pred = H.predict(m, present, St.X(ite))
                rec = save_cell(d, f"{tr}_{kind}", classes, yt[ite], pred, St.jan[ite],
                                dict(config=cfg, treino=tr, modelo=kind, semente=seed, n_treino=int(len(itr)),
                                     features=S.cols, fit_s=round(time.time() - t)))
                log(f"{cfg} semente {seed} {tr:13s} {kind}: macro {rec['macro']:.4f} {rec['ic']} "
                    f"({time.time() - t:.0f}s) {rec['f1_classe']}")
                del m, pred
            del Xtr
            gc.collect()
        del S, Y
        gc.collect()
    log(f"CTX_FIM {cfg} {a.seeds}")


def main() -> None:
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("prep")
    f = sub.add_parser("fluxo")
    f.add_argument("--proto", required=True, choices=["zenoh", "xrce"])
    f.add_argument("--seed", type=int, required=True)
    f.add_argument("--models", nargs="+", default=["xgb", "rf"])
    f.add_argument("--trains", nargs="+")
    c = sub.add_parser("ctx")
    c.add_argument("--seeds", nargs="+", type=int, required=True)
    c.add_argument("--models", nargs="+", default=["xgb", "rf"])
    c.add_argument("--trains", nargs="+")
    c.add_argument("--module", default=str(MODULE))
    c.add_argument("--cfg", default="xrce-ctx")
    a = ap.parse_args()
    {"prep": cmd_prep, "fluxo": cmd_fluxo, "ctx": cmd_ctx}[a.cmd](a)


if __name__ == "__main__":
    main()
