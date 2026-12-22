#!/usr/bin/env python3
"""diag21: quais Benign do D1-r2 o Zenoh emulado chama de RoguePublisher (réplicas, adendo §26). Só diagnóstico.

Retreina, na semente 20261123, com os mesmos parâmetros do poder.py (conjunto A, DoS unido, XGBoost com peso balanceado,
RF com T.RF_PARAMS), as células: D1-v6 xgb (piso), D2-wifi-v6f xgb/rf, D2-wifi-v6f-r2 xgb/rf, D2-wifi-v6f-r3 xgb/rf.
Confere o macro contra o JSON do poder.py (tem de repetir), marca os Benign do D1-r2 previstos como RoguePublisher e grava:
  linhas.csv     Benign + RoguePublisher do D1-r2 com metadados (linha do CSV = linha do preparo), features e, por modelo,
                 a previsão e a probabilidade de RP
  grupos.csv     mediana das 57 features por grupo: D1-r2 Benign marcado / Benign não marcado / RP; e, por captura de treino,
                 Benign e RP do treino
  importancia.json  ganho do XGBoost (top 20) por treino
Roda no docker d2/xai com ANALYSIS_ROOT=<poder-do-teste>/root, XAI_MERGE_DOS=1, XAI_MODEL_SEED=20261123, split 20261210/150000.
"""
from __future__ import annotations

import json
import sys
import time
from pathlib import Path

import numpy as np
import pandas as pd

sys.path.insert(0, "/root/testbed-d2wifi/processing")
import transfer_xai as T  # noqa: E402  congelado, só importado

P = Path("/root/analise/v6-abertura/pos/st2/poder-do-teste")
OUT = Path(sys.argv[1])
OUT.mkdir(parents=True, exist_ok=True)
SEED = 20261123
assert T.ROOT == P / "root" and T.MERGE_DOS and T.MODEL_SEED == SEED and T.SPLIT_SEED == 20261210
CELLS = [("D1-v6", "xgb"), ("D2-wifi-v6f", "xgb"), ("D2-wifi-v6f", "rf"), ("D2-wifi-v6f-r2", "xgb"),
         ("D2-wifi-v6f-r2", "rf"), ("D2-wifi-v6f-r3", "xgb"), ("D2-wifi-v6f-r3", "rf")]
META = ["src_ip", "dst_ip", "src_port", "dst_port", "protocol", "bidirectional_first_seen_ms",
        "bidirectional_last_seen_ms", "application_name", "Attack_Type"]


def log(*a):
    print(f"[{time.strftime('%H:%M:%S')}]", *a, flush=True)


def main() -> None:
    from sklearn.ensemble import RandomForestClassifier
    from sklearn.utils.class_weight import compute_sample_weight
    from xgboost import XGBClassifier
    cols = T.feature_sets("zenoh")["A"]
    te = T.load_prep("D1-r2", "zenoh")
    classes = sorted(te.Attack_Type.unique().tolist())
    idx = {c: i for i, c in enumerate(classes)}
    rp, bn = idx["RoguePublisher"], idx["Benign"]
    meta = pd.read_csv(T.ROOT / f"datasets-{T.FAMILY}" / "D1-r2" / "dataset-zenoh.csv", usecols=META)[META]
    lab = meta.Attack_Type.astype(str).replace({"DoS-Heavy": "DoS", "DoS-Light": "DoS"})
    assert len(meta) == len(te) and (lab.to_numpy() == te.Attack_Type.astype(str).to_numpy()).all(), "linha do CSV ≠ preparo"
    X_te = te[cols].to_numpy(dtype=np.float32)
    y_te = te.Attack_Type.map(idx).to_numpy()
    keep = np.flatnonzero((y_te == bn) | (y_te == rp))
    rows = pd.concat([meta.iloc[keep].reset_index(drop=True), te.iloc[keep][cols + ["janela"]].reset_index(drop=True)], axis=1)
    rows.insert(0, "linha", keep)
    grupos, imp = [], {}
    for tr, mn in CELLS:
        df = T.load_prep(tr, "zenoh")
        assert sorted(df.Attack_Type.unique().tolist()) == classes
        m_tr = df.split.to_numpy() == "train"
        X = df.loc[m_tr, cols].to_numpy(dtype=np.float32)
        y = df.loc[m_tr, "Attack_Type"].map(idx).to_numpy(dtype=np.int32)
        if mn == "xgb":
            for c in ("Benign", "RoguePublisher"):
                g = df.loc[m_tr & (df.Attack_Type == c).to_numpy(), cols].median()
                grupos.append(dict(grupo=f"treino {tr} {c}", n=int((m_tr & (df.Attack_Type == c).to_numpy()).sum()), **g))
        del df
        t = time.time()
        if mn == "xgb":
            m = XGBClassifier(num_class=len(classes), **T.XGB_PARAMS)
            m.fit(X, y, sample_weight=compute_sample_weight("balanced", y).astype(np.float32))
            g = m.get_booster().get_score(importance_type="gain")
            imp[tr] = sorted(((cols[int(k[1:])] if k.startswith("f") and k[1:].isdigit() else k, round(v, 1))
                              for k, v in g.items()), key=lambda x: -x[1])[:20]
        else:
            m = RandomForestClassifier(**T.RF_PARAMS)
            m.fit(X, y)
        proba = m.predict_proba(X_te)
        pred = np.argmax(proba, axis=1)
        cm = np.zeros((len(classes), len(classes)), dtype=np.int64)
        np.add.at(cm, (y_te, pred), 1)
        tp = np.diag(cm).astype(float)
        f1 = 2 * tp / np.maximum(2 * tp + (cm.sum(0) - tp) + (cm.sum(1) - tp), 1)
        ref = json.loads((P / "out" / "zenoh-dos1" / f"seed-{SEED}" / f"{tr}_{mn}.json").read_text())["macro"]
        log(f"{tr} {mn}: macro {f1.mean():.4f} (poder.py {ref:.4f}; dif {f1.mean() - ref:+.1e}) Benign->RP {cm[bn, rp]} "
            f"RP->RP {cm[rp, rp]}/{cm[rp].sum()} fit {time.time() - t:.0f}s")
        tag = f"{tr.replace('D2-wifi-v6f', 'D2').replace('D1-v6', 'piso')}_{mn}"
        rows[f"pred_{tag}"] = [classes[i] for i in pred[keep]]
        rows[f"pRP_{tag}"] = proba[keep, rp].round(4)
        del m, X, y, proba, pred
    flag_cols = [c for c in rows.columns if c.startswith("pred_")]
    rows["n_modelos_RP"] = sum((rows[c] == "RoguePublisher").astype(int) for c in flag_cols)
    rows.to_csv(OUT / "linhas.csv", index=False)
    b = rows[rows.Attack_Type == "Benign"]
    for nome, sel in (("D1-r2 Benign marcado (>=1 modelo)", b.n_modelos_RP > 0),
                      ("D1-r2 Benign marcado (>=3 modelos)", b.n_modelos_RP >= 3),
                      ("D1-r2 Benign nao marcado", b.n_modelos_RP == 0)):
        grupos.append(dict(grupo=nome, n=int(sel.sum()), **b.loc[sel, cols].median()))
    r = rows[rows.Attack_Type == "RoguePublisher"]
    grupos.append(dict(grupo="D1-r2 RoguePublisher", n=len(r), **r[cols].median()))
    pd.DataFrame(grupos).to_csv(OUT / "grupos.csv", index=False, float_format="%.4g")
    (OUT / "importancia.json").write_text(json.dumps(imp, indent=1))
    # resumo
    log("Benign marcados por modelo:", {c: int((b[c] == "RoguePublisher").sum()) for c in flag_cols})
    log("n_modelos_RP entre os Benign:", b.n_modelos_RP.value_counts().sort_index().to_dict())
    mk = b[b.n_modelos_RP > 0]
    for c in ("src_ip", "dst_ip", "dst_port", "protocol", "application_name"):
        log(f"marcados por {c}:", mk[c].value_counts().head(8).to_dict(), "| todos Benign:", b[c].value_counts().head(8).to_dict())
    log("DIAG21_FIM")


if __name__ == "__main__":
    main()
