"""Volta 2 (P5 H5b): mecanismo da queda do XGBoost Zenoh ao retreinar sem Benign.
Testa se a queda em NetSecBed-wifi-v6f->D1-proto (0,863->0,612; 48/48 Memory->FragBomb) e
D1-proto->NetSecBed-wifi-v6f (0,674->0,592; 15/27 Memory->FragBomb em 4/5 seeds) decorre de:
  - H5b-1 (escala do sample_weight): sem Benign (~67% das linhas), compute_sample_weight('balanced')
    encolhe os pesos das 6 classes de ataque em ~3x, reforçando min_child_weight/reg_lambda no XGBoost
    (mas não no RF). Teste: 6 classes com peso reescalado pela razão exata (N_7/7)/(N_6/6) e sem peso.
  - H5b-2 (estrutura/features): compara importâncias (gain) e distribuições de Memory vs FragBomb.
Roda em Docker (d2/xai), somente leitura em /root/analise, grava só em os.environ['OUT'].
"""
import json
import os
import sys
import time
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.metrics import confusion_matrix, f1_score
from sklearn.utils.class_weight import compute_sample_weight
from xgboost import XGBClassifier

sys.path.insert(0, "/root/testbed-d2wifi/processing")
import transfer_xai as T  # noqa: E402

assert os.environ.get("XAI_SPLIT_SEED") == "20261210"
assert os.environ.get("XAI_WIN_GAP_MS") == "150000"
assert not T.MERGE_DOS

OUT = Path(os.environ["OUT"])
OUT.mkdir(parents=True, exist_ok=True)
SEEDS = [20261123, 1, 2, 3, 4]
NJ = int(os.environ.get("NSB_JOBS", "3"))


def log(*a):
    print(f"[{time.strftime('%H:%M:%S')}]", *a, flush=True)


def f1_ataques_from_cm(classes, cm):
    cm = np.asarray(cm, dtype=np.float64)
    a = [i for i, c in enumerate(classes) if c != "Benign"]
    sub = cm[np.ix_(a, range(len(classes)))]
    tp = np.array([cm[i, i] for i in a])
    fp = np.array([sub[:, i].sum() - cm[i, i] for i in a])
    fn = sub.sum(1) - tp
    den = 2.0 * tp + fp + fn
    f = np.divide(2.0 * tp, den, out=np.zeros_like(tp), where=den > 0)
    return float(f.mean()), {classes[i]: float(val) for i, val in zip(a, f)}


def run_xgb(Xtr, ytr, Xte, yte, classes, seed, weight_mode, scale_factor=1.0):
    p = dict(T.XGB_PARAMS, random_state=seed, n_jobs=NJ)
    m = XGBClassifier(num_class=len(classes), **p)
    if weight_mode == "balanced":
        w = compute_sample_weight("balanced", ytr).astype(np.float32)
        m.fit(Xtr, ytr, sample_weight=w)
    elif weight_mode == "balanced_escala7":
        w = (compute_sample_weight("balanced", ytr) * scale_factor).astype(np.float32)
        m.fit(Xtr, ytr, sample_weight=w)
    elif weight_mode == "sem_peso":
        m.fit(Xtr, ytr)
    else:
        raise ValueError(weight_mode)
    pred = np.argmax(m.predict_proba(Xte), axis=1)
    cm = confusion_matrix(yte, pred, labels=list(range(len(classes)))).tolist()
    m6, pc = f1_ataques_from_cm(classes, cm)
    imp = m.get_booster().get_score(importance_type="gain")
    return m6, pc, cm, imp


def main():
    proto = "zenoh"
    cols = T.feature_sets(proto)["A"]
    P, E = "D1-proto", "NetSecBed-wifi-v6f"
    full = {s: T.load_prep(s, proto) for s in (P, E)}
    classes7 = sorted(full[P].Attack_Type.unique())
    classes6 = [c for c in classes7 if c != "Benign"]
    idx7 = {c: i for i, c in enumerate(classes7)}
    idx6 = {c: i for i, c in enumerate(classes6)}

    # 1. Distribuições de Memory vs FragBomb nos dois cenários (treino e teste)
    dist = {}
    for sc in (P, E):
        d = full[sc]
        for sp in ("train", "test"):
            sub = d[d.split == sp]
            for cl in ("Zenoh-Memory", "Zenoh-FragBomb"):
                g = sub[sub.Attack_Type == cl]
                dist[f"{sc}|{sp}|{cl}"] = {
                    "n": int(len(g)),
                    "janelas": int(g.janela.nunique()),
                    "mediana": {c: float(g[c].median()) for c in cols},
                    "p10": {c: float(g[c].quantile(0.10)) for c in cols},
                    "p90": {c: float(g[c].quantile(0.90)) for c in cols},
                }

    # 2. Comparação dos regimes de peso (split e inteiro)
    rows = []
    detalhes = {}
    configs = [
        ("split", f"{P}->{E}", full[P][full[P].split == "train"], full[E][full[E].split == "test"]),
        ("split", f"{E}->{P}", full[E][full[E].split == "train"], full[P][full[P].split == "test"]),
        ("inteiro", f"{P}(inteiro)->{E}(inteiro)", full[P], full[E]),
        ("inteiro", f"{E}(inteiro)->{P}(inteiro)", full[E], full[P]),
    ]

    for escopo, cel, dtr7, dte7 in configs:
        dtr6 = dtr7[dtr7.Attack_Type != "Benign"]
        dte6 = dte7[dte7.Attack_Type != "Benign"]
        # razão exata entre o peso balanceado em 7 classes (N_7 / (7 * n_c)) e em 6 classes (N_6 / (6 * n_c))
        scale7 = (len(dtr7) / 7.0) / (len(dtr6) / 6.0)
        log(f"{escopo} {cel}: N7={len(dtr7)} N6={len(dtr6)} scale7={scale7:.4f}")

        Xtr7 = dtr7[cols].to_numpy(np.float32)
        ytr7 = dtr7.Attack_Type.map(idx7).to_numpy(np.int32)
        Xte7 = dte7[cols].to_numpy(np.float32)
        yte7 = dte7.Attack_Type.map(idx7).to_numpy(np.int32)

        Xtr6 = dtr6[cols].to_numpy(np.float32)
        ytr6 = dtr6.Attack_Type.map(idx6).to_numpy(np.int32)
        Xte6 = dte6[cols].to_numpy(np.float32)
        yte6 = dte6.Attack_Type.map(idx6).to_numpy(np.int32)

        regimes = [
            ("7c_balanced", Xtr7, ytr7, Xte7, yte7, classes7, "balanced", 1.0),
            ("6c_balanced", Xtr6, ytr6, Xte6, yte6, classes6, "balanced", 1.0),
            ("6c_escala7", Xtr6, ytr6, Xte6, yte6, classes6, "balanced_escala7", scale7),
            ("6c_sem_peso", Xtr6, ytr6, Xte6, yte6, classes6, "sem_peso", 1.0),
        ]
        for reg, Xtr, ytr, Xte, yte, cl, wm, sf in regimes:
            m6s, mems, m2fb = [], [], []
            imp_s1 = None
            cms_reg = {}
            for s in SEEDS:
                m6, pc, cm, imp = run_xgb(Xtr, ytr, Xte, yte, cl, s, wm, sf)
                i_mem = cl.index("Zenoh-Memory")
                i_fb = cl.index("Zenoh-FragBomb")
                mem_to_fb = int(cm[i_mem][i_fb])
                mem_tot = int(sum(cm[i_mem]))
                rows.append(dict(
                    escopo=escopo, celula=cel, regime=reg, semente=s,
                    scale_factor=sf, macro6=m6,
                    f1_memory=pc["Zenoh-Memory"], f1_fragbomb=pc["Zenoh-FragBomb"],
                    f1_keepalive=pc["Zenoh-Keepalive"], f1_sequence=pc["Zenoh-Sequence"],
                    f1_protofuzz=pc["Zenoh-ProtoFuzz"], f1_timestamp=pc["Zenoh-Timestamp"],
                    memory_to_fragbomb=mem_to_fb, memory_total=mem_tot,
                ))
                m6s.append(m6)
                mems.append(pc["Zenoh-Memory"])
                m2fb.append(mem_to_fb)
                cms_reg[str(s)] = cm
                if s == 20261123:
                    imp_s1 = sorted(
                        [(cols[int(k[1:])] if k.startswith("f") and k[1:].isdigit() else k, float(v))
                         for k, v in imp.items()],
                        key=lambda x: -x[1],
                    )[:12]
            log(f"  {reg:14s}: macro6={np.mean(m6s):.4f} (dp={np.std(m6s, ddof=1):.4f}) "
                f"Memory_F1={np.mean(mems):.4f} Mem->FB={m2fb}")
            detalhes[f"{escopo}|{cel}|{reg}"] = dict(
                scale_factor=float(sf),
                macro6_mean=float(np.mean(m6s)),
                macro6_sd=float(np.std(m6s, ddof=1)),
                memory_to_fragbomb_por_semente=m2fb,
                top12_gain_s1=imp_s1,
                classes=cl,
                cms=cms_reg,
            )

    pd.DataFrame(rows).to_csv(OUT / "v2_p5_xgb_semben_metricas.csv", index=False)
    (OUT / "v2_p5_xgb_semben.json").write_text(
        json.dumps(dict(distribuicoes=dist, resultados=detalhes), ensure_ascii=False, indent=1)
    )
    log("V2_P5_FIM")


if __name__ == "__main__":
    main()
