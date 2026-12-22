#!/usr/bin/env python3
"""Transferência entre cenários (macro-F1) e explicabilidade (SHAP), congelado e parametrizado.

Mesmo cálculo da rodada de 24/11/2026 feita no Colab pelos agentes (Drive: FEATURES/resultados):
  preparo  = antigravity/codigo.py  (janelas, split 70/30 por janela, 33/57 features)
  treino   = codex/codigo.py        (XGBoost e RandomForest, pesos balanceados, IC por bootstrap de janelas)
  shap     = codex/codigo.py        (TreeExplainer no XGBoost do conjunto A, mesma amostra do teste do D1)
Mudou só o que precisava para repetir com outros cenários sem reescrever nada:
  - os cenários são argumentos (antes: D1 e D2 fixos);
  - cada modelo é treinado uma vez e avaliado no teste de todos os cenários;
  - o controle de vazamento A+ID (src_port + dst_port), reprovado na auditoria de 24/11 porque o D2
    espelha as portas de serviço do D1, foi trocado pelos dois que a auditoria pediu:
      A+SP    conjunto A + só a porta de origem;
      A-perm  conjunto A com os rótulos de treino permutados entre janelas (deve cair para o acaso).

Uso (ROOT = raiz com datasets-limpos/, padrão: variável ANALYSIS_ROOT ou a raiz do repositório):
  transfer_xai.py prep  --scenarios D1 D2 D2-wifi D1-r2
  transfer_xai.py train --scenarios D1 D2-wifi D2 D1-r2 --out docs/transferencia-d2-wifi [--models xgb rf]
  transfer_xai.py shap  --scenarios D1 D2-wifi D2 D1-r2 --out docs/transferencia-d2-wifi
  v6 (docs/v6/PLANO-V6.md §3.6; sem estas variáveis o comportamento é o de antes):
  XAI_SPLIT_SEED=20261210 transfer_xai.py prep --scenarios D1-v6 D1-r2 D2-wifi-v6 D3-wifi-v6
  XAI_SPLIT_SEED=20261210 transfer_xai.py janelas --scenarios D1-v6 --split train --out docs/v6/janelas-calibracao.csv
  XAI_SPLIT_SEED=20261210 XAI_TEST_SCENARIO_WHOLE=D1-r2 transfer_xai.py train --scenarios D1-v6 D1-r2 ... --out <novo>

Conjuntos de features: A (33 no XRCE-DDS, sem as 24 flags TCP constantes; 57 no Zenoh);
A-C = A sem *_min_ps, *_mean_ps, *_max_ps e *_stddev_ps, mantendo src2dst_stddev_ps.
Seed 20261123. O treino é retomável: cada (protocolo, conjunto, cenário de treino, modelo) concluído
fica em <out>/metricas.csv e não é refeito.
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

SEED = 20261123
N_BOOT = 500
ROOT = Path(os.environ.get("ANALYSIS_ROOT") or Path(__file__).resolve().parents[1])
# Variante dos dados. Padrão: datasets-limpos, XRCE-DDS com 33 features (regra do projeto).
# XAI_FAMILY=sem-ruido XAI_XRCE_57=1 XAI_TAG=grupo = configuração do notebook comum do grupo (Frente 5):
# dataset sem-ruído e as 57 features também no XRCE-DDS. O preparo e os modelos ficam em pastas próprias.
FAMILY = os.environ.get("XAI_FAMILY", "limpos")
XRCE_57 = os.environ.get("XAI_XRCE_57", "") == "1"
TAG = os.environ.get("XAI_TAG", "")
PREP = ROOT / "xai" / ("prep" + (f"-{TAG}" if TAG else ""))
# XAI_MERGE_DOS=1: DoS-Heavy e DoS-Light contam como UMA classe ("DoS") no treino, na avaliação e no SHAP.
# Os dois usam o mesmo pacote e só mudam a taxa; por fluxo são indistinguíveis, e a escolha entre eles por
# desempate movia o macro-F1 de 8 classes em até 0,12 entre execuções. O preparo (split por janela) é o mesmo;
# só os modelos ficam em pasta própria.
MERGE_DOS = os.environ.get("XAI_MERGE_DOS", "") == "1"
# --- v6 (10/12/2026; aditivo: sem as variáveis abaixo, nada muda) ------------------------------------------
# XAI_SPLIT_SEED: semente do split 70/30 por janela (padrão = SEED, 20261123). Com outra semente, o preparo e os
#   modelos vão para pastas próprias (sufixo -split<semente>), para não misturar com o cache do split antigo, e o
#   preparo grava também <cenário>_<proto>.janelas.csv (janela, classe, split, início/fim) — a lista de janelas
#   de calibração da v6 sai daí (subcomando `janelas`). A semente do bootstrap, da permutação (A-perm) e da
#   amostra do SHAP continua SEED; a do modelo continua XAI_MODEL_SEED.
# XAI_TEST_SCENARIO_WHOLE: no `train`, um cenário de teste DIFERENTE do de treino entra inteiro (treino + teste do
#   split dele) como teste. "1"/"all" = todos os cenários; ou uma lista "D1-r2,D2-wifi-v6". O cenário de treino é
#   sempre avaliado só no próprio teste. As linhas de metricas.csv ganham a coluna teste_inteiro. Use um --out
#   próprio (o script recusa misturar com um metricas.csv feito sem a variável).
_SPLIT_ENV = os.environ.get("XAI_SPLIT_SEED", "").strip()
SPLIT_SEED = int(_SPLIT_ENV) if _SPLIT_ENV else SEED
SPLIT_TAG = f"-split{SPLIT_SEED}" if SPLIT_SEED != SEED else ""
_WHOLE_ENV = os.environ.get("XAI_TEST_SCENARIO_WHOLE", "").strip()
WHOLE_ON = _WHOLE_ENV not in ("", "0")
WHOLE_ALL = _WHOLE_ENV.lower() in ("1", "all", "todos")
WHOLE_SET = set() if (not WHOLE_ON or WHOLE_ALL) else {s for s in _WHOLE_ENV.replace(",", " ").split() if s}


def test_whole(te_sc: str, tr_sc: str) -> bool:
    """O cenário de teste entra inteiro? (só com XAI_TEST_SCENARIO_WHOLE e nunca no próprio cenário de treino)."""
    return WHOLE_ON and te_sc != tr_sc and (WHOLE_ALL or te_sc in WHOLE_SET)


if SPLIT_TAG:
    PREP = PREP.with_name(PREP.name + SPLIT_TAG)
MODELS = ROOT / "xai" / ("models" + (f"-{TAG}" if TAG else "") + SPLIT_TAG + ("-dos1" if MERGE_DOS else ""))


def load_prep(scen: str, proto: str) -> "pd.DataFrame":
    df = pd.read_parquet(PREP / f"{scen}_{proto}.parquet")
    if MERGE_DOS:
        df["Attack_Type"] = df["Attack_Type"].astype(str).replace({"DoS-Heavy": "DoS", "DoS-Light": "DoS"})
    return df

PREFIXES = ["bidirectional", "src2dst", "dst2src"]
DUR_FEATS = [f"{p}_duration_ms" for p in PREFIXES]
VOL_FEATS = [f"{p}_{m}" for p in PREFIXES for m in ["packets", "bytes"]]
PS_FEATS = [f"{p}_{s}_ps" for p in PREFIXES for s in ["min", "mean", "stddev", "max"]]
PIAT_FEATS = [f"{p}_{s}_piat_ms" for p in PREFIXES for s in ["min", "mean", "stddev", "max"]]
FLAG_NAMES = ["syn", "cwr", "ece", "urg", "ack", "psh", "rst", "fin"]
TCP_FLAGS = [f"{p}_{fl}_packets" for p in PREFIXES for fl in FLAG_NAMES]
ALL_57 = DUR_FEATS + VOL_FEATS + PS_FEATS + PIAT_FEATS + TCP_FLAGS
XRCE_33 = DUR_FEATS + VOL_FEATS + PS_FEATS + PIAT_FEATS
assert len(ALL_57) == 57 and len(XRCE_33) == 33
META_COLS = ["Attack_Type", "janela", "split", "src_port", "dst_port"]
PS_SUFFIXES = ("_min_ps", "_mean_ps", "_max_ps", "_stddev_ps")
PROTOS = ["xrce", "zenoh"]

JOBS = int(os.environ.get("XAI_JOBS", "-1"))          # núcleos por modelo (para rodar os dois protocolos lado a lado)
MODEL_SEED = int(os.environ.get("XAI_MODEL_SEED", SEED))   # só a semente do modelo; o split não muda
# XAI_WIN_GAP_MS: intervalo entre fluxos de um ataque que abre janela nova (padrão 60 s, o das análises
# publicadas). No NetSecBed cada janela real tem os fluxos longos no início e os de fim de sessão 120 s
# depois; com 60 s a janela real vira duas e o split separa começo e fim da mesma janela. Lá se usa 150000.
WIN_GAP_MS = int(os.environ.get("XAI_WIN_GAP_MS", "60000"))
XGB_PARAMS = dict(n_estimators=100, max_depth=6, learning_rate=0.1, subsample=0.8, colsample_bytree=0.8,
                  max_bin=128, tree_method="hist", objective="multi:softprob", eval_metric="mlogloss",
                  random_state=MODEL_SEED, n_jobs=JOBS)
RF_PARAMS = dict(n_estimators=100, max_depth=16, min_samples_leaf=2, class_weight="balanced",
                 random_state=MODEL_SEED, n_jobs=JOBS)


def log(*a) -> None:
    print(f"[{time.strftime('%H:%M:%S')}]", *a, flush=True)


def base_features(proto: str) -> list:
    return XRCE_33 if (proto == "xrce" and not XRCE_57) else ALL_57


def feature_sets(proto: str) -> dict:
    base = base_features(proto)
    drop_c = [c for c in base if c.endswith(PS_SUFFIXES) and c != "src2dst_stddev_ps"]
    return {"A": base, "A-C": [c for c in base if c not in drop_c], "A+SP": base + ["src_port"]}


# ---------------------------------------------------------------- preparo (antigravity)
def prep_one(scen: str, proto: str, force: bool) -> dict:
    from sklearn.model_selection import GroupShuffleSplit
    out = PREP / f"{scen}_{proto}.parquet"
    info_p = PREP / f"{scen}_{proto}.json"
    win_p = PREP / f"{scen}_{proto}.janelas.csv"            # só com XAI_SPLIT_SEED (v6)
    if out.exists() and info_p.exists() and not force and (not _SPLIT_ENV or win_p.exists()):
        info = json.loads(info_p.read_text())
        # v6: o cache não guardava o XAI_WIN_GAP_MS nem a família; com XAI_SPLIT_SEED, refaz se mudaram
        if not _SPLIT_ENV or (info.get("win_gap_ms") == WIN_GAP_MS and info.get("familia") == FAMILY
                              and info.get("semente_split") == SPLIT_SEED):
            return info
    feat = base_features(proto)
    src = ROOT / f"datasets-{FAMILY}" / scen / f"dataset-{proto}.csv"
    df = pd.read_csv(src, usecols=feat + ["Attack_Type", "bidirectional_first_seen_ms", "src_port", "dst_port"])
    df = df[feat + ["Attack_Type", "bidirectional_first_seen_ms", "src_port", "dst_port"]]
    ts = df["bidirectional_first_seen_ms"].to_numpy(dtype=np.int64)
    cls_arr = df["Attack_Type"].astype(str).to_numpy()
    janela = np.empty(len(df), dtype=object)
    mask_b = cls_arr == "Benign"                                   # benigno: blocos de 10 min
    ts_b = ts[mask_b]
    janela[mask_b] = [f"Benign_b{int(x)}" for x in (ts_b - ts_b.min()) // 600_000]
    for cls in sorted(set(cls_arr) - {"Benign"}):                  # ataques: janela nova se o intervalo passa de 60 s
        idx = np.flatnonzero(cls_arr == cls)
        idx_s = idx[np.argsort(ts[idx], kind="mergesort")]
        gaps = np.empty(len(idx_s), dtype=np.int64)
        gaps[0] = 0
        gaps[1:] = (np.diff(ts[idx_s]) > WIN_GAP_MS).astype(np.int64)
        janela[idx_s] = [f"{cls}_w{int(w)}" for w in np.cumsum(gaps)]
    split = np.empty(len(df), dtype=object)
    win = {}
    for cls in sorted(set(cls_arr)):                               # 70/30 por janela, classe a classe
        idx = np.flatnonzero(cls_arr == cls)
        grp = janela[idx]
        n_win = len(np.unique(grp))
        if n_win >= 2:
            tr, te = next(GroupShuffleSplit(n_splits=1, test_size=0.30, random_state=SPLIT_SEED).split(idx, groups=grp))
            split[idx[tr]], split[idx[te]] = "train", "test"
            win[cls] = (n_win, len(np.unique(grp[tr])), len(np.unique(grp[te])))
        else:
            split[idx] = "train"
            win[cls] = (n_win, n_win, 0)
    df["janela"], df["split"] = janela, split
    if _SPLIT_ENV:                                                 # v6: lista de janelas com início e fim (ms)
        wl = (df.groupby(["janela", "split"], sort=True)
                .agg(classe=("Attack_Type", "first"), t_ini_ms=("bidirectional_first_seen_ms", "min"),
                     t_fim_ms=("bidirectional_first_seen_ms", "max"), fluxos=("Attack_Type", "size"))
                .reset_index())
        wl.insert(0, "protocolo", proto)
        wl.insert(0, "cenario", scen)
        wl["semente_split"] = SPLIT_SEED
        wl["win_gap_ms"] = WIN_GAP_MS
        wl["familia"] = FAMILY            # o split depende da família (nº de janelas por classe): quem avalia
        PREP.mkdir(parents=True, exist_ok=True)   # precisa usar a MESMA família e o mesmo XAI_WIN_GAP_MS
        wl[["cenario", "protocolo", "classe", "janela", "split", "t_ini_ms", "t_fim_ms", "fluxos", "semente_split",
            "win_gap_ms", "familia"]].sort_values(["classe", "t_ini_ms"]).to_csv(win_p, index=False)
    df = df.drop(columns=["bidirectional_first_seen_ms"])
    tr_w = set(df.loc[df.split == "train", "janela"].unique())
    te_w = set(df.loc[df.split == "test", "janela"].unique())
    assert not (tr_w & te_w), f"vazamento de janela em {scen}_{proto}"
    df[feat] = df[feat].astype(np.float32)
    df[["src_port", "dst_port"]] = df[["src_port", "dst_port"]].astype(np.int32)
    df = df[feat + META_COLS]
    PREP.mkdir(parents=True, exist_ok=True)
    df.to_parquet(out, index=False)
    info = dict(cenario=scen, protocolo=proto, linhas=len(df), treino=int((df.split == "train").sum()),
                teste=int((df.split == "test").sum()), features=len(feat), janelas_treino=len(tr_w),
                janelas_teste=len(te_w), janelas_por_classe=win,
                fluxos_por_classe=df.Attack_Type.value_counts().to_dict())
    if _SPLIT_ENV:
        info.update(semente_split=SPLIT_SEED, win_gap_ms=WIN_GAP_MS, familia=FAMILY)
    info_p.write_text(json.dumps(info, ensure_ascii=False, indent=1))
    return info


def cmd_prep(a) -> None:
    for scen in a.scenarios:
        for proto in PROTOS:
            t = time.time()
            i = prep_one(scen, proto, a.force)
            log(f"prep {scen}_{proto}: linhas={i['linhas']} treino={i['treino']} teste={i['teste']} "
                f"janelas={i['janelas_treino']}+{i['janelas_teste']} ({time.time() - t:.0f}s)")


# ---------------------------------------------------------------- avaliação (codex)
def window_bootstrap_f1(y_true, y_pred, janelas, n_classes, n_boot=N_BOOT, seed=SEED):
    uniq_j, inv = np.unique(janelas, return_inverse=True)
    n_win = len(uniq_j)
    win_cls = np.empty(n_win, dtype=np.int32)
    win_cls[inv] = y_true
    flat = inv * (n_classes * n_classes) + y_true * n_classes + y_pred
    M = np.bincount(flat, minlength=n_win * n_classes * n_classes).reshape(n_win, n_classes, n_classes)
    win_by_cls = [np.where(win_cls == c)[0] for c in range(n_classes)]
    rng = np.random.default_rng(seed)
    per_cls = np.zeros((n_boot, n_classes))
    macro = np.zeros(n_boot)
    for b in range(n_boot):
        chosen = np.concatenate([rng.choice(w, size=len(w), replace=True) for w in win_by_cls if len(w)])
        cm = M[chosen].sum(axis=0)
        tp = np.diag(cm).astype(np.float64)
        den = 2.0 * tp + (cm.sum(axis=0) - tp) + (cm.sum(axis=1) - tp)
        f1s = np.divide(2.0 * tp, den, out=np.zeros_like(tp), where=den > 0)
        per_cls[b], macro[b] = f1s, f1s.mean()
    return np.percentile(macro, [2.5, 97.5]), np.percentile(per_cls, [2.5, 97.5], axis=0)


def evaluate(model, X_te, y_te, j_te, classes, base: dict):
    from sklearn.metrics import average_precision_score, confusion_matrix, f1_score
    n = len(classes)
    proba = model.predict_proba(X_te)
    pred = np.argmax(proba, axis=1).astype(np.int32)
    cm = confusion_matrix(y_te, pred, labels=list(range(n)))
    f1c = f1_score(y_te, pred, labels=list(range(n)), average=None, zero_division=0)
    pr = [float(average_precision_score((y_te == c).astype(np.int32), proba[:, c])) if (y_te == c).any() else np.nan
          for c in range(n)]
    ci_m, ci_c = window_bootstrap_f1(y_te, pred, j_te, n)
    rows = [dict(base, classe="macro", f1=float(f1c.mean()), prauc=float(np.nanmean(pr)), ic_low=float(ci_m[0]),
                 ic_high=float(ci_m[1]), n_teste=int(len(y_te)))]
    for c, name in enumerate(classes):
        rows.append(dict(base, classe=name, f1=float(f1c[c]), prauc=pr[c], ic_low=float(ci_c[0, c]),
                         ic_high=float(ci_c[1, c]), n_teste=int((y_te == c).sum())))
    return rows, cm.tolist()


def permute_window_labels(y_tr: np.ndarray, j_tr: np.ndarray) -> np.ndarray:
    """Embaralha o rótulo ENTRE janelas de treino (cada janela continua com um rótulo só)."""
    uniq, inv = np.unique(j_tr, return_inverse=True)
    wcls = np.empty(len(uniq), dtype=np.int32)
    wcls[inv] = y_tr
    return np.random.default_rng(SEED).permutation(wcls)[inv]


def cmd_train(a) -> None:
    from sklearn.ensemble import RandomForestClassifier
    from sklearn.utils.class_weight import compute_sample_weight
    from xgboost import XGBClassifier
    out = ROOT / a.out
    out.mkdir(parents=True, exist_ok=True)
    MODELS.mkdir(parents=True, exist_ok=True)
    met_p, cm_p = out / "metricas.csv", out / "matrizes_confusao.json"
    rows = pd.read_csv(met_p).to_dict("records") if met_p.exists() else []
    if rows and (WHOLE_ON != ("teste_inteiro" in rows[0])):   # v6: não misturar teste inteiro com teste do split
        raise SystemExit(f"{met_p} foi feito {'sem' if WHOLE_ON else 'com'} XAI_TEST_SCENARIO_WHOLE; use outro --out")
    if WHOLE_SET - set(a.scenarios):                          # v6: nome errado viraria teste do split em silêncio
        raise SystemExit(f"XAI_TEST_SCENARIO_WHOLE cita cenário fora de --scenarios: {sorted(WHOLE_SET - set(a.scenarios))}")
    cms =json.loads(cm_p.read_text()) if cm_p.exists() else {}
    done = {(r["protocolo"], r["conjunto"], r["treino"], r["modelo"]) for r in rows}
    t0 = time.time()

    def save() -> None:
        pd.DataFrame(rows).to_csv(met_p, index=False)
        cm_p.write_text(json.dumps(cms))

    for proto in a.protos:
        fsets = feature_sets(proto)
        data, classes = {}, None
        for sc in a.scenarios:
            df = load_prep(sc, proto)
            cl = sorted(df.Attack_Type.unique().tolist())
            classes = classes or cl
            assert cl == classes, f"classes diferentes em {sc}_{proto}: {cl}"
            data[sc] = df
        idx = {c: i for i, c in enumerate(classes)}
        sp = {}
        for sc, df in data.items():
            tr = df.split.to_numpy() == "train"
            sp[sc] = dict(tr=tr, y_tr=df.loc[tr, "Attack_Type"].map(idx).to_numpy(dtype=np.int32),
                          y_te=df.loc[~tr, "Attack_Type"].map(idx).to_numpy(dtype=np.int32),
                          j_tr=df.loc[tr, "janela"].to_numpy(), j_te=df.loc[~tr, "janela"].to_numpy())
        log(f"=== {proto}: {', '.join(f'{s} {len(d)}' for s, d in data.items())} | classes {classes}")
        for fs in a.fsets:
            perm = fs == "A-perm"
            cols = fsets["A" if perm else fs]
            X = {(sc, k): data[sc].loc[sp[sc]["tr"] if k == "tr" else ~sp[sc]["tr"], cols].to_numpy(dtype=np.float32)
                 for sc in a.scenarios for k in ("tr", "te")}
            for model_name in (["xgb"] if perm else a.models):
                label = {"xgb": "XGBoost", "rf": "RandomForest"}[model_name]
                for tr_sc in a.scenarios:
                    if (proto, fs, tr_sc, label) in done:
                        continue
                    y_tr = sp[tr_sc]["y_tr"]
                    if perm:
                        y_tr = permute_window_labels(y_tr, sp[tr_sc]["j_tr"])
                    t1 = time.time()
                    if model_name == "xgb":
                        m = XGBClassifier(num_class=len(classes), **XGB_PARAMS)
                        m.fit(X[(tr_sc, "tr")], y_tr, sample_weight=compute_sample_weight("balanced", y_tr).astype(np.float32))
                        if fs == "A" and MODEL_SEED == SEED:
                            m.save_model(MODELS / f"xgb_{proto}_{tr_sc}_A.json")
                    else:
                        m = RandomForestClassifier(**RF_PARAMS)
                        m.fit(X[(tr_sc, "tr")], y_tr)
                    fit_s = time.time() - t1
                    res = []
                    for te_sc in a.scenarios:
                        base = dict(protocolo=proto, modelo=label, treino=tr_sc, teste=te_sc,
                                    avaliacao=f"{tr_sc}->{te_sc}", conjunto=fs)
                        if WHOLE_ON:
                            base["teste_inteiro"] = test_whole(te_sc, tr_sc)
                        if WHOLE_ON and base["teste_inteiro"]:      # v6: cenário-alvo inteiro (treino + teste dele)
                            s = sp[te_sc]
                            r, cm = evaluate(m, np.concatenate([X[(te_sc, "tr")], X[(te_sc, "te")]]),
                                             np.concatenate([s["y_tr"], s["y_te"]]),
                                             np.concatenate([s["j_tr"], s["j_te"]]), classes, base)
                        else:
                            r, cm = evaluate(m, X[(te_sc, "te")], sp[te_sc]["y_te"], sp[te_sc]["j_te"], classes, base)
                        rows.extend(r)
                        cms[f"{proto}|{label}|{tr_sc}->{te_sc}|{fs}"] = dict(classes=classes, cm=cm)
                        res.append(f"{te_sc} {r[0]['f1']:.4f}")
                    save()
                    done.add((proto, fs, tr_sc, label))
                    log(f"[{(time.time() - t0) / 60:5.1f} min] {proto} {label:12s} {fs:6s} treino {tr_sc:8s} "
                        f"(fit {fit_s:5.0f}s) macro-F1 no teste de: {' | '.join(res)}")
                    del m
                    gc.collect()
            del X
            gc.collect()
        del data, sp
        gc.collect()
    save()
    log(f"TREINO_FIM {(time.time() - t0) / 60:.1f} min, {len(rows)} linhas em {met_p}")


# ---------------------------------------------------------------- SHAP (codex)
def cmd_shap(a) -> None:
    import shap
    from xgboost import XGBClassifier
    out = ROOT / a.out
    ref = a.scenarios[0]
    shap_rows, jac_rows, info = [], [], {}
    for proto in a.protos:
        df = load_prep(ref, proto)
        feats = feature_sets(proto)["A"]
        classes = sorted(df.Attack_Type.unique().tolist())
        te = df[df.split == "test"].reset_index(drop=True)
        rng = np.random.default_rng(SEED)
        parts = []
        for c in classes:                                # mesma amostra do teste do cenário de referência
            i = te.index[te.Attack_Type == c].to_numpy()
            parts.append(np.sort(rng.choice(i, size=400, replace=False)) if len(i) > 400 else i)
        sel = np.concatenate(parts)
        X = te.loc[sel, feats].to_numpy(dtype=np.float32)
        y = te.loc[sel, "Attack_Type"].to_numpy().astype(str)
        info[proto] = dict(n=int(len(X)), por_classe={c: int((y == c).sum()) for c in classes})
        top, sv_all = {}, {}
        for sc in a.scenarios:
            m = XGBClassifier()
            m.load_model(MODELS / f"xgb_{proto}_{sc}_A.json")
            sv = shap.TreeExplainer(m).shap_values(X)
            if isinstance(sv, list):
                sv = np.stack(sv, axis=-1)
            assert sv.shape == (len(X), len(feats), len(classes)), sv.shape
            sv_all[sc] = sv.astype(np.float32)
            top[sc] = {}
            for ci, c in enumerate(classes):
                ma = np.abs(sv[:, :, ci]).mean(axis=0)
                order = np.argsort(-ma)[:10]
                top[sc][c] = [feats[j] for j in order]
                shap_rows += [dict(protocolo=proto, treino=sc, classe=c, rank=r, feature=feats[j],
                                   mean_abs_shap=float(ma[j])) for r, j in enumerate(order, 1)]
            log(f"shap {proto} modelo {sc}: {len(X)} fluxos")
        for sc in a.scenarios[1:]:
            for c in classes:
                s1, s2 = set(top[ref][c]), set(top[sc][c])
                jac_rows.append(dict(protocolo=proto, par=f"{ref}x{sc}", cenario=sc, classe=c,
                                     jaccard=len(s1 & s2) / len(s1 | s2), n_comum=len(s1 & s2),
                                     features_comuns=", ".join(sorted(s1 & s2))))
        np.savez_compressed(out / f"shap_{proto}.npz", X=X, y=y, feats=np.array(feats), classes=np.array(classes),
                            **{f"sv_{sc}": v for sc, v in sv_all.items()})
    pd.DataFrame(shap_rows).to_csv(out / "shap_top10.csv", index=False)
    pd.DataFrame(jac_rows).to_csv(out / "shap_jaccard.csv", index=False)
    (out / "shap_amostra.json").write_text(json.dumps(info, ensure_ascii=False, indent=1))
    log("SHAP_FIM")


# ---------------------------------------------------------------- janelas (v6)
def cmd_janelas(a) -> None:
    """Junta as listas <cenário>_<proto>.janelas.csv do preparo (feito com XAI_SPLIT_SEED) num CSV só.
    --split train = janelas de calibração da v6 (docs/v6/janelas-calibracao.csv)."""
    if not _SPLIT_ENV:
        raise SystemExit("defina XAI_SPLIT_SEED (a mesma do preparo)")
    parts = []
    for scen in a.scenarios:
        for proto in a.protos:
            f = PREP / f"{scen}_{proto}.janelas.csv"
            if not f.exists():
                raise SystemExit(f"falta {f}: rode `prep` com XAI_SPLIT_SEED={SPLIT_SEED}")
            parts.append(pd.read_csv(f))
    w = pd.concat(parts, ignore_index=True)
    for col in ("semente_split", "familia"):    # uma lista só = um split só (o win_gap_ms pode variar por cenário)
        if col in w.columns and w[col].nunique() > 1:
            raise SystemExit(f"listas com {col} diferentes: {sorted(w[col].astype(str).unique())}")
    if a.split != "all":
        w = w[w.split == a.split]
    out = Path(a.out) if Path(a.out).is_absolute() else ROOT / a.out
    out.parent.mkdir(parents=True, exist_ok=True)
    w.to_csv(out, index=False)
    log(f"janelas: {len(w)} ({a.split}) -> {out}; por protocolo e classe: "
        + "; ".join(f"{p}/{c} {n}" for (p, c), n in w.groupby(["protocolo", "classe"]).size().items()))


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("prep")
    p.add_argument("--scenarios", nargs="+", required=True)
    p.add_argument("--force", action="store_true")
    p.set_defaults(fn=cmd_prep)
    p = sub.add_parser("janelas", help="v6: lista de janelas do split (precisa de XAI_SPLIT_SEED)")
    p.add_argument("--scenarios", nargs="+", required=True)
    p.add_argument("--protos", nargs="+", default=PROTOS)
    p.add_argument("--split", default="train", choices=["train", "test", "all"])
    p.add_argument("--out", required=True, help="arquivo CSV (ex.: docs/v6/janelas-calibracao.csv)")
    p.set_defaults(fn=cmd_janelas)
    for name, fn in (("train", cmd_train), ("shap", cmd_shap)):
        p = sub.add_parser(name)
        p.add_argument("--scenarios", nargs="+", required=True, help="o primeiro é a referência (D1)")
        p.add_argument("--out", required=True)
        p.add_argument("--protos", nargs="+", default=PROTOS)
        p.add_argument("--models", nargs="+", default=["xgb", "rf"], choices=["xgb", "rf"])
        p.add_argument("--fsets", nargs="+", default=["A", "A-C", "A+SP", "A-perm"])
        p.set_defaults(fn=fn)
    a = ap.parse_args()
    a.fn(a)
    versions = {}
    for mod in ("numpy", "pandas", "sklearn", "xgboost", "shap", "pyarrow"):
        try:
            versions[mod] = __import__(mod).__version__
        except Exception:
            pass
    if getattr(a, "out", None) and a.cmd != "janelas":
        extra = {}
        if _SPLIT_ENV:
            extra["seed_split"] = SPLIT_SEED
        if WHOLE_ON:
            extra["teste_inteiro"] = "todos" if WHOLE_ALL else sorted(WHOLE_SET)
        (ROOT / a.out / f"versoes-{a.cmd}.json").write_text(json.dumps(dict(seed=SEED, seed_modelo=MODEL_SEED, familia=FAMILY, xrce_57=XRCE_57, args=sys.argv[1:], **extra, **versions), indent=1))


if __name__ == "__main__":
    main()
