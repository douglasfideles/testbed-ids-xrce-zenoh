"""Volta 2 (critério §25 no NetSecBed Zenoh): diferença pareada de janelas + sensibilidade + placebo.
Avalia NetSecBed-wifi-v6f (split de treino e inteiro) contra o piso físico por execução (paridade da janela
de 150 s do D1-proto) sobre as MESMAS janelas físicas de teste (metade impar e metade par), em:
  - 7 classes (com Benign)
  - 6 classes (sem Benign)
Bootstrap pareado das janelas de teste (2.000 reamostragens; 500 como conferência), estratificado por classe
(cada janela pertence a 1 classe; evita classe vazia) e também global (conferência), 5 sementes, XGBoost e RF,
margens 0,005 / 0,01 / 0,02 e ICs bilaterais de 90 % e 95 %.
Placebo (§25): piso semente s (s in 1..4) menos piso semente 20261123 nas mesmas janelas físicas.
Roda em Docker (d2/xai), somente leitura em /root/analise, grava só em os.environ['OUT'].
"""
import json
import os
import sys
import time
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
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
MARGENS = (0.005, 0.01, 0.02)
BOOT_SEED = 20261210


def log(*a):
    print(f"[{time.strftime('%H:%M:%S')}]", *a, flush=True)


def win_num(j):
    return int(str(j).rsplit("_", 1)[1][1:])


def halves_exec(df):
    nw = df.groupby("Attack_Type").janela.nunique()
    d = df[~df.Attack_Type.isin(nw[nw < 4].index)].copy()
    par = d.janela.map(win_num).to_numpy() % 2 == 0
    return d[par].copy(), d[~par].copy()


def fit_model(mod, X, y, seed, ncls):
    if mod == "xgb":
        p = dict(T.XGB_PARAMS, random_state=seed, n_jobs=NJ)
        m = XGBClassifier(num_class=ncls, **p)
        m.fit(X, y, sample_weight=compute_sample_weight("balanced", y).astype(np.float32))
    else:
        p = dict(T.RF_PARAMS, random_state=seed, n_jobs=NJ)
        m = RandomForestClassifier(**p)
        m.fit(X, y)
    return m


def window_cms(y, p, win_codes, W, K):
    flat = win_codes.astype(np.int64) * (K * K) + y.astype(np.int64) * K + p.astype(np.int64)
    return np.bincount(flat, minlength=W * K * K).reshape(W, K, K)


def macro_from_cms(cms):
    tp = np.diagonal(cms, axis1=-2, axis2=-1)
    den = cms.sum(axis=-1) + cms.sum(axis=-2)
    f1 = np.divide(2.0 * tp, den, out=np.zeros_like(tp, dtype=np.float64), where=den > 0)
    return f1.mean(axis=-1)


def make_draws(win_cls, K, B, mode, seed):
    W = len(win_cls)
    rng = np.random.default_rng(seed)
    counts = np.zeros((B, W), dtype=np.float64)
    if mode == "estratificado":
        for c in range(K):
            w_idx = np.flatnonzero(win_cls == c)
            draws = rng.integers(0, len(w_idx), size=(B, len(w_idx)))
            for b in range(B):
                np.add.at(counts[b], w_idx[draws[b]], 1.0)
    elif mode == "global":
        draws = rng.integers(0, W, size=(B, W))
        for b in range(B):
            np.add.at(counts[b], draws[b], 1.0)
    else:
        raise ValueError(mode)
    return counts


def eval_pair(cm_cand, cm_ref, counts):
    W, K, _ = cm_cand.shape
    pt_c = float(macro_from_cms(cm_cand.sum(axis=0)))
    pt_r = float(macro_from_cms(cm_ref.sum(axis=0)))
    pt_d = pt_c - pt_r
    c_b = (counts @ cm_cand.reshape(W, K * K)).reshape(-1, K, K)
    r_b = (counts @ cm_ref.reshape(W, K * K)).reshape(-1, K, K)
    diffs = macro_from_cms(c_b) - macro_from_cms(r_b)
    q025, q05, q50, q95, q975 = np.quantile(diffs, [0.025, 0.05, 0.50, 0.95, 0.975])
    res = dict(
        macro_cand=pt_c, macro_ref=pt_r, diff=pt_d,
        boot_mean=float(diffs.mean()), boot_med=float(q50),
        ic95_lo=float(q025), ic95_hi=float(q975),
        ic90_lo=float(q05), ic90_hi=float(q95),
    )
    for m in MARGENS:
        lbl = str(m).replace(".", "")
        res[f"passa_ic95_m{lbl}"] = bool(q025 > -m)
        res[f"inf_ic95_m{lbl}"] = bool(q975 < -m)
        res[f"passa_ic90_m{lbl}"] = bool(q05 > -m)
        res[f"inf_ic90_m{lbl}"] = bool(q95 < -m)
    return res


def veredito_5(df_sub, col_pass, col_inf):
    n_pass = int(df_sub[col_pass].sum())
    n_inf = int(df_sub[col_inf].sum())
    n = len(df_sub)
    if n_inf > 0:
        return f"inferior ({n_inf}/{n} abaixo; {n_pass}/{n} passa)"
    if n_pass == n:
        return "nao_inferior"
    if n_pass > 0:
        return f"nao_inferior_em_{n_pass}_de_{n}"
    return "inconclusivo"


def main():
    proto = "zenoh"
    cols = T.feature_sets(proto)["A"]
    P, E = "D1-proto", "NetSecBed-wifi-v6f"
    dP_all = T.load_prep(P, proto)
    dE_all = T.load_prep(E, proto)

    rows = []
    for modo_cls, drop_ben in (("7c", False), ("6c_semben", True)):
        dP = dP_all[dP_all.Attack_Type != "Benign"].copy() if drop_ben else dP_all.copy()
        dE = dE_all[dE_all.Attack_Type != "Benign"].copy() if drop_ben else dE_all.copy()
        par, impar = halves_exec(dP)
        emu_split = dE[dE.split == "train"].copy()
        classes = sorted(par.Attack_Type.unique())
        assert classes == sorted(impar.Attack_Type.unique()) == sorted(dE.Attack_Type.unique())
        K = len(classes)
        idx = {c: i for i, c in enumerate(classes)}

        # Prepara arrays de teste das duas metades físicas
        alvos = {}
        for nome_alvo, dte in (("impar", impar), ("par", par)):
            Xte = dte[cols].to_numpy(np.float32)
            yte = dte.Attack_Type.map(idx).to_numpy(np.int32)
            j = dte.janela.astype(str).to_numpy()
            win_codes, uniq_wins = pd.factorize(j, sort=True)
            W = len(uniq_wins)
            # confere que cada janela tem exatamente 1 classe
            w_nunique = pd.Series(yte).groupby(win_codes).nunique()
            assert (w_nunique == 1).all(), f"janela multiclasse em {nome_alvo}"
            win_cls = pd.Series(yte).groupby(win_codes).first().to_numpy()
            alvos[nome_alvo] = dict(
                Xte=Xte, yte=yte, win_codes=win_codes, W=W, win_cls=win_cls,
                draws={
                    ("estratificado", 2000): make_draws(win_cls, K, 2000, "estratificado", BOOT_SEED),
                    ("estratificado", 500): make_draws(win_cls, K, 500, "estratificado", BOOT_SEED),
                    ("global", 2000): make_draws(win_cls, K, 2000, "global", BOOT_SEED),
                },
            )

        treinos = {
            "piso_par": par,
            "piso_impar": impar,
            "emu_split": emu_split,
            "emu_inteiro": dE,
        }

        # Treina e armazena CMs por janela para cada (treino, alvo, mod, seed)
        cms = {}
        for tr_name, dtr in treinos.items():
            Xtr = dtr[cols].to_numpy(np.float32)
            ytr = dtr.Attack_Type.map(idx).to_numpy(np.int32)
            for mod in ("xgb", "rf"):
                for s in SEEDS:
                    m = fit_model(mod, Xtr, ytr, s, K)
                    for nome_alvo, alv in alvos.items():
                        # piso_par só avalia em impar; piso_impar só em par; emu avalia nos dois
                        if tr_name == f"piso_{nome_alvo}":
                            continue
                        p = np.argmax(m.predict_proba(alv["Xte"]), axis=1)
                        cms[(tr_name, nome_alvo, mod, s)] = window_cms(
                            alv["yte"], p, alv["win_codes"], alv["W"], K
                        )
                    del m
            log(f"zenoh {modo_cls} treino={tr_name} concluido")

        # Comparações pareadas emulado vs piso + placebo
        for nome_alvo, ref_tr in (("impar", "piso_par"), ("par", "piso_impar")):
            alv = alvos[nome_alvo]
            for mod in ("xgb", "rf"):
                for cand_tr in ("emu_inteiro", "emu_split"):
                    for s in SEEDS:
                        for (bmode, B), cnt in alv["draws"].items():
                            r = eval_pair(cms[(cand_tr, nome_alvo, mod, s)], cms[(ref_tr, nome_alvo, mod, s)], cnt)
                            r.update(protocolo=proto, classes_modo=modo_cls, tipo="emulado_vs_piso",
                                     alvo=nome_alvo, candidato=cand_tr, referencia=ref_tr,
                                     modelo=mod, semente=s, boot_modo=bmode, B=B,
                                     janelas_teste=alv["W"], n_teste=len(alv["yte"]))
                            rows.append(r)
                # Placebo: piso seed s vs piso seed 20261123
                for s in SEEDS[1:]:
                    for (bmode, B), cnt in alv["draws"].items():
                        r = eval_pair(cms[(ref_tr, nome_alvo, mod, s)], cms[(ref_tr, nome_alvo, mod, 20261123)], cnt)
                        r.update(protocolo=proto, classes_modo=modo_cls, tipo="placebo_semente",
                                 alvo=nome_alvo, candidato="placebo_piso", referencia=f"{ref_tr}_s20261123",
                                 modelo=mod, semente=s, boot_modo=bmode, B=B,
                                 janelas_teste=alv["W"], n_teste=len(alv["yte"]))
                        rows.append(r)

    df = pd.DataFrame(rows)
    df.to_csv(OUT / "v2_pareado_zenoh.csv", index=False)

    # Resumo principal (estratificado, B=2000)
    resumo = []
    sub2k = df[(df.boot_modo == "estratificado") & (df.B == 2000)]
    for keys, g in sub2k.groupby(["classes_modo", "tipo", "alvo", "candidato", "modelo"], sort=False):
        cmodo, tipo, alvo, cand, mod = keys
        item = dict(
            classes_modo=cmodo, tipo=tipo, alvo=alvo, candidato=cand, modelo=mod,
            n_seeds=int(len(g)),
            macro_cand_mean=float(g.macro_cand.mean()),
            macro_ref_mean=float(g.macro_ref.mean()),
            diff_mean=float(g.diff.mean()),
            diff_min=float(g.diff.min()),
            diff_max=float(g.diff.max()),
            ic95_lo_min=float(g.ic95_lo.min()),
            ic95_hi_max=float(g.ic95_hi.max()),
        )
        for m in MARGENS:
            lbl = str(m).replace(".", "")
            item[f"veredito_ic95_m{lbl}"] = veredito_5(g, f"passa_ic95_m{lbl}", f"inf_ic95_m{lbl}")
            item[f"veredito_ic90_m{lbl}"] = veredito_5(g, f"passa_ic90_m{lbl}", f"inf_ic90_m{lbl}")
        resumo.append(item)
        log(f"RESUMO {cmodo} {tipo} alvo={alvo} cand={cand} {mod}: "
            f"diff={item['diff_mean']:+.4f} [{item['ic95_lo_min']:+.4f}; {item['ic95_hi_max']:+.4f}] "
            f"m0.01(95%)={item['veredito_ic95_m001']}")

    (OUT / "v2_pareado_zenoh_resumo.json").write_text(json.dumps(resumo, ensure_ascii=False, indent=1))
    log("V2_PAREADO_ZENOH_FIM")


if __name__ == "__main__":
    main()
