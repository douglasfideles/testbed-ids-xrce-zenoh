"""Volta 2 (critério §25 no NetSecBed XRCE, 7 classes): diferença pareada de janelas + sensibilidade + placebo.
Avalia NetSecBed-wifi-v6f (split de treino e inteiro, sem DiscoveryPoison) contra o piso físico por execução
(paridade da janela de 150 s do D1-proto, 7 classes) sobre as MESMAS janelas físicas de teste (metade impar e
metade par).
Bootstrap pareado das janelas de teste (2.000 reamostragens; 500 como conferência), estratificado por classe
e também global, 5 sementes, XGBoost e RF, margens 0,005 / 0,01 / 0,02 e ICs bilaterais de 90 % e 95 %.
Placebo (§25): piso semente s (s in 1..4) menos piso semente 20261123 nas mesmas janelas físicas.
Inclui ainda sensibilidade na 1ª semente removendo os 4 vetores ambíguos (semAmbiguos, ~5 min).
Roda em Docker (d2/xai), somente leitura em /root/analise, grava só em os.environ['OUT'].
Tempo estimado em 3 CPUs: ~32 min.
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


def run_block(dP, dE, cols, seeds, modo_lbl):
    par, impar = halves_exec(dP)
    emu_split = dE[dE.split == "train"].copy()
    classes = sorted(par.Attack_Type.unique())
    assert classes == sorted(impar.Attack_Type.unique()) == sorted(dE.Attack_Type.unique())
    K = len(classes)
    idx = {c: i for i, c in enumerate(classes)}

    alvos = {}
    for nome_alvo, dte in (("impar", impar), ("par", par)):
        Xte = dte[cols].to_numpy(np.float32)
        yte = dte.Attack_Type.map(idx).to_numpy(np.int32)
        j = dte.janela.astype(str).to_numpy()
        win_codes, uniq_wins = pd.factorize(j, sort=True)
        W = len(uniq_wins)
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

    cms = {}
    for tr_name, dtr in treinos.items():
        Xtr = dtr[cols].to_numpy(np.float32)
        ytr = dtr.Attack_Type.map(idx).to_numpy(np.int32)
        for mod in ("xgb", "rf"):
            for s in seeds:
                t0 = time.time()
                m = fit_model(mod, Xtr, ytr, s, K)
                for nome_alvo, alv in alvos.items():
                    if tr_name == f"piso_{nome_alvo}":
                        continue
                    p = np.argmax(m.predict_proba(alv["Xte"]), axis=1)
                    cms[(tr_name, nome_alvo, mod, s)] = window_cms(
                        alv["yte"], p, alv["win_codes"], alv["W"], K
                    )
                log(f"xrce {modo_lbl} tr={tr_name} {mod} s={s} ({time.time() - t0:.0f}s)")
                del m

    rows = []
    for nome_alvo, ref_tr in (("impar", "piso_par"), ("par", "piso_impar")):
        alv = alvos[nome_alvo]
        for mod in ("xgb", "rf"):
            for cand_tr in ("emu_inteiro", "emu_split"):
                for s in seeds:
                    for (bmode, B), cnt in alv["draws"].items():
                        r = eval_pair(cms[(cand_tr, nome_alvo, mod, s)], cms[(ref_tr, nome_alvo, mod, s)], cnt)
                        r.update(protocolo="xrce", classes_modo=modo_lbl, tipo="emulado_vs_piso",
                                 alvo=nome_alvo, candidato=cand_tr, referencia=ref_tr,
                                 modelo=mod, semente=s, boot_modo=bmode, B=B,
                                 janelas_teste=alv["W"], n_teste=len(alv["yte"]))
                        rows.append(r)
            for s in seeds[1:]:
                for (bmode, B), cnt in alv["draws"].items():
                    r = eval_pair(cms[(ref_tr, nome_alvo, mod, s)], cms[(ref_tr, nome_alvo, mod, 20261123)], cnt)
                    r.update(protocolo="xrce", classes_modo=modo_lbl, tipo="placebo_semente",
                             alvo=nome_alvo, candidato="placebo_piso", referencia=f"{ref_tr}_s20261123",
                             modelo=mod, semente=s, boot_modo=bmode, B=B,
                             janelas_teste=alv["W"], n_teste=len(alv["yte"]))
                    rows.append(r)
    return rows


def main():
    proto = "xrce"
    cols = T.feature_sets(proto)["A"]
    P, E = "D1-proto", "NetSecBed-wifi-v6f"
    full = {s: T.load_prep(s, proto) for s in (P, E)}

    # Bloco 1: 7 classes (sem DiscoveryPoison), 5 sementes
    dP7 = full[P][full[P].Attack_Type != "XRCE-DiscoveryPoison"].copy()
    dE7 = full[E][full[E].Attack_Type != "XRCE-DiscoveryPoison"].copy()
    rows = run_block(dP7, dE7, cols, SEEDS, "7c")
    pd.DataFrame(rows).to_csv(OUT / "v2_pareado_xrce.csv", index=False)

    # Bloco 2: sensibilidade sem os 4 vetores ambíguos, 1ª semente
    hh = lambda x: pd.util.hash_pandas_object(x[cols].round(4), index=False).astype(str).to_numpy()
    amb = set()
    for sc, x in full.items():
        g = pd.Series(x.Attack_Type.to_numpy(), index=hh(x)).groupby(level=0).nunique()
        amb |= set(g[g > 1].index)
    log("vetores ambiguos removidos na sensibilidade:", len(amb))
    sem = lambda x: x[(~pd.Series(hh(x)).isin(amb)).to_numpy() & (x.Attack_Type != "XRCE-DiscoveryPoison").to_numpy()].copy()
    rows += run_block(sem(full[P]), sem(full[E]), cols, [20261123], "7c_semAmbiguos_s1")

    df = pd.DataFrame(rows)
    df.to_csv(OUT / "v2_pareado_xrce.csv", index=False)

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

    (OUT / "v2_pareado_xrce_resumo.json").write_text(json.dumps(resumo, ensure_ascii=False, indent=1))
    log("V2_PAREADO_XRCE_FIM")


if __name__ == "__main__":
    main()
