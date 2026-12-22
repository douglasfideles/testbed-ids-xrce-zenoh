#!/usr/bin/env python3
"""Bootstrap PAREADO de janelas do D1-r2 sobre as matrizes de confusão por janela gravadas pelo poder.py.

Em cada reamostragem (estratificada por classe da janela, como transfer_xai.window_bootstrap_f1, semente 20261123)
as MESMAS janelas entram para o piso (D1-v6), para a v6 (D2-wifi-v6f) e para cada treino; Δ = treino − piso.
Saídas em <P>/out/: tabela.csv (por semente), resumo.csv (entre sementes), classes.csv (Δ por classe), controles.csv.
Uso: analisa.py [--boot 2000]
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

import numpy as np
import pandas as pd

P = Path("/root/analise/v6-abertura/pos/st2/poder-do-teste")
OUT = P / "out"
SEED = 20261123
FLOOR, V6 = "D1-v6", "D2-wifi-v6f"
ORDER = ["D1-v6", "D2-wifi-v6f", "D3-wifi-v6f", "D2", "D2-netimpair", "D2-wifi", "D2-wifi-v6z", "D3-wifi"]
SUBSETS = {"zenoh-dos1": {"sem_MitM": lambda c: c != "MitM"},
           "xrce-ctx": {"sem_MitM": lambda c: c != "MitM", "trio": lambda c: c in ("DoS-Heavy", "DoS-Light", "Scan"),
                        "nao_calibradas": lambda c: c in ("Benign", "Fuzzing", "DiscoveryFlood", "RoguePublisher")},
           "xrce-fluxo": {"sem_MitM": lambda c: c != "MitM",
                          "nao_calibradas": lambda c: c in ("Benign", "Fuzzing", "DiscoveryFlood", "RoguePublisher")}}


def f1_batch(cm):
    """cm: (B, n, n) -> F1 por classe (B, n)."""
    tp = np.diagonal(cm, axis1=1, axis2=2).astype(np.float64)
    den = 2.0 * tp + (cm.sum(axis=1) - tp) + (cm.sum(axis=2) - tp)
    return np.divide(2.0 * tp, den, out=np.zeros_like(tp), where=den > 0)


def ci(x):
    return np.percentile(x, [2.5, 97.5])


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--boot", type=int, default=2000)
    a = ap.parse_args()
    rows, crow = [], []
    for cdir in sorted(p for p in OUT.iterdir() if p.is_dir()):
        cfg = cdir.name
        for sdir in sorted(cdir.glob("seed-*")):
            seed = int(sdir.name.split("-", 1)[1])
            alvo = np.load(sdir / "alvo.npz", allow_pickle=True)
            classes = [str(c) for c in alvo["classes"]]
            wcls = alvo["wcls"]
            n_win = len(wcls)
            rng = np.random.default_rng(SEED)
            strata = [np.flatnonzero(wcls == c) for c in range(len(classes)) if (wcls == c).any()]
            counts = np.zeros((a.boot, n_win), dtype=np.int32)
            for b in range(a.boot):
                ch = np.concatenate([rng.choice(w, size=len(w), replace=True) for w in strata])
                counts[b] = np.bincount(ch, minlength=n_win)
            cells = {}
            for f in sdir.glob("*.npz"):
                if f.name == "alvo.npz":
                    continue
                tr, mn = f.stem.rsplit("_", 1)
                cmw = np.load(f)["cmw"].astype(np.int64)
                full = f1_batch(cmw.sum(axis=0)[None])[0]
                boot = f1_batch(np.einsum("bw,wij->bij", counts, cmw, optimize=True))
                cells[(tr, mn)] = (full, boot)
            subs = {"macro": lambda c: True, **SUBSETS.get(cfg, {})}
            for (tr, mn), (full, boot) in cells.items():
                for sname, sel in subs.items():
                    k = np.array([sel(c) for c in classes])
                    pt, bt = full[k].mean(), boot[:, k].mean(axis=1)
                    r = dict(config=cfg, semente=seed, modelo=mn, treino=tr, medida=sname, f1=pt,
                             ic_lo=ci(bt)[0], ic_hi=ci(bt)[1])
                    for ref, tag in ((FLOOR, "piso"), (V6, "v6")):
                        if (ref, mn) in cells and ref != tr:
                            rf, rb = cells[(ref, mn)]
                            d = bt - rb[:, k].mean(axis=1)
                            r[f"d_{tag}"] = pt - rf[k].mean()
                            r[f"d_{tag}_lo"], r[f"d_{tag}_hi"] = ci(d)
                    rows.append(r)
                if (FLOOR, mn) in cells and tr != FLOOR:
                    rf, rb = cells[(FLOOR, mn)]
                    for i, c in enumerate(classes):
                        d = boot[:, i] - rb[:, i]
                        lo, hi = ci(d)
                        crow.append(dict(config=cfg, semente=seed, modelo=mn, treino=tr, classe=c, f1=full[i],
                                         f1_piso=rf[i], d_piso=full[i] - rf[i], d_lo=lo, d_hi=hi))
    t = pd.DataFrame(rows)
    t["ordem"] = t.treino.map({s: i for i, s in enumerate(ORDER)})
    t = t.sort_values(["config", "medida", "modelo", "semente", "ordem"]).drop(columns="ordem")
    t.to_csv(OUT / "tabela.csv", index=False, float_format="%.4f")
    cl = pd.DataFrame(crow)
    cl.to_csv(OUT / "classes.csv", index=False, float_format="%.4f")
    g = t.groupby(["config", "medida", "modelo", "treino"], sort=False)
    res = g.agg(sementes=("semente", "nunique"), f1_media=("f1", "mean"), f1_dp=("f1", lambda x: x.std(ddof=0)),
                d_piso_media=("d_piso", "mean"),
                sementes_abaixo=("d_piso_hi", lambda x: int((x < 0).sum())),
                sementes_acima=("d_piso_lo", lambda x: int((x > 0).sum())),
                d_v6_media=("d_v6", "mean"),
                sementes_abaixo_v6=("d_v6_hi", lambda x: int((x < 0).sum()))).reset_index()
    first = t[t.semente == SEED].set_index(["config", "medida", "modelo", "treino"])
    for c in ["f1", "ic_lo", "ic_hi", "d_piso", "d_piso_lo", "d_piso_hi", "d_v6", "d_v6_lo", "d_v6_hi"]:
        res[f"s1_{c}"] = [first[c].get(k, np.nan) if c in first else np.nan
                          for k in zip(res.config, res.medida, res.modelo, res.treino)]
    res.to_csv(OUT / "resumo.csv", index=False, float_format="%.4f")
    # controles de rótulo embaralhado (A-perm) já rodados: só leitura
    ctl = []
    for proto_dir in ("controles-zenoh-dos1", "controles-xrce-fluxo"):
        for f in sorted((P.parent.parent / proto_dir).glob("seed-*/metricas.csv")):
            m = pd.read_csv(f)
            m = m[(m.classe == "macro") & (m.teste == "D1-r2") & (m.treino != "D1-r2")]
            for _, r in m.iterrows():
                ctl.append(dict(fonte=proto_dir, semente=f.parent.name, conjunto=r.conjunto, modelo=r.modelo,
                                treino=r.treino, f1=r.f1, ic_lo=r.ic_low, ic_hi=r.ic_high))
    pd.DataFrame(ctl).to_csv(OUT / "controles.csv", index=False, float_format="%.4f")
    with pd.option_context("display.width", 250, "display.max_rows", 500, "display.max_columns", 30):
        print(res[res.medida == "macro"][["config", "modelo", "treino", "sementes", "f1_media", "f1_dp", "s1_f1",
                                           "s1_d_piso", "s1_d_piso_lo", "s1_d_piso_hi", "d_piso_media",
                                           "sementes_abaixo", "sementes_acima", "s1_d_v6", "sementes_abaixo_v6"]]
              .round(4).to_string(index=False))
    print("ANALISA_FIM")


if __name__ == "__main__":
    main()
