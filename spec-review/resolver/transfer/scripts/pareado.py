#!/usr/bin/env python3
"""spec-transfer: diferenças pareadas e veredito NI (§25) sobre matrizes de confusão POR JANELA do D1-r2.

Generaliza veredito_v62.py/veredito_rep.py (mesmo bootstrap: estratificado pela classe da janela,
rng = default_rng(20261123), mesmas reamostragens para todas as células de uma medida).

Células: --cell NOME=PASTA_CFG:TREINO  (lê PASTA_CFG/seed-S/TREINO_MODELO.npz e PASTA_CFG/seed-S/alvo.npz).
  --floor NOME            célula do piso (veredito NI de cada célula --ni contra ela; placebo de semente do piso)
  --ni NOME ...           células com veredito NI
  --pair A,B ...          d = F1(A) − F1(B), por semente e na média das sementes
  --group NOME=A+B+C      célula "versão": média do F1 das células A, B, C (capturas fixas) em cada reamostragem
Medidas: macro; sem_MitM; e sem_MitM_BN_RP (descritiva: sem MitM, Benign e RoguePublisher).
Saídas: por-semente.csv, veredito.csv, pares.csv (+ pares-media.csv com IC da média das sementes).
"""
from __future__ import annotations

import argparse
from pathlib import Path

import numpy as np
import pandas as pd

SEED = 20261123
MARGINS = [0.005, 0.01, 0.02]
LEVELS = {95: (2.5, 97.5), 90: (5.0, 95.0)}
MEASURES = {"macro": lambda c: True, "sem_MitM": lambda c: c != "MitM",
            "sem_MitM_BN_RP": lambda c: c not in ("MitM", "Benign", "RoguePublisher")}


def f1_batch(cm):
    tp = np.diagonal(cm, axis1=1, axis2=2).astype(np.float64)
    den = 2.0 * tp + (cm.sum(axis=1) - tp) + (cm.sum(axis=2) - tp)
    return np.divide(2.0 * tp, den, out=np.zeros_like(tp), where=den > 0)


def boot_counts(wcls, n_cls, B):
    rng = np.random.default_rng(SEED)
    strata = [np.flatnonzero(wcls == c) for c in range(n_cls) if (wcls == c).any()]
    counts = np.zeros((B, len(wcls)), dtype=np.int32)
    for b in range(B):
        ch = np.concatenate([rng.choice(w, size=len(w), replace=True) for w in strata])
        counts[b] = np.bincount(ch, minlength=len(wcls))
    return counts


def label(passes, infs, n):
    k = int(sum(passes))
    if k == n:
        return "não inferior"
    if any(infs):
        return f"inferior ({k} de {n} passam)"
    if k > 0:
        return f"não inferior em {k} de {n}"
    return "inconclusivo"


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--cell", action="append", required=True)
    ap.add_argument("--group", action="append", default=[])
    ap.add_argument("--floor", required=True)
    ap.add_argument("--ni", nargs="*", default=[])
    ap.add_argument("--pair", nargs="*", default=[])
    ap.add_argument("--models", nargs="+", default=["xgb", "rf"])
    ap.add_argument("--seeds", nargs="+", type=int, default=[20261123, 1, 2, 3, 4])
    ap.add_argument("--boot", type=int, default=2000)
    ap.add_argument("--out", type=Path, required=True)
    a = ap.parse_args()
    a.out.mkdir(parents=True, exist_ok=True)
    cells = {}
    for c in a.cell:
        name, rest = c.split("=", 1)
        d, tr = rest.rsplit(":", 1)
        cells[name] = (Path(d), tr)
    groups = {}
    for g in a.group:
        name, rest = g.split("=", 1)
        groups[name] = rest.split("+")
    ref = None
    cache = {}  # (seed, cell, model) -> (full f1 [K], boot f1 [B,K])
    missing = []
    for seed in a.seeds:
        for name, (d, tr) in cells.items():
            sdir = d / f"seed-{seed}"
            if not (sdir / "alvo.npz").exists():
                missing.append(str(sdir))
                continue
            alvo = np.load(sdir / "alvo.npz", allow_pickle=True)
            jan = [str(x) for x in alvo["janelas"]]
            if ref is None:
                ref = (jan, alvo["wcls"].copy(), [str(c) for c in alvo["classes"]])
                classes = ref[2]
                counts = boot_counts(ref[1], len(classes), a.boot)
            assert jan == ref[0] and list(alvo["wcls"]) == list(ref[1]) and [str(c) for c in alvo["classes"]] == classes, \
                f"alvo diferente em {sdir}"
            for mn in a.models:
                f = sdir / f"{tr}_{mn}.npz"
                if not f.exists():
                    missing.append(str(f))
                    continue
                cmw = np.load(f)["cmw"].astype(np.int64)
                full = f1_batch(cmw.sum(axis=0)[None])[0]
                boot = f1_batch(np.einsum("bw,wij->bij", counts, cmw, optimize=True))
                cache[(seed, name, mn)] = (full, boot)
    for m in missing:
        print("FALTA", m)
    print("classes:", classes, "janelas:", len(ref[0]), "boot:", a.boot)

    def get(seed, name, mn, k):
        """(ponto, vetor bootstrap) do macro na medida k; grupos = média das células."""
        if name in groups:
            parts = [get(seed, n, mn, k) for n in groups[name]]
            if any(p is None for p in parts):
                return None
            return np.mean([p[0] for p in parts]), np.mean([p[1] for p in parts], axis=0)
        if (seed, name, mn) not in cache:
            return None
        full, boot = cache[(seed, name, mn)]
        return full[k].mean(), boot[:, k].mean(axis=1)

    rows, prow, pmean = [], [], []
    for mname, sel in MEASURES.items():
        k = np.array([sel(c) for c in classes])
        for mn in a.models:
            # NI contra o piso + placebo
            pairs = [(n, s, n, a.floor, s) for n in a.ni for s in a.seeds]
            pairs += [("placebo " + a.floor, s, a.floor, a.floor, SEED) for s in a.seeds if s != SEED]
            for lab, s, ca, cb, sb in pairs:
                A, Bf = get(s, ca, mn, k), get(sb, cb, mn, k)
                if A is None or Bf is None:
                    continue
                d = A[1] - Bf[1]
                r = dict(medida=mname, modelo=mn, treino=lab, semente=s, f1=A[0], f1_piso=Bf[0], d=A[0] - Bf[0])
                for lv, (lo, hi) in LEVELS.items():
                    r[f"lo{lv}"], r[f"hi{lv}"] = np.percentile(d, [lo, hi])
                rows.append(r)
            # pares livres
            for p in a.pair:
                ca, cb = p.split(",")
                ds, pts = [], []
                for s in a.seeds:
                    A, Bv = get(s, ca, mn, k), get(s, cb, mn, k)
                    if A is None or Bv is None:
                        continue
                    d = A[1] - Bv[1]
                    lo, hi = np.percentile(d, [2.5, 97.5])
                    prow.append(dict(medida=mname, modelo=mn, A=ca, B=cb, semente=s, f1_A=A[0], f1_B=Bv[0],
                                     d=A[0] - Bv[0], lo95=lo, hi95=hi,
                                     sinal="A>B" if lo > 0 else ("A<B" if hi < 0 else "IC contém 0")))
                    ds.append(d)
                    pts.append(A[0] - Bv[0])
                if ds:
                    dm = np.mean(ds, axis=0)
                    lo, hi = np.percentile(dm, [2.5, 97.5])
                    sub = [r for r in prow if r["medida"] == mname and r["modelo"] == mn and r["A"] == ca and r["B"] == cb]
                    pmean.append(dict(medida=mname, modelo=mn, A=ca, B=cb, sementes=len(ds), d_media=float(np.mean(pts)),
                                      lo95_media=lo, hi95_media=hi,
                                      sementes_A_maior=sum(r["sinal"] == "A>B" for r in sub),
                                      sementes_A_menor=sum(r["sinal"] == "A<B" for r in sub),
                                      sementes_IC_0=sum(r["sinal"] == "IC contém 0" for r in sub),
                                      d_min=float(np.min(pts)), d_max=float(np.max(pts))))
    t = pd.DataFrame(rows)
    t.to_csv(a.out / "por-semente.csv", index=False, float_format="%.5f")
    res = []
    if len(t):
        for (mname, mn, tr), g in t.groupby(["medida", "modelo", "treino"], sort=False):
            r = dict(medida=mname, modelo=mn, treino=tr, sementes=len(g), f1_media=g.f1.mean(), f1_dp=g.f1.std(ddof=0),
                     f1_piso_media=g.f1_piso.mean(), d_media=g.d.mean(), d_min=g.d.min(), lo95_min=g.lo95.min())
            for lv in LEVELS:
                for m in MARGINS:
                    r[f"v_{lv}_{m}"] = label((g[f"lo{lv}"] > -m).tolist(), (g[f"hi{lv}"] < -m).tolist(), len(g))
            res.append(r)
    s = pd.DataFrame(res)
    s.to_csv(a.out / "veredito.csv", index=False, float_format="%.4f")
    pd.DataFrame(prow).to_csv(a.out / "pares.csv", index=False, float_format="%.5f")
    pm = pd.DataFrame(pmean)
    pm.to_csv(a.out / "pares-media.csv", index=False, float_format="%.5f")
    with pd.option_context("display.width", 250, "display.max_rows", 2000, "display.max_columns", 40,
                           "display.max_colwidth", 30):
        if len(s):
            print(s[["medida", "modelo", "treino", "sementes", "f1_media", "f1_piso_media", "d_media", "lo95_min",
                     "v_95_0.01", "v_90_0.01", "v_95_0.005", "v_95_0.02"]].round(4).to_string(index=False))
        if len(pm):
            print()
            print(pm.round(4).to_string(index=False))
    print("PAREADO_FIM")


if __name__ == "__main__":
    main()
