#!/usr/bin/env python3
"""[v62a: cópia do veredito_rep.py com os treinos da v6.2 e só o Zenoh]
Critério de não-inferioridade do adendo v6.1, §25, aplicado às três capturas do D2 (rodada 1, r2, r3) e ao D3.

Lê as matrizes de confusão POR JANELA do D1-r2 gravadas pelo poder.py (st2/poder-do-teste/out/<cfg>/seed-*/<treino>_<modelo>.npz).
Bootstrap PAREADO igual ao analisa.py (estratificado pela classe da janela, rng = default_rng(20261123), mesmas janelas
para piso e treino): Δ = macro-F1(treino → D1-r2) − macro-F1(D1-v6 → D1-r2).

Veredito por caso (config × medida × modelo × treino), em cada margem m e nível de confiança:
  passa numa semente  = limite inferior do IC de Δ > −m
  inferior na semente = limite superior do IC de Δ < −m
  "não inferior" se passa nas 5; se alguma semente é inferior: "inferior (k de 5 passam)";
  senão "não inferior em k de 5" (k ≥ 1); senão "inconclusivo".
Placebo (§25, conferência de plausibilidade): D1-v6 semente s × D1-v6 semente 20261123, s = 1..4, mesmo critério.
Principal: m = 0,01, IC 95 %. Grade de sensibilidade: m ∈ {0,005; 0,01; 0,02} × {90 %, 95 %}.

Uso: veredito_rep.py [--boot 2000] --out <pasta>
"""
from __future__ import annotations

import argparse
from pathlib import Path

import numpy as np
import pandas as pd

P = Path("/root/analise/v6-abertura/pos/st2/poder-do-teste")
OUT_POD = P / "out"
SEED = 20261123
SEEDS = [20261123, 1, 2, 3, 4]
FLOOR = "D1-v6"
TRAINS = ["D2-wifi-v6f", "D2-wifi-v6f-r2", "D2-wifi-v6f-r3", "D3-wifi-v6f", "D2-wifi-v62f", "D2-wifi-v62f-r2", "D2-wifi-v62f-r3", "D2-wifi-v62f-r4", "D2-wifi-v62f-r5"]
CAPTURA = {"D2-wifi-v6f": "D2 rodada 1", "D2-wifi-v6f-r2": "D2 r2", "D2-wifi-v6f-r3": "D2 r3", "D3-wifi-v6f": "D3", "D2-wifi-v62f": "D2 v6.2 c1", "D2-wifi-v62f-r2": "D2 v6.2 c2", "D2-wifi-v62f-r3": "D2 v6.2 c3", "D2-wifi-v62f-r4": "D2 v6.2 extra r4 (§28)", "D2-wifi-v62f-r5": "D2 v6.2 extra r5 (§28)"}
SUBSETS = {"zenoh-dos1": {"macro": lambda c: True, "sem_MitM": lambda c: c != "MitM"}}
MARGINS = [0.005, 0.01, 0.02]
LEVELS = {95: (2.5, 97.5), 90: (5.0, 95.0)}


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
    ap.add_argument("--boot", type=int, default=2000)
    ap.add_argument("--out", type=Path, required=True)
    a = ap.parse_args()
    a.out.mkdir(parents=True, exist_ok=True)
    rows = []
    for cfg, subs in SUBSETS.items():
        cdir = OUT_POD / cfg
        ref_alvo = None
        cache = {}
        for seed in SEEDS:
            sdir = cdir / f"seed-{seed}"
            alvo = np.load(sdir / "alvo.npz", allow_pickle=True)
            jan = [str(x) for x in alvo["janelas"]]
            if ref_alvo is None:
                ref_alvo = (jan, alvo["wcls"].copy(), [str(c) for c in alvo["classes"]])
                classes = ref_alvo[2]
                counts = boot_counts(ref_alvo[1], len(classes), a.boot)
            assert jan == ref_alvo[0] and list(alvo["wcls"]) == list(ref_alvo[1]), f"janelas do alvo mudam entre sementes em {cfg}"
            for tr in [FLOOR] + TRAINS:
                for mn in ("xgb", "rf"):
                    f = sdir / f"{tr}_{mn}.npz"
                    if not f.exists():
                        print(f"FALTA {f}")
                        continue
                    cmw = np.load(f)["cmw"].astype(np.int64)
                    full = f1_batch(cmw.sum(axis=0)[None])[0]
                    boot = f1_batch(np.einsum("bw,wij->bij", counts, cmw, optimize=True))
                    cache[(seed, tr, mn)] = (full, boot)
        for sname, sel in subs.items():
            k = np.array([sel(c) for c in classes])
            for mn in ("xgb", "rf"):
                pairs = [(tr, seed, (seed, tr, mn), (seed, FLOOR, mn)) for tr in TRAINS for seed in SEEDS]
                pairs += [("placebo D1-v6", seed, (seed, FLOOR, mn), (SEED, FLOOR, mn)) for seed in SEEDS if seed != SEED]
                for tr, seed, kt, kf in pairs:
                    if kt not in cache or kf not in cache:
                        continue
                    (ft, bt), (ff, bf) = cache[kt], cache[kf]
                    d = bt[:, k].mean(axis=1) - bf[:, k].mean(axis=1)
                    r = dict(config=cfg, medida=sname, modelo=mn, treino=tr, captura=CAPTURA.get(tr, "placebo"),
                             semente=seed, f1=ft[k].mean(), f1_piso=ff[k].mean(), d=ft[k].mean() - ff[k].mean())
                    for lv, (lo, hi) in LEVELS.items():
                        r[f"lo{lv}"], r[f"hi{lv}"] = np.percentile(d, [lo, hi])
                    rows.append(r)
    t = pd.DataFrame(rows)
    t.to_csv(a.out / "por-semente.csv", index=False, float_format="%.5f")
    res = []
    for (cfg, sname, mn, tr), g in t.groupby(["config", "medida", "modelo", "treino"], sort=False):
        r = dict(config=cfg, medida=sname, modelo=mn, treino=tr, captura=g.captura.iloc[0], sementes=len(g),
                 f1_media=g.f1.mean(), f1_dp=g.f1.std(ddof=0), d_media=g.d.mean(), d_min=g.d.min(),
                 lo95_min=g.lo95.min())
        for lv in LEVELS:
            for m in MARGINS:
                r[f"v_{lv}_{m}"] = label((g[f"lo{lv}"] > -m).tolist(), (g[f"hi{lv}"] < -m).tolist(), len(g))
        res.append(r)
    s = pd.DataFrame(res)
    s.to_csv(a.out / "veredito.csv", index=False, float_format="%.4f")
    main_col = "v_95_0.01"
    s["muda_na_grade"] = s[[c for c in s.columns if c.startswith("v_")]].nunique(axis=1) > 1
    with pd.option_context("display.width", 250, "display.max_rows", 500, "display.max_columns", 30,
                           "display.max_colwidth", 40):
        print(f"boot={a.boot}; principal = margem 0,01, IC 95 %\n")
        print(s[["config", "medida", "modelo", "treino", "sementes", "f1_media", "d_media", "d_min", "lo95_min",
                 main_col, "muda_na_grade"]].round(4).to_string(index=False))
        print("\nGrade de sensibilidade (só casos em que o veredito muda):")
        cols = [c for c in s.columns if c.startswith("v_")]
        print(s[s.muda_na_grade][["config", "medida", "modelo", "treino"] + cols].to_string(index=False))
    print("VEREDITO_FIM")


if __name__ == "__main__":
    main()
