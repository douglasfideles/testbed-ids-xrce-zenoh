#!/usr/bin/env python3
"""Compara uma saída do st2_ctx.py (ou o xrce-so-taxas.json) com a abertura (xrce-contexto.json), por célula e modelo,
nas sementes presentes nos dois. Uso: compara.py <base.json> <outro.json> [--celulas ...] [--rep-media]"""
import json
import sys

import numpy as np
import pandas as pd


def rows(p):
    d = json.load(open(p))
    df = pd.DataFrame(d["avaliacoes"])
    if "rep" not in df:
        df["rep"] = None
    f1 = pd.DataFrame(list(df.f1_classe))
    df["sem_mitm"] = f1.drop(columns=["MitM"], errors="ignore").mean(axis=1)
    return df, f1


def main():
    a, b = sys.argv[1], sys.argv[2]
    A, fa = rows(a)
    B, fb = rows(b)
    seeds = sorted(set(A.semente) & set(B.semente))
    out = []
    for (c, k), x in B[B.semente.isin(seeds)].groupby(["celula", "modelo"], sort=False):
        y = A[(A.celula == c) & (A.modelo == k) & A.semente.isin(seeds)]
        if y.empty:
            continue
        fx = fb.loc[x.index].mean()
        fy = fa.loc[y.index].mean()
        dif = (fx - fy).round(4)
        out.append(dict(celula=c, modelo=k, n_sem=len(seeds), n_b=len(x), macro_base=round(y.macro.mean(), 4),
                        macro_novo=round(x.macro.mean(), 4), d_macro=round(x.macro.mean() - y.macro.mean(), 4),
                        semmitm_base=round(y.sem_mitm.mean(), 4), semmitm_novo=round(x.sem_mitm.mean(), 4),
                        d_semmitm=round(x.sem_mitm.mean() - y.sem_mitm.mean(), 4),
                        dp_novo=round(x.macro.std(ddof=0), 4),
                        ic1_base=[round(v, 4) for v in y.ic.iloc[0]], ic1_novo=[round(v, 4) for v in x.ic.iloc[0]],
                        maiores_dif={k2: v for k2, v in dif.items() if abs(v) >= 0.002}))
    pd.set_option("display.width", 250)
    pd.set_option("display.max_colwidth", 120)
    print(pd.DataFrame(out).to_string())


if __name__ == "__main__":
    main()
