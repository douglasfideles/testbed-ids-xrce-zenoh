"""Resumo local (leve) das saídas copiadas da Linode. uso: python3 resumo.py <saidas>"""
import glob
import json
import sys
from pathlib import Path

import numpy as np
import pandas as pd

D = Path(sys.argv[1])
S1 = 20261123


def short(c):
    return c.replace("XRCE-", "").replace("Zenoh-", "")


def resumo(csv):
    m = pd.read_csv(csv)
    print(f"\n######## {Path(csv).name}")
    for (tag, proto, cel, mod), g in m.groupby(["tag", "protocolo", "celula", "modelo"], sort=False):
        mac = g[g.classe == "macro"]
        f = mac.set_index("semente")
        first = f.loc[S1]
        pc = g[g.classe != "macro"].groupby("classe").f1.mean()
        n = g[(g.classe != "macro") & (g.semente == S1)].set_index("classe")
        print(f"{tag} {proto} {cel:44s} {mod:3s} macro {mac.f1.mean():.4f} (dp {mac.f1.std(ddof=1):.4f}; min {mac.f1.min():.4f} max {mac.f1.max():.4f})"
              f" | s1 {first.f1:.4f} IC [{first.ic_low:.4f}; {first.ic_high:.4f}] | n_teste {int(first.n_teste)} janelas_teste {int(first.janelas_teste)}")
        print("      F1/classe: " + "  ".join(f"{short(c)} {v:.3f}" for c, v in pc.items()))
        print("      teste fluxos/janelas: " + "  ".join(f"{short(c)} {int(r.n_teste)}/{int(r.janelas_teste_classe)}" for c, r in n.iterrows()))


for f in sorted(glob.glob(str(D / "*_metricas.csv"))):
    resumo(f)
