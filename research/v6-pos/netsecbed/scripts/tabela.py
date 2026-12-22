"""Tabelas do RESULTADO.md a partir das saídas copiadas (leve, local). uso: python3 tabela.py <saidas> <docs/v6/abertura>"""
import json
import sys
from pathlib import Path

import numpy as np
import pandas as pd

S, AB = Path(sys.argv[1]), Path(sys.argv[2])
S1 = 20261123
short = lambda c: c.replace("XRCE-", "").replace("Zenoh-", "")


def cell(m, tag, cel, mod):
    g = m[(m.tag == tag) & (m.celula == cel) & (m.modelo == mod)]
    mac = g[g.classe == "macro"]
    f = mac[mac.semente == S1].iloc[0]
    return dict(media=mac.f1.mean(), dp=mac.f1.std(ddof=1) if len(mac) > 1 else np.nan, s1=f.f1, lo=f.ic_low, hi=f.ic_high,
                n=len(mac), pc=g[g.classe != "macro"].groupby("classe").f1.mean().to_dict(),
                nt=g[(g.classe != "macro") & (g.semente == S1)].set_index("classe")[["n_teste", "janelas_teste_classe"]].to_dict("index"))


def fmt(c):
    dp = "" if np.isnan(c["dp"]) else f" (dp {c['dp']:.3f})"
    return f"{c['media']:.3f}{dp}; s1 {c['s1']:.3f} [{c['lo']:.3f}; {c['hi']:.3f}]"


out = []
# ---- P1: pisos
for proto in ("xrce", "zenoh"):
    out.append(f"\n### Piso {proto} (média de 5 sementes, dp, IC 95 % da 1ª semente)\n")
    out.append("| Montagem | Sentido | XGBoost | RF |\n|---|---|---|---|")
    for mont in ("orig", "exec"):
        m = pd.read_csv(S / f"s1_piso_{mont}_{proto}_metricas.csv")
        for cel in ("par->impar", "impar->par"):
            out.append(f"| {mont} | {cel} | {fmt(cell(m, f'piso-{mont}', cel, 'xgb'))} | {fmt(cell(m, f'piso-{mont}', cel, 'rf'))} |")
    for mont in ("orig", "exec"):
        m = pd.read_csv(S / f"s1_piso_{mont}_{proto}_metricas.csv")
        for cel in ("par->impar", "impar->par"):
            cx, cr = cell(m, f"piso-{mont}", cel, "xgb"), cell(m, f"piso-{mont}", cel, "rf")
            out.append(f"\n{mont} {cel}, F1 por classe (XGB / RF) e fluxos/janelas de teste:  " + "; ".join(
                f"{short(k)} {cx['pc'][k]:.3f} / {cr['pc'][k]:.3f} ({cx['nt'][k]['n_teste']}/{cx['nt'][k]['janelas_teste_classe']})" for k in cx["pc"]))
# ---- P2: par XRCE 7 classes
p2 = S / "s2_par7_xrce_metricas.csv"
if p2.exists():
    m = pd.read_csv(p2)
    out.append("\n### Par XRCE, 7 classes (sem DiscoveryPoison no treino), média de 5 sementes [IC 1ª semente]\n")
    out.append("| Célula | XGBoost | RF |\n|---|---|---|")
    for cel in m.celula.unique():
        out.append(f"| {cel} | {fmt(cell(m, 'par7', cel, 'xgb'))} | {fmt(cell(m, 'par7', cel, 'rf'))} |")
    for cel in m.celula.unique():
        cx, cr = cell(m, "par7", cel, "xgb"), cell(m, "par7", cel, "rf")
        out.append(f"\n{cel}: " + "; ".join(f"{short(k)} {cx['pc'][k]:.3f} / {cr['pc'][k]:.3f} ({cx['nt'][k]['n_teste']}/{cx['nt'][k]['janelas_teste_classe']})" for k in cx["pc"]))
# ---- P5
for f, tag in (("leve/leve_s5_semben_zenoh_metricas.csv", "semben"), ("leve/leve_s6_zenoh_inteiro_metricas.csv", None)):
    m = pd.read_csv(S / f)
    out.append(f"\n### {Path(f).stem}\n\n| tag | Célula | XGBoost | RF |\n|---|---|---|---|")
    for (t, cel), _ in m.groupby(["tag", "celula"], sort=False):
        out.append(f"| {t} | {cel} | {fmt(cell(m, t, cel, 'xgb'))} | {fmt(cell(m, t, cel, 'rf'))} |")
p7 = S / "s7_semV60_xrce_metricas.csv"
if p7.exists():
    m = pd.read_csv(p7)
    for tg in m.tag.unique():
        out.append(f"\n### XRCE {tg} (1ª semente) [IC]\n\n| Célula | XGBoost | RF |\n|---|---|---|")
        for cel in m[m.tag == tg].celula.unique():
            out.append(f"| {cel} | {fmt(cell(m, tg, cel, 'xgb'))} | {fmt(cell(m, tg, cel, 'rf'))} |")
        for cel in m[m.tag == tg].celula.unique():
            cx, cr = cell(m, tg, cel, "xgb"), cell(m, tg, cel, "rf")
            out.append(f"\n{cel}: " + "; ".join(f"{short(k)} {cx['pc'][k]:.3f} / {cr['pc'][k]:.3f} ({cx['nt'][k]['n_teste']})" for k in cx["pc"]))
print("\n".join(out))
