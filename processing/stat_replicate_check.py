#!/usr/bin/env python3
# Régua físico × físico (XRCE-DDS): benigno nó <-> broker do D1 (run4, 36 h) contra a captura física
# do run6-xrce (12 h, 18–19/11, 2 nós, 7 ataques de protocolo), nos mesmos 4 atributos por fluxo e com
# as mesmas funções de stat_compare.py. Para comparar na mesma base, o D1 × D2 é recalculado com o
# mesmo recorte: só os nós .103 e .105 e sem os fluxos que encostam em QUALQUER janela de ataque
# (de 30 s antes a 120 s depois).
# Uso: stat_replicate_check.py   -> docs/estatistica-36h-v2/replica-fisica-xrce.md
import os, sys
import numpy as np, pandas as pd
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import stat_compare as sc

os.chdir(sc.ROOT)
NODES = ("103", "105")

def windows(path):
    return sc.load_windows([path])

def benign(path, wins):
    df = sc.load_flows(path, "xrce")
    b = df[df["classe"] == "Benign nó↔broker"].copy()
    node = b["src_ip"].str.split(".").str[-1].isin(NODES) | b["dst_ip"].str.split(".").str[-1].isin(NODES)
    b = b[node]
    lo = wins["ini"].to_numpy() - 30; hi = wins["fim"].to_numpy() + 120
    o = np.argsort(lo); lo, hi = lo[o], np.maximum.accumulate(hi[o])
    i = np.searchsorted(lo, b["t1"].to_numpy(), side="right") - 1
    touch = (i >= 0) & (hi[np.clip(i, 0, None)] >= b["t"].to_numpy())
    return b, b[~touch]

def compare(a, b):
    rows = []
    for col, nome, minp in sc.FEATURES:
        x = a.loc[a["bidirectional_packets"] >= minp, col].round(2).to_numpy()
        y = b.loc[b["bidirectional_packets"] >= minp, col].round(2).to_numpy()
        k = sc.ks_w(x, y)
        ints = []
        for d in (a, b):
            h0, h1 = sc.halves(d, "Benign nó↔broker")
            ints.append(sc.ks_w(h0.loc[h0["bidirectional_packets"] >= minp, col].round(2).to_numpy(),
                                h1.loc[h1["bidirectional_packets"] >= minp, col].round(2).to_numpy())["D"])
        rows.append(dict(atributo=nome, nA=len(x), nB=len(y), medA=float(np.median(x)), medB=float(np.median(y)),
                         D=k["D"], Wrel=k["W"] / abs(np.mean(x)) if np.mean(x) else np.nan,
                         intA=ints[0], intB=ints[1]))
    return pd.DataFrame(rows)

w1 = windows("labels/run4/labels-xrce-3d.csv"); w6 = windows("labels/run6/labels-xrce-3d.csv")
d1_all, d1 = benign("datasets-limpos/D1/dataset-xrce.csv", w1)
d2_all, d2 = benign("datasets-limpos/D2/dataset-xrce.csv", w1)       # D2 está na linha do tempo do D1
r6_all, r6 = benign("d1-physical/run6-xrce/dataset-xrce.csv", w6)
out = ["# Régua físico × físico (XRCE-DDS): D1 (run4) contra a captura física do run6", "",
       "Gerado por `processing/stat_replicate_check.py`. Benigno nó ↔ broker dos nós .103 e .105, sem os fluxos que",
       "encostam em qualquer janela de ataque (30 s antes a 120 s depois). KS D e W relativo como em `stat_compare.py`.", "",
       f"Fluxos (todos → fora de janela): D1 {len(d1_all)} → {len(d1)}; D2 {len(d2_all)} → {len(d2)}; run6 {len(r6_all)} → {len(r6)}.", ""]
for nome, a, b in (("D1 × run6 (físico × físico)", d1, r6), ("D1 × D2 (físico × emulado), mesmo recorte", d1, d2),
                   ("run6 × D2 (físico × emulado)", r6, d2)):
    c = compare(a, b)
    out += [f"## {nome}", "", "| Atributo | n A | n B | Mediana A | Mediana B | KS D | W relativo | D interno A / B |", "|---|---:|---:|---:|---:|---:|---:|---:|"]
    for r in c.itertuples():
        out.append(f"| {r.atributo} | {r.nA} | {r.nB} | {r.medA:.2f} | {r.medB:.2f} | {r.D:.2f} | {100*r.Wrel:.1f}% | {r.intA:.2f} / {r.intB:.2f} |")
    out.append("")
# Controle de tamanho de amostra: duas amostras disjuntas de D1 podem ter no
# maximo floor(len(D1)/2) fluxos. Usa o mesmo N em todas as comparacoes para
# nao apresentar D1 x D1 com amostras menores que D1 x run6 e D1 x D2.
rng = np.random.default_rng(20261119); N = min(len(r6), len(d1) // 2, len(d2)); B = 500
out += [f"## Controle de tamanho de amostra ({N} fluxos por lado, {B} reamostragens): KS D, mediana [p5–p95]", "",
        "| Atributo | D1 × D1 (amostras disjuntas) | D1 × run6 | D1 × D2 |", "|---|---:|---:|---:|"]
for col, nome, minp in sc.FEATURES:
    g = lambda d: d.loc[d["bidirectional_packets"] >= minp, col].round(2).to_numpy()
    x, y, z = g(d1), g(d2), g(r6)
    res = {"self": [], "rep": [], "emu": []}
    for _ in range(B):
        perm = rng.permutation(len(x))
        res["self"].append(sc.ks_w(x[perm[:N]], x[perm[N:2 * N]])["D"])
        xs = rng.choice(x, N, replace=False)
        res["rep"].append(sc.ks_w(xs, z)["D"])
        res["emu"].append(sc.ks_w(xs, rng.choice(y, N, replace=False))["D"])
    f = lambda v: f"{np.median(v):.2f} [{np.percentile(v, 5):.2f}–{np.percentile(v, 95):.2f}]"
    out.append(f"| {nome} | {f(res['self'])} | {f(res['rep'])} | {f(res['emu'])} |")
out.append("")
open("docs/estatistica-36h-v2/replica-fisica-xrce.md", "w", encoding="utf-8").write("\n".join(out) + "\n")
print("\n".join(out))
