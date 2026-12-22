#!/usr/bin/env python3
"""Tabelas e figuras da transferência (macro-F1) e do SHAP, a partir da saída de transfer_xai.py.

Uso: report_transfer_xai.py <dir> --ref D1 --new D2-wifi [--others D2] [--floor D1-r2]
                            [--scores <scores.csv de analyze_d2_variant.py>] [--prev <metricas.csv de 24/11>]

Lê <dir>/{metricas.csv, matrizes_confusao.json, shap_top10.csv, shap_jaccard.csv, shap_<proto>.npz}.
Escreve em <dir>: RESUMO.md, tab-*.csv e
  fig-transferencia.png        macro-F1 por tipo de avaliação e cenário (XGBoost, conjunto A, IC 95 %)
  fig-queda-transferencia.png  queda de macro-F1 ao treinar no outro cenário, com e sem o bloco de tamanho
  fig-f1-por-classe.png        F1 por classe em cada avaliação
  fig-confusao-<proto>.png     matrizes de confusão (linha = classe verdadeira)
  fig-shap-jaccard.png         top-10 do SHAP em comum com o modelo do cenário de referência, por classe
  fig-shap-<proto>.png         SHAP de DoS-Heavy e Fuzzing: modelo da referência ao lado do modelo do cenário novo
  fig-score-por-feature.png    score de cada feature na referência × no cenário novo, por ataque

Cores: azul = cenário novo, laranja = emulado anterior, cinza = réplica física (piso); o marcador
repete a identidade. Mapas de calor usam uma rampa de um matiz só.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from matplotlib.colors import LinearSegmentedColormap

INK, MUTED, GRID, AXIS = "#191919", "#666666", "#e7e7e7", "#c2c2c2"
BLUE, ORANGE, AQUA, GRAY = "#257de0", "#f47230", "#00b894", "#8c8c8c"
RAMP = LinearSegmentedColormap.from_list("azul", ["#ffffff", "#cce3fd", "#84b9f3", "#257de0", "#0e3d7e"])
PROTOS = [("xrce", "XRCE-DDS"), ("zenoh", "Zenoh")]
CLASSES = ["Benign", "DoS-Heavy", "DoS-Light", "Fuzzing", "Scan", "DiscoveryFlood", "RoguePublisher", "MitM"]
MERGED = False
plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 8.5, "axes.edgecolor": AXIS, "axes.labelcolor": INK,
                     "text.color": INK, "xtick.color": MUTED, "ytick.color": INK, "axes.spines.top": False,
                     "axes.spines.right": False, "axes.linewidth": 0.6, "legend.frameon": False, "figure.dpi": 200,
                     "savefig.bbox": "tight", "savefig.facecolor": "white"})
num = lambda x, d=2: "—" if x is None or not np.isfinite(x) else f"{x:.{d}f}".replace(".", ",")


class Ctx:
    def __init__(self, d: Path, a):
        self.d, self.ref, self.new, self.floor = d, a.ref, a.new, a.floor or None
        self.m = pd.read_csv(d / "metricas.csv")
        have = set(self.m.treino)
        self.others = [s for s in (a.others or []) if s in have]
        self.floor = self.floor if self.floor in have else None
        self.scen = [s for s in [self.new] + self.others + ([self.floor] if self.floor else []) if s in have]
        st = {self.new: (BLUE, "D")}
        for s, sty in zip(self.others, [(ORANGE, "o"), (AQUA, "s")]):
            st[s] = sty
        if self.floor:
            st[self.floor] = (GRAY, "s")
        self.style = st

    def f1(self, proto, modelo, tr, te, fs, classe="macro"):
        r = self.m[(self.m.protocolo == proto) & (self.m.modelo == modelo) & (self.m.treino == tr) & (self.m.teste == te)
                   & (self.m.conjunto == fs) & (self.m.classe == classe)]
        return (float(r.f1.iloc[0]), float(r.ic_low.iloc[0]), float(r.ic_high.iloc[0])) if len(r) else (np.nan,) * 3

    def has(self, fs, modelo="XGBoost"):
        return ((self.m.conjunto == fs) & (self.m.modelo == modelo)).any()


def f1_dos_merged(cms: dict, proto, modelo, tr, te, fs) -> float:
    """macro-F1 com DoS-Heavy e DoS-Light contados como uma classe só (7 classes), da matriz de confusão."""
    e = cms.get(f"{proto}|{modelo}|{tr}->{te}|{fs}")
    if not e:
        return np.nan
    cl, cm = e["classes"], np.array(e["cm"], dtype=float)
    g = [("DoS" if k.startswith("DoS-") else k) for k in cl]
    names = sorted(set(g))
    T = np.zeros((len(cl), len(names)))
    for i, k in enumerate(g):
        T[i, names.index(k)] = 1
    m = T.T @ cm @ T
    tp = np.diag(m)
    den = m.sum(axis=0) + m.sum(axis=1)
    return float(np.divide(2 * tp, den, out=np.zeros_like(tp), where=den > 0).mean())


def legend(fig, c: Ctx, extra=(), y=1.0):
    h = [plt.Line2D([], [], ls="", marker=mk, ms=7, mfc=col, mec="white", mew=1.1,
                    label=s + (" (réplica física)" if s == c.floor else "")) for s, (col, mk) in c.style.items()]
    h += list(extra)
    fig.legend(handles=h, loc="upper center", ncol=len(h), bbox_to_anchor=(0.5, y), handletextpad=0.3, columnspacing=1.6)


def fig_transfer(c: Ctx):
    rows = [("dentro do cenário (X→X)", lambda s: (s, s)), (f"treina no {c.ref}, testa em X", lambda s: (c.ref, s)),
            (f"treina em X, testa no {c.ref}", lambda s: (s, c.ref))]
    fig, axes = plt.subplots(1, 2, figsize=(7.6, 2.9), sharey=True)
    dy = {s: (0.0 if len(c.scen) == 1 else 0.24 - 0.48 * i / (len(c.scen) - 1)) for i, s in enumerate(c.scen)}
    for ax, (p, pn) in zip(axes, PROTOS):
        base = c.f1(p, "XGBoost", c.ref, c.ref, "A")
        ax.axvspan(base[1], base[2], color="#efefef", zorder=0)
        ax.axvline(base[0], color=MUTED, lw=1, ls=(0, (3, 2)), zorder=1)
        ax.text(base[0], len(rows) - 0.42, f"{c.ref}→{c.ref} {num(base[0])}", ha="center", va="bottom", fontsize=7.5, color=MUTED)
        for yi, (name, fn) in zip(range(len(rows))[::-1], rows):
            ax.axhline(yi, color=GRID, lw=0.6, zorder=0)
            for s in c.scen:
                tr, te = fn(s)
                v, lo, hi = c.f1(p, "XGBoost", tr, te, "A")
                if not np.isfinite(v):
                    continue
                col, mk = c.style[s]
                ax.plot([lo, hi], [yi + dy[s]] * 2, color=col, lw=1.4, zorder=2, solid_capstyle="round")
                ax.plot([v], [yi + dy[s]], ls="", marker=mk, ms=7, mfc=col, mec="white", mew=1.1, zorder=3)
                ax.text(hi + 0.015, yi + dy[s], num(v), va="center", ha="left", fontsize=7.5, color=INK)
        ax.set_yticks(range(len(rows))[::-1], [r[0] for r in rows])
        ax.set_ylim(-0.6, len(rows) - 0.25)
        ax.set_xlim(0, 1.08)
        ax.set_xticks(np.arange(0, 1.01, 0.2), [num(v, 1) for v in np.arange(0, 1.01, 0.2)])
        ax.grid(axis="x", color=GRID, lw=0.6)
        ax.set_axisbelow(True)
        ax.tick_params(length=0)
        ax.spines["left"].set_visible(False)
        ax.set_title(pn, loc="left", fontsize=9, pad=12)
        ax.set_xlabel("macro-F1 no conjunto de teste (IC 95 %)")
    legend(fig, c, y=1.08)
    fig.suptitle(f"Um IDS treinado num cenário funciona no outro? (XGBoost, conjunto A; X = cenário da legenda)",
                 x=0.01, y=1.16, ha="left", fontsize=10)
    fig.subplots_adjust(wspace=0.08)
    fig.savefig(c.d / "fig-transferencia.png")
    plt.close(fig)


def fig_drop(c: Ctx):
    fsets = [f for f in ("A", "A-C") if c.has(f)]
    fig, axes = plt.subplots(1, 2, figsize=(7.6, 0.55 * len(c.scen) * len(fsets) + 1.3), sharey=True, sharex=True)
    labels, ypos, rights = [], [], [0.0]
    for i, s in enumerate(c.scen):
        for j, fs in enumerate(fsets):
            labels.append(f"{s} · {'todas as features' if fs == 'A' else 'sem tamanho de pacote'}")
            ypos.append(-(i * (len(fsets) + 0.6) + j))
    for ax, (p, pn) in zip(axes, PROTOS):
        k = 0
        for s in c.scen:
            col, mk = c.style[s]
            for fs in fsets:
                y = ypos[k]
                k += 1
                d = c.f1(p, "XGBoost", c.ref, c.ref, fs)[0] - c.f1(p, "XGBoost", s, c.ref, fs)[0]
                dr = c.f1(p, "RandomForest", c.ref, c.ref, fs)[0] - c.f1(p, "RandomForest", s, c.ref, fs)[0]
                if np.isfinite(d):
                    ax.barh(y, d, height=0.62, color=col, alpha=1.0 if fs == "A" else 0.45, zorder=2)
                    right = max(d, 0, dr if np.isfinite(dr) else 0)   # o rótulo fica depois da barra E da marca do RF
                    ax.text(right + 0.012, y, num(d), va="center", ha="left", fontsize=7.5)
                    rights.append(right)
                if np.isfinite(dr):
                    ax.plot([dr], [y], ls="", marker="|", ms=11, mew=1.8, color=INK, zorder=4)
        ax.axvline(0, color=AXIS, lw=0.8)
        ax.set_yticks(ypos, labels)
        ax.grid(axis="x", color=GRID, lw=0.6)
        ax.set_axisbelow(True)
        ax.tick_params(length=0)
        ax.spines["left"].set_visible(False)
        ax.set_title(pn, loc="left", fontsize=9)
        ax.set_xlabel(f"queda de macro-F1: {c.ref}→{c.ref} menos X→{c.ref}")
        ax.xaxis.set_major_formatter(matplotlib.ticker.FuncFormatter(lambda v, _: num(v, 2)))
    lo, hi = axes[0].get_xlim()              # o texto não entra no autoscale: abre espaço para o rótulo mais à direita
    axes[0].set_xlim(lo, max(hi, max(rights) + 0.2 * (hi - lo)))
    rf = plt.Line2D([], [], ls="", marker="|", ms=11, mew=1.8, color=INK, label="RandomForest (confirmação)")
    fig.legend(handles=[rf], loc="upper right", bbox_to_anchor=(0.99, 1.02))
    fig.suptitle(f"Quanto o IDS perde ao ser treinado no cenário X e testado no {c.ref} (barras: XGBoost)",
                 x=0.01, y=1.06, ha="left", fontsize=10)
    fig.subplots_adjust(wspace=0.06)
    fig.savefig(c.d / "fig-queda-transferencia.png")
    plt.close(fig)


def heat(ax, M, xl, yl, title, fmt=lambda v: num(v)):
    ax.imshow(M, cmap=RAMP, vmin=0, vmax=1, aspect="auto")
    for i in range(M.shape[0]):
        for j in range(M.shape[1]):
            v = M[i, j]
            if np.isfinite(v):
                ax.text(j, i, fmt(v), ha="center", va="center", fontsize=7, color="#ffffff" if v > 0.6 else INK)
    ax.set_xticks(range(len(xl)), xl, rotation=40, ha="right", fontsize=7.5)
    ax.set_yticks(range(len(yl)), yl, fontsize=7.5)
    ax.set_xticks(np.arange(-.5, len(xl)), minor=True)
    ax.set_yticks(np.arange(-.5, len(yl)), minor=True)
    ax.grid(which="minor", color="white", lw=1.5)
    ax.tick_params(which="both", length=0)
    for s in ax.spines.values():
        s.set_visible(False)
    ax.set_title(title, loc="left", fontsize=9)


def fig_per_class(c: Ctx):
    evals = [(c.ref, c.ref)] + [(s, c.ref) for s in c.scen] + [(c.ref, s) for s in c.scen]
    fig, axes = plt.subplots(1, 2, figsize=(7.6, 3.6), sharey=True)
    for ax, (p, pn) in zip(axes, PROTOS):
        M = np.array([[c.f1(p, "XGBoost", tr, te, "A", k)[0] for tr, te in evals] for k in CLASSES + ["macro"]])
        heat(ax, M, [f"{tr}→{te}" for tr, te in evals], CLASSES + ["macro-F1"], pn)
        ax.axhline(len(CLASSES) - 0.5, color=INK, lw=0.8)
    fig.suptitle("F1 por classe em cada avaliação (treino→teste; XGBoost, conjunto A)", x=0.01, y=1.02, ha="left", fontsize=10)
    fig.subplots_adjust(wspace=0.05)
    fig.savefig(c.d / "fig-f1-por-classe.png")
    plt.close(fig)


def fig_confusion(c: Ctx):
    cms = json.loads((c.d / "matrizes_confusao.json").read_text())
    evals = [(c.ref, c.ref), (c.new, c.ref), (c.ref, c.new)]
    for p, pn in PROTOS:
        fig, axes = plt.subplots(1, 3, figsize=(9.6, 3.5), sharey=True)
        for ax, (tr, te) in zip(axes, evals):
            e = cms.get(f"{p}|XGBoost|{tr}->{te}|A")
            if not e:
                ax.axis("off")
                continue
            order = [e["classes"].index(k) for k in CLASSES if k in e["classes"]]
            cm = np.array(e["cm"], dtype=float)[np.ix_(order, order)]
            names = [e["classes"][i] for i in order]
            rs = cm.sum(axis=1, keepdims=True)
            M = np.divide(cm, rs, out=np.full_like(cm, np.nan), where=rs > 0)
            heat(ax, M, names, names, f"treina {tr}, testa {te}", fmt=lambda v: "" if v < 0.005 else num(v))
            ax.set_xlabel("classe prevista")
        axes[0].set_ylabel("classe verdadeira")
        fig.suptitle(f"{pn}: para onde vai cada classe (fração da linha; XGBoost, conjunto A)", x=0.01, y=1.03,
                     ha="left", fontsize=10)
        fig.subplots_adjust(wspace=0.05)
        fig.savefig(c.d / f"fig-confusao-{p}.png")
        plt.close(fig)


def fig_jaccard(c: Ctx):
    f = c.d / "shap_jaccard.csv"
    if not f.exists():
        return
    j = pd.read_csv(f)
    scen = [s for s in c.scen if s in set(j.cenario)]
    fig, axes = plt.subplots(1, 2, figsize=(7.6, 3.3), sharey=True)
    dy = {s: (0.0 if len(scen) == 1 else 0.24 - 0.48 * i / (len(scen) - 1)) for i, s in enumerate(scen)}
    y = np.arange(len(CLASSES))[::-1]
    for ax, (p, pn) in zip(axes, PROTOS):
        for yi, k in zip(y, CLASSES):
            ax.axhline(yi, color=GRID, lw=0.6, zorder=0)
            for s in scen:
                r = j[(j.protocolo == p) & (j.cenario == s) & (j.classe == k)]
                if len(r):
                    col, mk = c.style[s]
                    ax.plot([r.n_comum.iloc[0]], [yi + dy[s]], ls="", marker=mk, ms=7, mfc=col, mec="white", mew=1.1, zorder=3)
        ax.set_yticks(y, CLASSES)
        ax.set_xlim(-0.4, 10.4)
        ax.set_xticks(range(0, 11, 2))
        ax.grid(axis="x", color=GRID, lw=0.6)
        ax.set_axisbelow(True)
        ax.tick_params(length=0)
        ax.spines["left"].set_visible(False)
        ax.set_title(pn, loc="left", fontsize=9, pad=10)
        ax.set_xlabel("features em comum no top-10 (de 10)")
    legend(fig, c, y=1.06)
    fig.suptitle(f"SHAP: o modelo de cada cenário usa as mesmas 10 features principais que o do {c.ref}?", x=0.01, y=1.13,
                 ha="left", fontsize=10)
    fig.subplots_adjust(wspace=0.06)
    fig.savefig(c.d / "fig-shap-jaccard.png")
    plt.close(fig)


def short(name: str) -> str:
    return name.replace("bidirectional_", "bi ").replace("src2dst_", "ida ").replace("dst2src_", "volta ") \
               .replace("_piat_ms", " intervalo").replace("_ps", " tamanho").replace("_duration_ms", "duração") \
               .replace("stddev", "desvio").replace("mean", "média").replace("_", " ")


def fig_shap(c: Ctx):
    for p, pn in PROTOS:
        f = c.d / f"shap_{p}.npz"
        if not f.exists():
            continue
        z = np.load(f, allow_pickle=True)
        feats, classes, X, y = list(z["feats"]), list(z["classes"]), z["X"], z["y"].astype(str)
        doms = [d for d in (c.ref, c.new) if f"sv_{d}" in z.files]
        show = [k for k in ("DoS", "DoS-Heavy", "Fuzzing") if k in classes][:2]
        fig, axes = plt.subplots(len(show), len(doms), figsize=(7.6, 2.5 * len(show)), squeeze=False)
        rng = np.random.default_rng(0)
        for i, k in enumerate(show):
            ci = classes.index(k)
            for jx, d in enumerate(doms):
                ax = axes[i, jx]
                sv = z[f"sv_{d}"][:, :, ci]
                order = np.argsort(-np.abs(sv).mean(axis=0))[:8]
                lim = np.percentile(np.abs(sv[:, order]), 99.5) * 1.1 or 1.0
                for r, fi in enumerate(order):
                    yy = len(order) - 1 - r
                    v = sv[:, fi]
                    x = X[:, fi]
                    lo, hi = np.percentile(x, [5, 95])
                    t = np.clip((x - lo) / (hi - lo), 0, 1) if hi > lo else np.full(len(x), 0.5)
                    ax.scatter(np.clip(v, -lim, lim), yy + rng.uniform(-0.28, 0.28, len(v)), c=t, cmap=RAMP, vmin=-0.35,
                               vmax=1, s=4, lw=0, alpha=0.8, rasterized=True)
                ax.axvline(0, color=AXIS, lw=0.8)
                ax.set_yticks(range(len(order))[::-1], [short(feats[fi]) for fi in order], fontsize=7.5)
                ax.set_xlim(-lim, lim)
                ax.tick_params(length=0)
                ax.spines["left"].set_visible(False)
                ax.grid(axis="x", color=GRID, lw=0.6)
                ax.set_axisbelow(True)
                ax.set_title(f"{k}: modelo treinado no {d}", loc="left", fontsize=9)
                if i == len(show) - 1:
                    ax.set_xlabel(f"SHAP (→ empurra para {k})" if len(show) == 1 else "valor SHAP (→ empurra para a classe)")
        fig.suptitle(f"{pn}: o que pesa na decisão de cada modelo, nos mesmos fluxos de teste do {c.ref} "
                     "(azul escuro = valor alto da feature)", x=0.01, y=1.02, ha="left", fontsize=10)
        fig.subplots_adjust(wspace=0.75, hspace=0.45)
        fig.savefig(c.d / f"fig-shap-{p}.png")
        plt.close(fig)


def fig_scores(c: Ctx, path: Path | None):
    if not path or not path.exists():
        return
    s = pd.read_csv(path)
    s = s[s.variante == "bruto"]
    atks = [k for k in CLASSES[1:] if k in set(s.attack)]
    fam = lambda f: 1 if f.endswith("_ps") else (2 if f.endswith("_packets") and f.split("_")[1] in
                                                    ("syn", "cwr", "ece", "urg", "ack", "psh", "rst", "fin") else 0)
    sty = [(BLUE, "o", "duração, volume e intervalos"), (ORANGE, "D", "tamanho de pacote"), (AQUA, "s", "flags TCP")]
    fig, axes = plt.subplots(2, len(atks), figsize=(1.75 * len(atks), 3.9), sharex=True, sharey=True, squeeze=False)
    for i, (p, pn) in enumerate(PROTOS):
        for j, k in enumerate(atks):
            ax = axes[i, j]
            a = s[(s.protocol == p) & (s.attack == k)]
            w = a[a.scenario == c.ref].set_index("feature").score.to_frame("x").join(
                a[a.scenario == c.new].set_index("feature").score.rename("y"), how="inner")
            ax.plot([0, 1], [0, 1], color=AXIS, lw=0.8, zorder=1)
            for fi, (col, mk, _) in enumerate(sty):
                q = w[[fam(f) == fi for f in w.index]]
                ax.plot(q.x, q.y, ls="", marker=mk, ms=4.2, mfc=col, mec="white", mew=0.5, zorder=3 if fi else 2)
            ax.set_xlim(-0.04, 1.04)
            ax.set_ylim(-0.04, 1.04)
            ax.set_xticks([0, 0.5, 1], ["0", "0,5", "1"])
            ax.set_yticks([0, 0.5, 1], ["0", "0,5", "1"])
            ax.tick_params(length=0, labelsize=7)
            ax.grid(color=GRID, lw=0.5)
            ax.set_axisbelow(True)
            ax.set_aspect("equal")
            if i == 0:
                ax.set_title(k, fontsize=8)
            if j == 0:
                ax.set_ylabel(f"{pn}\nscore no {c.new}", fontsize=8)
            if i == 1:
                ax.set_xlabel(f"score no {c.ref}", fontsize=8)
    h = [plt.Line2D([], [], ls="", marker=mk, ms=6, mfc=col, mec="white", label=lab) for col, mk, lab in sty]
    fig.legend(handles=h, loc="upper center", ncol=3, bbox_to_anchor=(0.5, 1.0))
    fig.suptitle(f"Cada ponto é uma feature: separa o ataque do benigno igual no {c.ref} e no {c.new}? "
                 "(na diagonal = igual)", x=0.01, y=1.07, ha="left", fontsize=10)
    fig.subplots_adjust(wspace=0.12, hspace=0.12)
    fig.savefig(c.d / "fig-score-por-feature.png")
    plt.close(fig)


def resumo(c: Ctx, prev: Path | None):
    L = [f"# Transferência (macro-F1) e SHAP: {c.ref} × {c.new}", "",
         "Gerado por `processing/transfer_xai.py` e `processing/report_transfer_xai.py`. Mesmo cálculo da rodada de "
         "24/11/2026 (agentes no Colab): split 70/30 por janela de ataque, XGBoost e RandomForest com pesos "
         "balanceados, IC 95 % por bootstrap de janelas (500 reamostragens), seed 20261123.",
         f"Cenários: {c.ref} (referência), " + ", ".join(c.scen) + ". Cada modelo é treinado no treino de um cenário "
         "e avaliado no teste de todos.", ""]
    if MERGED:
        L += ["**Classes:** 7. DoS-Heavy e DoS-Light contam como uma classe só (`DoS`) no treino, na avaliação e no SHAP "
              "(`XAI_MERGE_DOS=1`). Os dois usam o mesmo pacote e só mudam a taxa; por fluxo são indistinguíveis, e com 8 "
              "classes a escolha entre eles por desempate movia o macro-F1 em até 0,12 de uma execução para outra.", ""]
    if prev and prev.exists() and {"D2"} <= set(c.m.treino) and not MERGED:
        o = pd.read_csv(prev)
        o = o[(o.classe == "macro") & o.conjunto.isin(["A", "A-C"])]
        n = c.m[(c.m.classe == "macro")].rename(columns={"f1": "f1_novo"})
        j = o.merge(n, on=["protocolo", "modelo", "avaliacao", "conjunto"])
        if len(j):
            j["dif"] = (j.f1_novo - j.f1).abs()
            w = j.loc[j.dif.idxmax()]
            L += ["## 0. Validação contra a rodada de 24/11", "",
                  f"Os {len(j)} macro-F1 de {c.ref}×D2 (conjuntos A e A−C) refeitos aqui diferem dos de 24/11 em no máximo "
                  f"{num(j.dif.max(), 4)} ({w.protocolo}, {w.modelo}, {w.avaliacao}, {w.conjunto}: {num(w.f1, 4)} → "
                  f"{num(w.f1_novo, 4)}); diferença média {num(j.dif.mean(), 4)}. O split é idêntico (mesmas linhas e "
                  "janelas de treino e teste); a diferença vem da versão das bibliotecas (`versoes-train.json`).", ""]
            j[["protocolo", "modelo", "avaliacao", "conjunto", "f1", "f1_novo", "dif"]].to_csv(c.d / "tab-validacao-2411.csv", index=False)
    L += ["## 1. Macro-F1 (conjunto A: todas as features)", "",
          f"`{c.ref}→{c.ref}` é o teto: treina e testa no físico. A queda é esse teto menos `X→{c.ref}`.", ""]
    tab = []
    for modelo in ("XGBoost", "RandomForest"):
        if not c.has("A", modelo):
            continue
        L += [f"**{modelo}**", "", f"| Protocolo | Cenário X | {c.ref}→{c.ref} | X→X | {c.ref}→X | X→{c.ref} | Queda |",
              "|---|---|---|---|---|---|---|"]
        for p, pn in PROTOS:
            base = c.f1(p, modelo, c.ref, c.ref, "A")
            for s in c.scen:
                xx, dx, xd = c.f1(p, modelo, s, s, "A"), c.f1(p, modelo, c.ref, s, "A"), c.f1(p, modelo, s, c.ref, "A")
                ci = lambda t: f"{num(t[0])} [{num(t[1])}; {num(t[2])}]"
                L.append(f"| {pn} | {s}{' (réplica física)' if s == c.floor else ''} | {ci(base)} | {ci(xx)} | {ci(dx)} | "
                         f"{ci(xd)} | {num(base[0] - xd[0])} |")
                tab.append(dict(protocolo=p, modelo=modelo, cenario=s, ref_ref=base[0], x_x=xx[0], ref_x=dx[0], x_ref=xd[0],
                                queda=base[0] - xd[0]))
        L.append("")
    pd.DataFrame(tab).to_csv(c.d / "tab-transferencia.csv", index=False)
    cms = json.loads((c.d / "matrizes_confusao.json").read_text())
    if not MERGED:
      L += ["### Leitura robusta: DoS-Heavy e DoS-Light como uma classe só", "",
          "DoS-Heavy e DoS-Light usam o mesmo pacote e só mudam a taxa; por fluxo são indistinguíveis, e o modelo "
          "escolhe entre os dois por desempate. Isso move o macro-F1 de 8 classes em até 0,12 de uma execução para "
          "outra. Aqui os dois contam como uma classe (macro-F1 de 7 classes, recalculado das matrizes de confusão; "
          "nenhum modelo foi retreinado).", ""]
    if not MERGED:
        rob = []
        for modelo in ("XGBoost", "RandomForest"):
            if not c.has("A", modelo):
                continue
            L += [f"**{modelo}**", "", f"| Protocolo | Cenário X | {c.ref}→{c.ref} | X→X | {c.ref}→X | X→{c.ref} | Queda |",
                  "|---|---|---|---|---|---|---|"]
            for p, pn in PROTOS:
                base = f1_dos_merged(cms, p, modelo, c.ref, c.ref, "A")
                for s in c.scen:
                    xx, dx, xd = (f1_dos_merged(cms, p, modelo, a_, b_, "A") for a_, b_ in ((s, s), (c.ref, s), (s, c.ref)))
                    L.append(f"| {pn} | {s}{' (réplica física)' if s == c.floor else ''} | {num(base)} | {num(xx)} | {num(dx)} | "
                             f"{num(xd)} | {num(base - xd)} |")
                    rob.append(dict(protocolo=p, modelo=modelo, cenario=s, ref_ref=base, x_x=xx, ref_x=dx, x_ref=xd, queda=base - xd))
            L.append("")
        pd.DataFrame(rob).to_csv(c.d / "tab-transferencia-dos-unico.csv", index=False)
    sd = sorted(f for f in (c.d / "seeds").glob("*/metricas.csv") if f.parent.name[1:].isdigit()) if (c.d / "seeds").exists() else []
    if sd:
        allm = [c.m.assign(seed="base")] + [pd.read_csv(f).assign(seed=f.parent.name) for f in sd]
        q = pd.concat(allm)
        q = q[(q.classe == "macro") & (q.conjunto == "A") & (q.modelo == "XGBoost")]
        g = q.groupby(["protocolo", "treino", "teste"]).f1.agg(["min", "max", "count"]).reset_index()
        g.to_csv(c.d / "tab-seeds.csv", index=False)
        L += [f"### Variação entre sementes do modelo (XGBoost, conjunto A, {int(g['count'].max())} sementes, mesmo split)", "",
              "| Protocolo | Avaliação | macro-F1 mínimo | máximo | amplitude |", "|---|---|---|---|---|"]
        for p, pn in PROTOS:
            for tr, te in [(c.ref, c.ref)] + [(s, c.ref) for s in c.scen] + [(c.ref, s) for s in c.scen]:
                r = g[(g.protocolo == p) & (g.treino == tr) & (g.teste == te)]
                if len(r):
                    L.append(f"| {pn} | {tr}→{te} | {num(r['min'].iloc[0])} | {num(r['max'].iloc[0])} | "
                             f"{num(r['max'].iloc[0] - r['min'].iloc[0])} |")
        L.append("")
    if c.has("A-C"):
        L += ["## 2. Sem o bloco de tamanho de pacote (conjunto A−C)", "",
              "A−C tira `*_min_ps`, `*_mean_ps`, `*_max_ps` e `*_stddev_ps` (fica só `src2dst_stddev_ps`). Se a queda "
              "diminui sem essas features, parte dela vinha do tamanho de pacote.", "",
              f"| Protocolo | Cenário X | Modelo | X→{c.ref} com A | X→{c.ref} com A−C | Queda com A | Queda com A−C |", "|---|---|---|---|---|---|---|"]
        for p, pn in PROTOS:
            for s in c.scen:
                for modelo in ("XGBoost", "RandomForest"):
                    if not c.has("A-C", modelo):
                        continue
                    a_, ac = c.f1(p, modelo, s, c.ref, "A")[0], c.f1(p, modelo, s, c.ref, "A-C")[0]
                    da = c.f1(p, modelo, c.ref, c.ref, "A")[0] - a_
                    dac = c.f1(p, modelo, c.ref, c.ref, "A-C")[0] - ac
                    L.append(f"| {pn} | {s} | {modelo} | {num(a_)} | {num(ac)} | {num(da)} | {num(dac)} |")
        L += ["", ("**Nos dois sentidos.** " if MERGED else "**Mesma comparação com DoS-Heavy e DoS-Light unidos (7 classes), nos dois sentidos.** ") + "A−C tira as "
              "estatísticas de tamanho por pacote, mas mantém `*_bytes`; num fluxo de um pacote só, os bytes ainda "
              "carregam o tamanho do quadro.", "",
              f"| Protocolo | Cenário X | Modelo | {c.ref}→{c.ref} A | {c.ref}→{c.ref} A−C | X→{c.ref} A | X→{c.ref} A−C | {c.ref}→X A | {c.ref}→X A−C |",
              "|---|---|---|---|---|---|---|---|---|"]
        for p, pn in PROTOS:
            for s in c.scen:
                for modelo in ("XGBoost", "RandomForest"):
                    if not c.has("A-C", modelo):
                        continue
                    g = lambda tr, te, fs: num(f1_dos_merged(cms, p, modelo, tr, te, fs))
                    L.append(f"| {pn} | {s} | {modelo} | {g(c.ref, c.ref, 'A')} | {g(c.ref, c.ref, 'A-C')} | {g(s, c.ref, 'A')} | "
                             f"{g(s, c.ref, 'A-C')} | {g(c.ref, s, 'A')} | {g(c.ref, s, 'A-C')} |")
        L.append("")
    L += ["## 3. F1 por classe (XGBoost, conjunto A)", ""]
    evals = [(c.ref, c.ref)] + [(s, c.ref) for s in c.scen] + [(c.ref, s) for s in c.scen]
    for p, pn in PROTOS:
        L += [f"**{pn}**", "", "| Classe | " + " | ".join(f"{a}→{b}" for a, b in evals) + " |", "|---|" + "---|" * len(evals)]
        for k in CLASSES:
            L.append(f"| {k} | " + " | ".join(num(c.f1(p, "XGBoost", a, b, "A", k)[0]) for a, b in evals) + " |")
        L.append("")
    ctl = []
    if c.has("A-perm") or c.has("A+SP"):
        L += ["## 4. Controles de vazamento", "",
              "Trocam o controle A+ID de 24/11 (portas de origem e destino), reprovado na auditoria porque o D2 "
              "espelha as portas de serviço do D1. Critérios fixados antes de rodar:", "",
              "- **A-perm** (rótulos de treino embaralhados entre janelas): macro-F1 ≤ 0,25 em toda avaliação. "
              f"O acaso com {len(CLASSES)} classes é ≈ {num(1/len(CLASSES), 3)}; a folga existe porque cerca de 40 % das janelas são benignas e "
              "mantêm o rótulo por sorte.",
              "- **A+SP** (A + porta de origem): dentro do cenário não pode piorar mais que 0,01; entre cenários "
              "não pode melhorar mais que 0,01.", ""]
        L += ["| Controle | Protocolo | Modelo | Avaliação | macro-F1 com A | macro-F1 do controle | Passou |", "|---|---|---|---|---|---|---|"]
        for p, pn in PROTOS:
            for s in [c.ref] + c.scen:
                for te in dict.fromkeys([s, c.ref] + ([c.new] if s == c.ref else [])):
                    if c.has("A-perm"):
                        a_, v = c.f1(p, "XGBoost", s, te, "A")[0], c.f1(p, "XGBoost", s, te, "A-perm")[0]
                        if np.isfinite(v):
                            ok = v <= 0.25
                            ctl.append(dict(controle="A-perm", protocolo=p, modelo="XGBoost", avaliacao=f"{s}->{te}", f1_A=a_, f1_controle=v, passou=ok))
                            L.append(f"| A-perm | {pn} | XGBoost | {s}→{te} | {num(a_)} | {num(v)} | {'sim' if ok else '**NÃO**'} |")
        for p, pn in PROTOS:
            for modelo in ("XGBoost", "RandomForest"):
                if not c.has("A+SP", modelo):
                    continue
                for tr, te in [(c.ref, c.ref)] + [(c.ref, s) for s in c.scen] + [(s, c.ref) for s in c.scen]:
                    a_, v = c.f1(p, modelo, tr, te, "A")[0], c.f1(p, modelo, tr, te, "A+SP")[0]
                    if not np.isfinite(v):
                        continue
                    ok = (v >= a_ - 0.01) if tr == te else (v <= a_ + 0.01)
                    ctl.append(dict(controle="A+SP", protocolo=p, modelo=modelo, avaliacao=f"{tr}->{te}", f1_A=a_, f1_controle=v, passou=ok))
                    L.append(f"| A+SP | {pn} | {modelo} | {tr}→{te} | {num(a_)} | {num(v)} | {'sim' if ok else '**NÃO**'} |")
        L.append("")
        pd.DataFrame(ctl).to_csv(c.d / "tab-controles.csv", index=False)
        for nome in ("A-perm", "A+SP"):
            q = [x for x in ctl if x["controle"] == nome]
            if q:
                L.append(f"{nome}: {sum(x['passou'] for x in q)} de {len(q)} verificações passaram.")
        L.append("")
        if c.has("A+SP"):
            # onde a porta de origem muda o F1: mostra as classes, para a reprovação poder ser lida
            L += ["Classes em que a porta de origem muda o F1 em mais de 0,05 (XGBoost):", ""]
            for p, pn in PROTOS:
                for tr, te in [(c.ref, c.ref)] + ([(c.ref, c.floor)] if c.floor else []) + [(c.new, c.ref), (c.ref, c.new)]:
                    ch = [(k, c.f1(p, "XGBoost", tr, te, "A", k)[0], c.f1(p, "XGBoost", tr, te, "A+SP", k)[0]) for k in CLASSES]
                    ch = [x for x in ch if np.isfinite(x[1]) and np.isfinite(x[2]) and abs(x[2] - x[1]) > 0.05]
                    L.append(f"- {pn}, {tr}→{te}: " + ("; ".join(f"{k} {num(a)} → {num(b)}" for k, a, b in ch) if ch else "nenhuma"))
            L += ["", "Uma melhora que aparece também entre as duas rodadas físicas não é efeito do cenário: é a porta de "
                  "origem da ferramenta de ataque servindo de rótulo. Por isso as portas ficam fora do conjunto A.", ""]
    jf = c.d / "shap_jaccard.csv"
    if jf.exists():
        j = pd.read_csv(jf)
        scen = [s for s in c.scen if s in set(j.cenario)]
        L += ["## 5. SHAP: o modelo de cada cenário usa as mesmas features que o do " + c.ref + "?", "",
              f"TreeExplainer no XGBoost do conjunto A, sempre nos mesmos fluxos (amostra do teste do {c.ref}, até 400 por "
              "classe). O número é quantas das 10 features de maior |SHAP| médio coincidem com as do modelo do "
              f"{c.ref}; entre parênteses, o índice de Jaccard.", ""]
        for p, pn in PROTOS:
            L += [f"**{pn}**", "", "| Classe | " + " | ".join(f"{c.ref}×{s}" for s in scen) + " |", "|---|" + "---|" * len(scen)]
            for k in CLASSES:
                cells = []
                for s in scen:
                    r = j[(j.protocolo == p) & (j.cenario == s) & (j.classe == k)]
                    cells.append(f"{int(r.n_comum.iloc[0])} ({num(r.jaccard.iloc[0])})" if len(r) else "—")
                L.append(f"| {k} | " + " | ".join(cells) + " |")
            mean = [num(j[(j.protocolo == p) & (j.cenario == s)].jaccard.mean()) for s in scen]
            L += ["| **Jaccard médio** | " + " | ".join(mean) + " |", ""]
    gf = c.d / "config-grupo" / "metricas.csv"
    if gf.exists():
        g = pd.read_csv(gf)
        gcm = json.loads((c.d / "config-grupo" / "matrizes_confusao.json").read_text())
        gq = lambda modelo, tr, te, k="macro": (lambda r: float(r.f1.iloc[0]) if len(r) else np.nan)(
            g[(g.protocolo == "xrce") & (g.modelo == modelo) & (g.treino == tr) & (g.teste == te) & (g.conjunto == "A") & (g.classe == k)])
        L += ["## 6. XRCE-DDS na configuração do notebook do grupo (Frente 5)", "",
              "O notebook comum do grupo usa o dataset **sem-ruído** e as **57 features** (com as 24 flags TCP) também no "
              "XRCE-DDS; esta análise usa o **limpo** com 33. Aqui o mesmo pipeline (mesmo split por janela, mesmos "
              "modelos) roda nos dados do grupo, para separar o efeito dos dados do efeito do método. No sem-ruído o "
              "Scan são as sondas TCP do nmap e metade do MitM é ICMP.", "",
              f"| Modelo | Dados | Cenário X | {c.ref}→{c.ref} | X→X | {c.ref}→X | X→{c.ref} | Queda |", "|---|---|---|---|---|---|---|---|"]
        for modelo in ("XGBoost", "RandomForest"):
            for s in c.scen:
                if c.has("A", modelo):
                    b0, xd = c.f1("xrce", modelo, c.ref, c.ref, "A")[0], c.f1("xrce", modelo, s, c.ref, "A")[0]
                    L.append(f"| {modelo} | limpo, 33 | {s} | {num(b0)} | {num(c.f1('xrce', modelo, s, s, 'A')[0])} | "
                             f"{num(c.f1('xrce', modelo, c.ref, s, 'A')[0])} | {num(xd)} | {num(b0 - xd)} |")
                if np.isfinite(gq(modelo, c.ref, c.ref)):
                    b0, xd = gq(modelo, c.ref, c.ref), gq(modelo, s, c.ref)
                    L.append(f"| {modelo} | sem-ruído, 57 | {s} | {num(b0)} | {num(gq(modelo, s, s))} | {num(gq(modelo, c.ref, s))} | "
                             f"{num(xd)} | {num(b0 - xd)} |")
        L += ["", f"F1 por classe na configuração do grupo (XGBoost): {c.ref}→{c.ref}, {c.new}→{c.ref} e {c.ref}→{c.new}", "",
              f"| Classe | {c.ref}→{c.ref} | {c.new}→{c.ref} | {c.ref}→{c.new} |", "|---|---|---|---|"]
        for k in CLASSES:
            L.append(f"| {k} | {num(gq('XGBoost', c.ref, c.ref, k))} | {num(gq('XGBoost', c.new, c.ref, k))} | {num(gq('XGBoost', c.ref, c.new, k))} |")
        L += ["", "Macro-F1 com DoS-Heavy e DoS-Light como uma classe (XGBoost): " + "; ".join(
            f"{a_}→{b_} {num(f1_dos_merged(gcm, 'xrce', 'XGBoost', a_, b_, 'A'))}"
            for a_, b_ in [(c.ref, c.ref), (c.new, c.ref), (c.ref, c.new)]) + ".", ""]
    L += ["## Arquivos", "",
          "`metricas.csv` (F1, PR-AUC e IC por avaliação e classe), `matrizes_confusao.json`, `shap_top10.csv`, "
          "`shap_jaccard.csv`, `tab-*.csv`, figuras `fig-*.png`, `versoes-*.json`.", ""]
    (c.d / "RESUMO.md").write_text("\n".join(L), encoding="utf-8")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("dir", type=Path)
    ap.add_argument("--ref", default="D1")
    ap.add_argument("--new", required=True)
    ap.add_argument("--others", nargs="*", default=[])
    ap.add_argument("--floor", default="")
    ap.add_argument("--scores", type=Path, default=None)
    ap.add_argument("--prev", type=Path, default=None)
    a = ap.parse_args()
    c = Ctx(a.dir, a)
    global CLASSES, MERGED
    MERGED = "DoS" in set(c.m.classe)        # rodada com XAI_MERGE_DOS=1: 7 classes
    if MERGED:
        CLASSES = ["Benign", "DoS", "Fuzzing", "Scan", "DiscoveryFlood", "RoguePublisher", "MitM"]
    for fn in (fig_transfer, fig_drop, fig_per_class, fig_confusion, fig_jaccard, fig_shap):
        fn(c)
        print("  ", fn.__name__)
    fig_scores(c, a.scores)
    resumo(c, a.prev)
    print("escrito:", a.dir / "RESUMO.md")


if __name__ == "__main__":
    main()
