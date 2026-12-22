#!/usr/bin/env python3
"""Figuras e RESUMO.md da transferência NetSecBed-wifi x D1-proto (classes de protocolo).

O report_transfer_xai.py tem as 8 classes clássicas fixas; o NetSecBed usa classes de
protocolo (XRCE-* / Zenoh-*). Este gerador lê a pasta da análise e, se existirem, as
subpastas piso/ (físico par x ímpar), config-grupo/ (e config-grupo/piso/) e seeds/s*.

O macro-F1 é a média das classes que têm fluxos de teste (o XRCE-DiscoveryPoison tem uma
janela só, fica inteiro no treino e sairia como zero).
Uso: report_netsecbed_wifi.py <dir>
"""
import json
import sys
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd

INK, MUTED, AXIS = "#191919", "#666666", "#c2c2c2"
BLUE, ORANGE, GRAY, LGRAY = "#257de0", "#f47230", "#8c8c8c", "#c9c9c9"
plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 8.5, "axes.edgecolor": AXIS,
                     "axes.labelcolor": INK, "text.color": INK, "xtick.color": MUTED, "ytick.color": INK,
                     "axes.spines.top": False, "axes.spines.right": False, "savefig.bbox": "tight",
                     "savefig.facecolor": "white", "figure.dpi": 140})
d = Path(sys.argv[1])
REF, NEW, PAR, IMP = "D1-proto", "NetSecBed-wifi", "D1-proto-par", "D1-proto-impar"
PROTOS = [("xrce", "XRCE-DDS"), ("zenoh", "Zenoh")]
MODS = ["XGBoost", "RandomForest"]


class An:
    def __init__(self, p: Path):
        self.ok = (p / "matrizes_confusao.json").exists()
        if not self.ok:
            return
        self.cms = json.loads((p / "matrizes_confusao.json").read_text())
        self.met = pd.read_csv(p / "metricas.csv")

    def tem(self, proto, mod, tr, te):
        return self.ok and f"{proto}|{mod}|{tr}->{te}|A" in self.cms

    def porclasse(self, proto, mod, tr, te):
        e = self.cms[f"{proto}|{mod}|{tr}->{te}|A"]
        cm = np.array(e["cm"], float)
        tp, den = np.diag(cm), cm.sum(0) + cm.sum(1)
        f = np.divide(2 * tp, den, out=np.zeros_like(tp), where=den > 0)
        return dict(zip(e["classes"], f)), dict(zip(e["classes"], cm.sum(1).astype(int)))

    def macro(self, proto, mod, tr, te):
        """(macro nas classes com teste, ic_low, ic_high). O IC do metricas.csv é reescalado pelo mesmo fator."""
        f, n = self.porclasse(proto, mod, tr, te)
        val = [c for c in f if n[c] > 0]
        mv = float(np.mean([f[c] for c in val]))
        r = self.met[(self.met.protocolo == proto) & (self.met.modelo == mod) & (self.met.treino == tr) &
                     (self.met.teste == te) & (self.met.conjunto == "A") & (self.met.classe == "macro")]
        if len(r) and float(r.f1.iloc[0]) > 0:
            k = mv / float(r.f1.iloc[0])
            return mv, float(r.ic_low.iloc[0]) * k, float(r.ic_high.iloc[0]) * k
        return mv, mv, mv


T, P, G, GP = An(d), An(d / "piso"), An(d / "config-grupo"), An(d / "config-grupo" / "piso")
SEEDS = [An(x) for x in sorted((d / "seeds").glob("s*"))] if (d / "seeds").exists() else []

# --- fig 1: macro-F1 por avaliação, com o piso do físico ---
aval = [(T, REF, REF, "físico→físico", GRAY)]
if P.ok:
    aval += [(P, PAR, IMP, "piso: metade A→B", LGRAY), (P, IMP, PAR, "piso: metade B→A", LGRAY)]
aval += [(T, REF, NEW, "físico→Wi-Fi", BLUE), (T, NEW, REF, "Wi-Fi→físico", ORANGE), (T, NEW, NEW, "Wi-Fi→Wi-Fi", GRAY)]
fig, axes = plt.subplots(1, 2, figsize=(9.6, 3.5))
for ax, (proto, name) in zip(axes, PROTOS):
    for k, mod in enumerate(MODS):
        vals = [a.macro(proto, mod, tr, te) for a, tr, te, _, _ in aval]
        x = np.arange(len(aval)) + (k * 0.38 - 0.19)
        y = [v[0] for v in vals]
        err = [[max(0, v[0] - v[1]) for v in vals], [max(0, v[2] - v[0]) for v in vals]]
        ax.bar(x, y, width=0.36, color=[c for *_, c in aval], alpha=1.0 if mod == "XGBoost" else 0.55,
               edgecolor=INK, linewidth=0.5)
        ax.errorbar(x, y, yerr=err, fmt="none", ecolor=INK, elinewidth=0.6, capsize=2)
        for xi, yi, v in zip(x, y, vals):
            ax.text(xi, max(yi, v[2]) + 0.015, f"{yi:.2f}".replace(".", ","), ha="center", va="bottom", fontsize=6, color=INK)
    if P.ok:
        piso = min(P.macro(proto, "XGBoost", PAR, IMP)[0], P.macro(proto, "XGBoost", IMP, PAR)[0])
        ax.axhline(piso, color=INK, lw=0.8, ls="--", zorder=0)
    ax.set_xticks(np.arange(len(aval))); ax.set_xticklabels([l for *_, l, _ in aval], rotation=25, ha="right")
    ax.set_ylim(0, 1.12); ax.set_title(name); ax.set_ylabel("macro-F1 (IC 95%)")
from matplotlib.lines import Line2D
from matplotlib.patches import Patch
fig.legend(handles=[Patch(facecolor=MUTED, edgecolor=INK, label="XGBoost"),
                    Patch(facecolor=MUTED, edgecolor=INK, alpha=0.45, label="Random Forest"),
                    Line2D([], [], color=INK, lw=0.8, ls="--", label="piso do físico (menor dos dois sentidos, XGBoost)")],
           loc="lower center", ncol=3, fontsize=7, frameon=False, bbox_to_anchor=(0.5, -0.04))
fig.suptitle("NetSecBed-wifi × físico: macro-F1 das classes com fluxos de teste", fontsize=10)
fig.tight_layout(rect=(0, 0.03, 1, 1)); fig.savefig(d / "fig-transferencia.png"); plt.close(fig)

# --- fig 2: F1 por classe (XGBoost), com a faixa do piso ---
fig, axes = plt.subplots(1, 2, figsize=(10.4, 4.0))
for ax, (proto, name) in zip(axes, PROTOS):
    f_tt, _ = T.porclasse(proto, "XGBoost", REF, REF)
    f_id, n_w = T.porclasse(proto, "XGBoost", REF, NEW)
    f_vt, _ = T.porclasse(proto, "XGBoost", NEW, REF)
    classes = ["Benign"] + sorted(c for c in f_tt if c != "Benign")
    y = np.arange(len(classes))
    for off, f, col, lab in [(-0.27, f_tt, GRAY, "físico→físico"), (0, f_id, BLUE, "físico→Wi-Fi"), (0.27, f_vt, ORANGE, "Wi-Fi→físico")]:
        ax.barh(y + off, [f[c] if n_w[c] > 0 else 0 for c in classes], height=0.25, color=col, edgecolor=INK,
                linewidth=0.5, label=lab)
    if P.tem(proto, "XGBoost", PAR, IMP):
        pa, _ = P.porclasse(proto, "XGBoost", PAR, IMP)
        pb, _ = P.porclasse(proto, "XGBoost", IMP, PAR)
        for yi, c in zip(y, classes):
            if c in pa:
                lo, hi = sorted([pa[c], pb[c]])
                ax.plot([lo, hi], [yi - 0.44, yi - 0.44], color=INK, lw=1.6, solid_capstyle="butt")
                ax.plot([lo, hi], [yi - 0.44, yi - 0.44], "|", color=INK, ms=5)
        ax.plot([], [], color=INK, lw=1.6, label="piso do físico (A→B e B→A)")
    for yi, c in zip(y, classes):
        ax.text(1.02, yi, f"n={n_w[c]}" if n_w[c] else "sem teste", va="center", fontsize=6.5, color=MUTED)
    ax.set_yticks(y); ax.set_yticklabels(classes, fontsize=7); ax.set_xlim(0, 1.17)
    ax.set_title(name); ax.set_xlabel("F1 da classe"); ax.invert_yaxis()
h, l = axes[0].get_legend_handles_labels()
fig.legend(h, l, loc="lower center", ncol=4, fontsize=7, frameon=False, bbox_to_anchor=(0.5, -0.03))
fig.suptitle("F1 por classe · XGBoost · n = fluxos de teste no Wi-Fi emulado", fontsize=10)
fig.tight_layout(rect=(0, 0.03, 1, 1)); fig.savefig(d / "fig-f1-por-classe.png"); plt.close(fig)

# --- fig 3: Jaccard do top-10 SHAP por classe ---
jm = {}
if (d / "shap_jaccard.csv").exists():
    j = pd.read_csv(d / "shap_jaccard.csv")
    fig, axes = plt.subplots(1, 2, figsize=(9.5, 3.4))
    for ax, (proto, name) in zip(axes, PROTOS):
        jp = j[j.protocolo == proto].sort_values("classe")
        jm[proto] = jp.jaccard.mean()
        y = np.arange(len(jp))
        ax.barh(y, jp.jaccard.values, color=BLUE, edgecolor=INK, linewidth=0.5)
        ax.set_yticks(y); ax.set_yticklabels(jp.classe.values, fontsize=7)
        ax.set_xlim(0, 1); ax.set_title(f"{name} · Jaccard médio {jp.jaccard.mean():.2f}".replace(".", ","))
        ax.set_xlabel("Jaccard das 10 features mais importantes (físico × Wi-Fi)"); ax.invert_yaxis()
    fig.suptitle("Coincidência das 10 features mais importantes (SHAP) · físico × Wi-Fi emulado", fontsize=10)
    fig.tight_layout(); fig.savefig(d / "fig-shap-jaccard.png"); plt.close(fig)

# --- RESUMO.md ---
b = lambda v: f"{v:.2f}".replace(".", ",")
L = ["# NetSecBed-wifi contra o NetSecBed físico (D1-proto)", "",
     "Gerado por `processing/report_netsecbed_wifi.py` a partir de `metricas.csv` e `matrizes_confusao.json`.",
     "Split 70/30 por janela de ataque, conjunto completo de features (A), variante limpo.",
     "O macro-F1 é a média das classes que têm fluxos de teste.", "",
     "## Macro-F1", "",
     "| Protocolo | Modelo | Físico → físico | Piso: metade A → B | Piso: metade B → A | Físico → Wi-Fi | Wi-Fi → físico | Wi-Fi → Wi-Fi |",
     "|---|---|---|---|---|---|---|---|"]
for proto, name in PROTOS:
    for mod in MODS:
        pa = b(P.macro(proto, mod, PAR, IMP)[0]) if P.tem(proto, mod, PAR, IMP) else "—"
        pb_ = b(P.macro(proto, mod, IMP, PAR)[0]) if P.tem(proto, mod, IMP, PAR) else "—"
        L.append(f"| {name} | {mod} | {b(T.macro(proto, mod, REF, REF)[0])} | {pa} | {pb_} | "
                 f"{b(T.macro(proto, mod, REF, NEW)[0])} | {b(T.macro(proto, mod, NEW, REF)[0])} | {b(T.macro(proto, mod, NEW, NEW)[0])} |")
L += ["", "O piso é a coleta física dividida em janelas pares e ímpares: o modelo treina numa metade e é testado na outra.",
      "Não existe réplica física do NetSecBed, então esse é o quanto o físico varia contra ele mesmo.", ""]
for proto, name in PROTOS:
    f_tt, _ = T.porclasse(proto, "XGBoost", REF, REF)
    f_id, n_w = T.porclasse(proto, "XGBoost", REF, NEW)
    f_vt, n_f = T.porclasse(proto, "XGBoost", NEW, REF)
    temp = P.tem(proto, "XGBoost", PAR, IMP)
    pa = P.porclasse(proto, "XGBoost", PAR, IMP)[0] if temp else {}
    pb_ = P.porclasse(proto, "XGBoost", IMP, PAR)[0] if temp else {}
    L += [f"## F1 por classe, {name} (XGBoost)", "",
          "| Classe | Físico → físico | Piso A → B | Piso B → A | Físico → Wi-Fi | Wi-Fi → físico | Fluxos de teste no Wi-Fi | Fluxos de teste no físico |",
          "|---|---|---|---|---|---|---|---|"]
    for c in ["Benign"] + sorted(k for k in f_tt if k != "Benign"):
        if n_w[c] == 0:
            L.append(f"| {c} | — | — | — | — | — | 0 | {n_f[c]} |")
            continue
        L.append(f"| {c} | {b(f_tt[c])} | {b(pa[c]) if c in pa else '—'} | {b(pb_[c]) if c in pb_ else '—'} | "
                 f"{b(f_id[c])} | {b(f_vt[c])} | {n_w[c]} | {n_f[c]} |")
    L.append("")
if SEEDS:
    L += ["## Variação com a semente do modelo (XGBoost)", "", "| Protocolo | Físico → Wi-Fi | Wi-Fi → físico |", "|---|---|---|"]
    for proto, name in PROTOS:
        c = []
        for tr, te in ((REF, NEW), (NEW, REF)):
            v = [T.macro(proto, "XGBoost", tr, te)[0]] + [s.macro(proto, "XGBoost", tr, te)[0] for s in SEEDS if s.tem(proto, "XGBoost", tr, te)]
            c.append(f"{b(min(v))} a {b(max(v))} ({len(v)} sementes)")
        L.append(f"| {name} | {c[0]} | {c[1]} |")
    L.append("")
if G.ok:
    L += ["## Configuração do grupo (variante sem-ruído, 57 features, só XRCE-DDS)", "",
          "| Modelo | Físico → físico | Piso A → B | Piso B → A | Físico → Wi-Fi | Wi-Fi → físico |", "|---|---|---|---|---|---|"]
    for mod in MODS:
        pa = b(GP.macro("xrce", mod, PAR, IMP)[0]) if GP.tem("xrce", mod, PAR, IMP) else "—"
        pb_ = b(GP.macro("xrce", mod, IMP, PAR)[0]) if GP.tem("xrce", mod, IMP, PAR) else "—"
        L.append(f"| {mod} | {b(G.macro('xrce', mod, REF, REF)[0])} | {pa} | {pb_} | "
                 f"{b(G.macro('xrce', mod, REF, NEW)[0])} | {b(G.macro('xrce', mod, NEW, REF)[0])} |")
    L.append("")
if jm:
    L += ["## SHAP", "", "Jaccard médio das 10 features mais importantes por classe, modelo do físico × modelo do Wi-Fi: "
          + "; ".join(f"{name} {b(jm[proto])}" for proto, name in PROTOS if proto in jm) + ".", ""]
L += ["## Figuras", "", "- `fig-transferencia.png`: macro-F1 de cada avaliação, com o piso do físico.",
      "- `fig-f1-por-classe.png`: F1 de cada classe nos dois sentidos, com a faixa do piso.",
      "- `fig-shap-jaccard.png`: coincidência das features mais importantes por classe.", ""]
(d / "RESUMO.md").write_text("\n".join(L), encoding="utf-8")
print("figuras e RESUMO.md gravados em", d)
