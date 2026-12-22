#!/usr/bin/env python3
"""Figuras da análise de um cenário emulado novo contra o D1 (saída de analyze_d2_variant.py).

Lê <dir>/{rank_agreement,payload_por_papel}.csv e config.json; escreve em <dir>:
  fig-ranking.png           ρ de Spearman do ranking de features com o D1, por ataque (features brutas)
  fig-ranking-payload.png   idem, com os tamanhos de pacote já sem o cabeçalho
  fig-payload.png           diferença para o D1 da mediana do payload médio src2dst, por classe:
                            classe inteira × só o tráfego que dá nome à classe

Uso: plot_d2_variant.py <dir>

Cores: as três primeiras posições da paleta de referência (azul, laranja, água), que passam
nos testes de daltonismo em gráfico de pontos; o formato do marcador repete a identidade.
A réplica física (piso físico×físico) é um traço cinza, não uma série colorida.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import matplotlib.ticker
import numpy as np
import pandas as pd

INK, MUTED, GRID, FLOOR = "#191919", "#666666", "#E3E3E3", "#8C8C8C"
# cor segue o cenário (D2 = laranja, como nas figuras D1×D2 já publicadas); nunca a posição
STYLE = {"D2": ("#f47230", "o"), "D2-netimpair": ("#00b894", "s")}
NEW_STYLE = ("#257de0", "D")
EXTRA = [("#00b894", "s"), ("#f47230", "o")]
PROTOS = [("xrce", "XRCE-DDS"), ("zenoh", "Zenoh")]
ATTACKS = ["DoS-Heavy", "DoS-Light", "Fuzzing", "Scan", "DiscoveryFlood", "RoguePublisher", "MitM",
           "ALL_NO_DOS"]
NAMES = {"ALL_NO_DOS": "Todos (sem DoS)"}
CLASSES = ["Benign", "DoS-Heavy", "DoS-Light", "Fuzzing", "Scan", "DiscoveryFlood", "RoguePublisher", "MitM"]
OWN_ROLE = {"DiscoveryFlood": "descoberta-multicast"}

plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 8.5, "axes.edgecolor": "#9A9A9A",
                     "axes.labelcolor": INK, "text.color": INK, "xtick.color": MUTED, "ytick.color": INK,
                     "axes.spines.top": False, "axes.spines.right": False, "axes.spines.left": False,
                     "axes.linewidth": 0.6, "legend.frameon": False, "figure.dpi": 200,
                     "savefig.bbox": "tight", "savefig.facecolor": "white"})
num = lambda x, d=2: f"{x:.{d}f}".replace(".", ",")


def styles(emulated: list[str], new: str) -> dict:
    out = {}
    for sc in emulated:                      # o novo é sempre azul; os conhecidos têm cor fixa
        if sc == new:
            out[sc] = NEW_STYLE
        elif sc in STYLE:
            out[sc] = STYLE[sc]
    for sc in emulated:                      # os demais pegam a primeira cor ainda livre
        if sc not in out:
            livres = [e for e in EXTRA if e not in out.values()]
            if not livres:
                raise SystemExit("figura: no máximo 3 cenários emulados (limite de cores validado)")
            out[sc] = livres[0]
    return {sc: out[sc] for sc in emulated}


def dodge(st: dict) -> dict:
    """Deslocamento vertical de cada cenário dentro da linha, para pontos iguais não se cobrirem."""
    n = len(st)
    return {sc: (0.0 if n == 1 else 0.17 - 0.34 * i / (n - 1)) for i, sc in enumerate(st)}


def comma_axis(ax) -> None:
    ax.xaxis.set_major_formatter(matplotlib.ticker.FuncFormatter(lambda v, _: f"{v:g}".replace(".", ",")))


def legend(fig, st: dict, floor: str | None, ref: str) -> None:
    h = [plt.Line2D([], [], ls="", marker=m, ms=7, mfc=c, mec="white", mew=1.2, label=f"{ref}×{sc}")
         for sc, (c, m) in st.items()]
    if floor:
        h.append(plt.Line2D([], [], ls="", marker="|", ms=11, mew=2, color=FLOOR,
                            label=f"{ref}×{floor} (réplica física)"))
    fig.legend(handles=h, loc="upper center", ncol=len(h), bbox_to_anchor=(0.5, 1.0), handletextpad=0.3,
               columnspacing=1.6)


def fig_ranking(agr: pd.DataFrame, cfg: dict, variante: str, titulo: str, path: Path) -> None:
    ref, new, floor = cfg["referencia"], cfg["novo"], cfg.get("piso") or None
    a = agr[agr.variante == variante]
    emulated = [s for s in cfg["cenarios"] if s not in (ref, floor) and s in set(a.cenario)]
    if a.empty or not emulated:
        return
    st = styles(emulated, new)
    dy = dodge(st)
    lo = min(0.0, np.floor(a.spearman.min() * 10) / 10)
    fig, axes = plt.subplots(1, 2, figsize=(7.6, 3.5), sharey=True)
    for ax, (p, pname) in zip(axes, PROTOS):
        s = a[a.protocolo == p]
        y = np.arange(len(ATTACKS))[::-1]
        ax.set_yticks(y, [NAMES.get(k, k) for k in ATTACKS])
        ax.set_xlim(lo - 0.03, 1.03)
        ax.set_ylim(-0.6, len(ATTACKS) - 0.4)
        ax.grid(axis="x", color=GRID, lw=0.6)
        ax.set_axisbelow(True)
        ax.tick_params(length=0)
        for yi, atk in zip(y, ATTACKS):
            ax.axhline(yi, color=GRID, lw=0.6, zorder=0)
            row = s[s.ataque == atk]
            if floor and (row.cenario == floor).any():
                ax.plot(row[row.cenario == floor].spearman, [yi], ls="", marker="|", ms=11, mew=2,
                        color=FLOOR, zorder=2)
            for sc, (c, m) in st.items():
                v = row[row.cenario == sc].spearman
                if len(v):
                    ax.plot(v, [yi + dy[sc]], ls="", marker=m, ms=7.5 if sc == new else 6.5, mfc=c, mec="white",
                            mew=1.2, zorder=4 if sc == new else 3)
            v = row[row.cenario == new].spearman                 # rótulo direto só do cenário novo
            ax.text(1.06, yi, num(v.iloc[0]) if len(v) else "—", va="center", ha="left", fontsize=8,
                    color=INK, transform=ax.get_yaxis_transform())
        n = int(s.features.max()) if len(s) else 0
        ax.set_title(f"{pname} ({n} features)", loc="left", fontsize=9, color=INK, pad=14)
        ax.text(1.06, 1.0, new, transform=ax.transAxes, fontsize=7.5, color=MUTED, va="bottom", ha="left")
        ax.set_xlabel(f"ρ de Spearman com o ranking do {ref}")
        comma_axis(ax)
    legend(fig, st, floor, ref)
    fig.suptitle(titulo, x=0.01, y=1.09, ha="left", fontsize=10, color=INK)
    fig.subplots_adjust(wspace=0.22, top=0.80)
    fig.savefig(path)
    plt.close(fig)
    print("  ", path.name)


def fig_payload(pay: pd.DataFrame, cfg: dict, path: Path) -> None:
    ref, new, floor = cfg["referencia"], cfg["novo"], cfg.get("piso") or None
    have = set(pay.cenario)
    emulated = [s for s in cfg["cenarios"] if s not in (ref, floor) and s in have]
    if ref not in have or not emulated:
        return
    st = styles(emulated, new)
    dy = dodge(st)
    fig, axes = plt.subplots(2, 2, figsize=(7.6, 5.2), sharey=True)
    for i, (p, pname) in enumerate(PROTOS):
        pp = pay[pay.protocolo == p]
        lim = 1.0
        diffs = {}
        for j, recorte in enumerate(("classe inteira", "só o tráfego da classe")):
            for cls in CLASSES:
                role = "TODOS" if j == 0 else OWN_ROLE.get(cls, "servico")
                r = pp[(pp.classe == cls) & (pp.papel == role)].set_index("cenario").med_src2dst_mean_pl
                if ref not in r.index:
                    continue
                for sc in emulated + ([floor] if floor else []):
                    if sc in r.index and np.isfinite(r[sc]) and np.isfinite(r[ref]):
                        diffs[(j, cls, sc)] = r[sc] - r[ref]
                        lim = max(lim, abs(r[sc] - r[ref]))
        lim *= 1.12
        y = np.arange(len(CLASSES))[::-1]
        for j, recorte in enumerate(("classe inteira", "só o tráfego da classe")):
            ax = axes[i, j]
            ax.set_yticks(y, CLASSES)
            ax.set_xlim(-lim, lim)
            ax.set_ylim(-0.6, len(CLASSES) - 0.4)
            ax.grid(axis="x", color=GRID, lw=0.6)
            ax.set_axisbelow(True)
            ax.tick_params(length=0)
            ax.axvline(0, color="#9A9A9A", lw=0.8, zorder=1)
            for yi, cls in zip(y, CLASSES):
                ax.axhline(yi, color=GRID, lw=0.6, zorder=0)
                if floor and (j, cls, floor) in diffs:
                    ax.plot([diffs[(j, cls, floor)]], [yi], ls="", marker="|", ms=11, mew=2, color=FLOOR, zorder=2)
                for sc, (c, m) in st.items():
                    if (j, cls, sc) in diffs:
                        ax.plot([diffs[(j, cls, sc)]], [yi + dy[sc]], ls="", marker=m, ms=7.5 if sc == new else 6.5,
                                mfc=c, mec="white", mew=1.2, zorder=4 if sc == new else 3)
            ax.set_title(f"{pname}: {recorte}", loc="left", fontsize=9, color=INK)
            comma_axis(ax)
            if i == 1:
                ax.set_xlabel(f"diferença para o {ref} (bytes; 0 = igual ao {ref})")
    legend(fig, st, floor, ref)
    fig.suptitle("Payload médio src2dst por classe, com o cabeçalho descontado: mediana menos a do "
                 f"{ref}", x=0.01, y=1.04, ha="left", fontsize=10, color=INK)
    fig.subplots_adjust(wspace=0.08, hspace=0.42, top=0.90)
    fig.savefig(path)
    plt.close(fig)
    print("  ", path.name)


def main() -> None:
    d = Path(sys.argv[1])
    cfg = json.loads((d / "config.json").read_text(encoding="utf-8"))
    agr = pd.read_csv(d / "rank_agreement.csv")
    pay = pd.read_csv(d / "payload_por_papel.csv")
    ref = cfg["referencia"]
    fig_ranking(agr, cfg, "bruto", f"O ranking de features de cada ataque concorda com o do {ref}?",
                d / "fig-ranking.png")
    fig_ranking(agr, cfg, "payload",
                f"Concordância com o ranking do {ref}, tamanhos de pacote sem o cabeçalho",
                d / "fig-ranking-payload.png")
    fig_payload(pay, cfg, d / "fig-payload.png")


if __name__ == "__main__":
    main()
