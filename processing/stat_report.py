#!/usr/bin/env python3
# Gráficos e tabelas da comparação estatística D1 × D2 (saída de stat_compare.py).
# Uso: stat_report.py <dir>   (lê <dir>/{distribuicoes,quantis,janelas,benigno10min}-<p>.csv
#                              e stat-<p>.json; escreve <dir>/TABELAS.md e <dir>/fig-*.png)
import json, os, sys
import numpy as np, pandas as pd
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import matplotlib.ticker

D = sys.argv[1] if len(sys.argv) > 1 else "docs/estatistica-36h"
PROTOS = [("xrce", "XRCE-DDS"), ("zenoh", "Zenoh")]
# Okabe-Ito (segura para daltonismo): D1 azul, D2 laranja; DF vermelhão; resto cinza
C_D1, C_D2, C_DF, C_GRAY, INK, MUTED, GRID = "#0072B2", "#E69F00", "#D55E00", "#8C8C8C", "#222222", "#5A5A5A", "#E3E3E3"
ATTACKS = ["DoS-Heavy", "DoS-Light", "Fuzzing", "Scan", "DiscoveryFlood", "RoguePublisher"]
plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 8.5, "axes.edgecolor": "#9A9A9A",
                     "axes.labelcolor": INK, "xtick.color": MUTED, "ytick.color": MUTED,
                     "axes.spines.top": False, "axes.spines.right": False, "axes.linewidth": 0.6,
                     "legend.frameon": False, "figure.dpi": 200, "savefig.bbox": "tight"})
fmt = lambda x, d=2: "—" if x is None or not np.isfinite(x) else f"{x:,.{d}f}".replace(",", "X").replace(".", ",").replace("X", ".")


def ecdf_benign():
    feats = ["Intervalo médio entre pacotes (ms)", "Desvio do intervalo (ms)"]
    fig, axs = plt.subplots(2, 2, figsize=(7.2, 4.6))
    for i, (p, nome) in enumerate(PROTOS):
        q = pd.read_csv(os.path.join(D, f"quantis-{p}.csv"))
        for j, f in enumerate(feats):
            ax = axs[i, j]
            for cls, cen, cor, ls, lab in (("Benign nó↔broker", "D1", C_D1, "-", "D1 real"),
                                          ("Benign nó↔broker sem DF", "D1", C_D1, "--", "D1 real, sem DiscoveryFlood"),
                                          ("Benign nó↔broker", "D2", C_D2, "-", "D2 emulado")):
                s = q[(q.classe == cls) & (q.feature == f) & (q.cenario == cen)]
                ax.plot(s.valor, s.percentil / 100, color=cor, ls=ls, lw=1.6 if ls == "-" else 1.4, label=lab)
            ax.set_xscale("log"); ax.set_ylim(0, 1.01); ax.set_xlim(left=20)
            ax.xaxis.set_major_locator(matplotlib.ticker.FixedLocator([20, 50, 100, 200, 500, 1000, 2000, 5000]))
            ax.xaxis.set_major_formatter(matplotlib.ticker.FuncFormatter(lambda v, _: f"{v:g}".replace(".", ",")))
            ax.xaxis.set_minor_formatter(matplotlib.ticker.NullFormatter())
            ax.grid(True, color=GRID, lw=0.5); ax.set_axisbelow(True)
            ax.set_title(f"{nome} — {f.split(' (')[0].lower()}", fontsize=8.5, color=INK, loc="left")
            ax.set_xlabel(f.split("(")[-1].rstrip(")"), fontsize=8)
            if j == 0:
                ax.set_ylabel("fração dos fluxos")
    h, l = axs[0, 0].get_legend_handles_labels()
    fig.legend(h, l, loc="upper center", ncol=3, bbox_to_anchor=(0.5, 1.04), fontsize=8.5)
    fig.tight_layout()
    fig.savefig(os.path.join(D, "fig-benigno-distribuicao.png")); plt.close(fig)


def ratio_windows():
    fig, axs = plt.subplots(1, 2, figsize=(7.2, 2.9), sharey=True)
    rng = np.random.default_rng(7)
    for ax, (p, nome) in zip(axs, PROTOS):
        w = pd.read_csv(os.path.join(D, f"janelas-{p}.csv"))
        ax.axvspan(0.9, 1.1, color="#F1F1F1", zorder=0); ax.axvline(1, color="#9A9A9A", lw=0.8, zorder=1)
        for k, c in enumerate(ATTACKS):
            r = w.loc[w.classe == c, "razao_pacotes"].dropna()
            y = len(ATTACKS) - 1 - k + rng.uniform(-0.18, 0.18, len(r))
            ax.scatter(r.clip(0.2, 5), y, s=11, color=C_D1, alpha=0.75, lw=0, zorder=3)
            if len(r):
                ax.text(5.6, len(ATTACKS) - 1 - k, f"{fmt(r.median())}×", va="center", fontsize=8, color=INK)
        ax.set_xscale("log"); ax.set_xlim(0.2, 5)
        ax.set_xticks([0.25, 0.5, 1, 2, 4]); ax.set_xticklabels(["0,25", "0,5", "1", "2", "4"])
        ax.set_yticks(range(len(ATTACKS))); ax.set_yticklabels(["Scan (porta do serviço)" if c == "Scan" else c for c in ATTACKS][::-1])
        ax.set_title(nome, fontsize=9, color=INK, loc="left")
        ax.set_xlabel("pacotes D2 / D1 por janela (log)")
        ax.grid(True, axis="x", color=GRID, lw=0.5); ax.set_axisbelow(True)
    axs[1].text(5.6, len(ATTACKS) - 0.35, "mediana", fontsize=7.5, color=MUTED)
    axs[0].text(5.6, len(ATTACKS) - 0.35, "mediana", fontsize=7.5, color=MUTED)
    fig.tight_layout(w_pad=4)
    fig.savefig(os.path.join(D, "fig-razao-janelas.png")); plt.close(fig)


def benign_bins():
    fig, axs = plt.subplots(2, 1, figsize=(7.2, 3.6), sharex=True)
    for ax, (p, nome) in zip(axs, PROTOS):
        b = pd.read_csv(os.path.join(D, f"benigno10min-{p}.csv"))
        b = b[b.valido]
        h = (b.bloco - b.bloco.min()) / 6.0
        ax.axhspan(0.9, 1.1, color="#F1F1F1", zorder=0); ax.axhline(1, color="#9A9A9A", lw=0.8)
        m = b.tem_DF.astype(bool)
        ax.scatter(h[~m], b.razao[~m], s=7, color=C_GRAY, lw=0, label="bloco sem DiscoveryFlood", zorder=3)
        ax.scatter(h[m], b.razao[m], s=9, color=C_DF, lw=0, label="bloco com DiscoveryFlood", zorder=4)
        ax.set_ylim(0.8, 1.6); ax.set_title(nome, fontsize=9, color=INK, loc="left")
        ax.set_ylabel("D2 / D1")
        ax.grid(True, axis="y", color=GRID, lw=0.5); ax.set_axisbelow(True)
    axs[1].set_xlabel("horas desde o início da coleta (blocos de 10 min; pacotes nó ↔ broker)")
    h, l = axs[0].get_legend_handles_labels()
    fig.tight_layout()
    fig.legend(h, l, loc="lower center", ncol=2, bbox_to_anchor=(0.5, 1.0), fontsize=8)
    fig.savefig(os.path.join(D, "fig-benigno-10min.png")); plt.close(fig)


def tables():
    out = []
    for p, nome in PROTOS:
        d = pd.read_csv(os.path.join(D, f"distribuicoes-{p}.csv"), keep_default_na=False, na_values=[""])
        sem = d[(d.n_D1 < 20) | (d.n_D2 < 20)]
        d = d[(d.n_D1 >= 20) & (d.n_D2 >= 20)]
        out.append(f"## {nome}: distribuições por classe (D1 × D2)\n")
        out.append("| Classe | Feature | n D1 | n D2 | Mediana D1 | Mediana D2 | KS D | D interno (D1 / D2) | W relativo | Veredito |")
        out.append("|---|---|---:|---:|---:|---:|---:|---:|---:|---|")
        for r in d.itertuples():
            out.append(f"| {r.classe} | {r.feature} | {fmt(r.n_D1, 0)} | {fmt(r.n_D2, 0)} | {fmt(r.med_D1)} | {fmt(r.med_D2)} | "
                       f"{fmt(r.KS_D)} | {fmt(r.D_interno_D1)} / {fmt(r.D_interno_D2)} | "
                       f"{fmt(100 * r.W_rel, 1) + '%' if np.isfinite(r.W_rel) else '—'} | {r.veredito} |")
        if len(sem):
            out.append("\nSem comparação (menos de 20 fluxos com a feature em um dos cenários): " +
                       "; ".join(f"{r.classe} / {r.feature} (D1 {r.n_D1}, D2 {r.n_D2})" for r in sem.itertuples()) +
                       ". No XRCE, o fluxo de DoS tem 1 pacote, então não há intervalo entre pacotes.")
        s = json.load(open(os.path.join(D, f"stat-{p}.json")))
        out.append(f"\n### {nome}: volume por janela de ataque (D2 / D1)\n")
        out.append(f"Janelas casadas: {s['janelas_casadas']} de {s['janelas_D1']}.\n")
        out.append("| Classe | Janelas | Pacotes: mediana [p10–p90] | Pacotes: mín–máx | Pacotes: ±10% | Fluxos: mediana [p10–p90] |")
        out.append("|---|---:|---:|---:|---:|---:|")
        for c in ATTACKS:
            v = s["razao_por_janela"][c]; pk = v["pacotes"]; fl = v["fluxos"]
            if not pk:
                continue
            out.append(f"| {c} | {pk['n']} | {fmt(pk['mediana'])} [{fmt(pk['p10'])}–{fmt(pk['p90'])}] | "
                       f"{fmt(pk['min'])}–{fmt(pk['max'])} | {fmt(100 * pk['dentro_10pct'], 0)}% | "
                       f"{fmt(fl.get('mediana'))} [{fmt(fl.get('p10'))}–{fmt(fl.get('p90'))}] |")
        b = s["benigno_10min"]
        out.append(f"\n### {nome}: benigno nó ↔ broker em blocos de 10 min (D2 / D1)\n")
        out.append("| Blocos | n | Mediana | p10–p90 | mín–máx | ±10% |")
        out.append("|---|---:|---:|---:|---:|---:|")
        for k, lab in (("todos", "todos"), ("sem_DF", "sem DiscoveryFlood"), ("com_DF", "com DiscoveryFlood")):
            x = b[k]
            out.append(f"| {lab} | {x['n']} | {fmt(x['mediana'])} | {fmt(x['p10'])}–{fmt(x['p90'])} | "
                       f"{fmt(x['min'])}–{fmt(x['max'])} | {fmt(100 * x['dentro_10pct'], 0)}% |")
        out.append("")
    open(os.path.join(D, "TABELAS.md"), "w").write("\n".join(out) + "\n")


if __name__ == "__main__":
    ecdf_benign(); ratio_windows(); benign_bins(); tables()
    print("ok:", sorted(f for f in os.listdir(D) if f.startswith(("fig-", "TABELAS"))))
