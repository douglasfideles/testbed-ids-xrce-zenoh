#!/usr/bin/env python3
"""Features por ataque, similaridade das distribuições, volume por janela e SHAP por feature
de um cenário Wi-Fi emulado contra o físico (as áreas da página do D2-wifi, generalizadas).

Serve para qualquer conjunto de classes (8 clássicas ou as de protocolo do NetSecBed) porque lê os
arquivos já preparados pelo transfer_xai.py (xai/prep[-TAG]/<cenário>_<proto>.parquet) e descobre
as classes pelos dados.

  1. Importância das features por ataque: score = média de |2·AUC−1| e KS, ataque contra benigno
     (mesmo score do artigo, sem classificador), até 6000 fluxos por classe.     -> scores.csv
     Concordância do ranking com o físico: ρ de Spearman e top-10 em comum.      -> rank_agreement.csv
     Onde o score diverge do físico.                                             -> score_gaps.csv
  2. Similaridade das distribuições: KS de duas amostras por classe e por feature, físico × emulado,
     ao lado do mesmo KS entre duas capturas físicas (o piso).                   -> distribuicoes.csv
  3. Volume por janela de ataque: i-ésima janela do físico × i-ésima do emulado. -> janelas.csv
  4. SHAP por feature: as 5 features de maior |SHAP| médio por classe, modelo do físico × modelo do
     emulado (lê shap_<proto>.npz do transfer_xai.py shap).                      -> shap_top5.csv

O piso é o par físico × físico: outro cenário físico (--floor D1-r2) ou, sem réplica, o próprio
físico dividido em janelas reais pares × ímpares (--floor-split).

Uso:
  wifi_feature_report.py --ref D1 --new D3-wifi --floor D1-r2 --others D2-wifi \\
      --shap-dir docs/transferencia-wifi/classico --out docs/analise-wifi/d3-wifi
  wifi_feature_report.py --ref D1-proto --new NetSecBed-wifi --floor-split --prep-tag ns150 \\
      --shap-dir docs/transferencia-wifi/netsecbed --out docs/analise-wifi/netsecbed-wifi
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

import numpy as np
import pandas as pd
from scipy.stats import ks_2samp, spearmanr, wasserstein_distance

sys.path.insert(0, str(Path(__file__).resolve().parent))
from analyze_feature_importance import compare, family  # noqa: E402

ROOT = Path(os.environ.get("ANALYSIS_ROOT") or Path(__file__).resolve().parent.parent)
PROTOS = [("xrce", "XRCE-DDS"), ("zenoh", "Zenoh")]
META = ["Attack_Type", "bidirectional_first_seen_ms", "src_port", "dst_port", "janela", "split"]
PK = "bidirectional_packets"
CAP, SEED, GAP_MS = 6000, 20261123, 150_000
KS_TOL, KS_MIN = 0.05, 0.10          # "dentro do piso": KS <= piso + 0,05 ou KS <= 0,10
DESTAQUE = [("bidirectional_mean_piat_ms", "Intervalo médio entre pacotes (ms)"),
            ("bidirectional_mean_ps", "Tamanho médio do pacote (B)"),
            ("bidirectional_packets", "Pacotes por fluxo"),
            ("bidirectional_duration_ms", "Duração do fluxo (ms)")]


def load(tag: str, sc: str, p: str) -> pd.DataFrame | None:
    f = ROOT / "xai" / ("prep" + (f"-{tag}" if tag else "")) / f"{sc}_{p}.parquet"
    return pd.read_parquet(f) if f.exists() else None


def real_windows(df: pd.DataFrame) -> np.ndarray:
    """Índice da janela de cada fluxo, lido da coluna `janela` do preparo (<classe>_w<i> nos ataques,
    Benign_b<i> no benigno, i em ordem de tempo). As janelas só são as REAIS se o preparo foi feito
    com XAI_WIN_GAP_MS=150000 (com 60 s, uma janela real pode sair partida em duas)."""
    return df["janela"].astype(str).str.extract(r"_[wb](\d+)$", expand=False).astype(np.int64).to_numpy()


def sample(df: pd.DataFrame) -> pd.DataFrame:
    s = df.sample(frac=1.0, random_state=SEED)
    return s[s.groupby("Attack_Type").cumcount() < CAP].reset_index(drop=True)


def scores_of(smp: pd.DataFrame, feats: list[str], sc: str, p: str, attacks: list[str]) -> pd.DataFrame:
    rows = []
    for a in attacks + ["ALL_ATTACKS"]:
        rows += compare(smp, feats, sc, p, a)
    return pd.DataFrame(rows)


def agree(sa: pd.DataFrame, sb: pd.DataFrame, attacks: list[str]) -> list[dict]:
    rows = []
    if sa.empty or sb.empty:
        return rows
    for a in attacks + ["ALL_ATTACKS"]:
        x = sa[sa.attack == a].set_index("feature")["score"]
        y = sb[sb.attack == a].set_index("feature")["score"]
        common = x.index.intersection(y.index)
        if len(common) < 5:
            continue
        rho = spearmanr(x[common], y[common]).correlation
        rows.append(dict(ataque=a, features=int(len(common)), spearman=None if not np.isfinite(rho) else round(float(rho), 3),
                         top10_comum=int(len(set(x[common].nlargest(10).index) & set(y[common].nlargest(10).index))),
                         gap_medio=round(float((y[common] - x[common]).abs().mean()), 3)))
    return rows


def dist(sa: pd.DataFrame, sb: pd.DataFrame, feats: list[str], classes: list[str]) -> pd.DataFrame:
    rows = []
    for c in classes:
        A, B = sa[sa.Attack_Type == c], sb[sb.Attack_Type == c]
        if len(A) < 20 or len(B) < 20:
            continue
        for f in feats:
            a = A[f].to_numpy(float)
            b = B[f].to_numpy(float)
            a, b = a[np.isfinite(a)], b[np.isfinite(b)]
            if len(a) < 20 or len(b) < 20:
                continue
            w = float(wasserstein_distance(a, b))
            ma = float(np.mean(a))
            rows.append(dict(classe=c, feature=f, familia=family(f), n_a=len(a), n_b=len(b),
                             med_a=float(np.median(a)), med_b=float(np.median(b)),
                             ks=float(ks_2samp(a, b, method="asymp").statistic), w=w,
                             w_rel=(w / abs(ma)) if ma else (0.0 if w == 0 else float("nan"))))
    return pd.DataFrame(rows)


def win_table(dfa: pd.DataFrame, dfb: pd.DataFrame, attacks: list[str]) -> tuple[pd.DataFrame, list[dict]]:
    rows, resumo = [], []
    has_pk = PK in dfa.columns and PK in dfb.columns
    agg = {}
    for nome, df in (("a", dfa), ("b", dfb)):
        d = df[df.Attack_Type != "Benign"].copy()
        d["w"] = real_windows(df)[(df.Attack_Type != "Benign").to_numpy()]
        d["pk"] = d[PK] if has_pk else 1
        agg[nome] = d.groupby(["Attack_Type", "w"]).agg(fluxos=("pk", "size"), pacotes=("pk", "sum")).reset_index()
    for c in attacks:
        ga = agg["a"][agg["a"].Attack_Type == c].sort_values("w")
        gb = agg["b"][agg["b"].Attack_Type == c].sort_values("w")
        n = min(len(ga), len(gb))
        rf, rp = [], []
        if len(ga) == len(gb):                                   # só casa janela a janela se as contagens batem
            for i in range(n):
                fa, fb = int(ga.fluxos.iloc[i]), int(gb.fluxos.iloc[i])
                pa, pb = int(ga.pacotes.iloc[i]), int(gb.pacotes.iloc[i])
                rows.append(dict(classe=c, janela=i + 1, fluxos_ref=fa, fluxos_novo=fb, pacotes_ref=pa, pacotes_novo=pb,
                                 razao_fluxos=fb / fa if fa else float("nan"),
                                 razao_pacotes=pb / pa if pa else float("nan")))
                rf.append(fb / fa if fa else float("nan"))
                rp.append(pb / pa if pa else float("nan"))
        ta, tb = int(ga.fluxos.sum()), int(gb.fluxos.sum())
        qa, qb = int(ga.pacotes.sum()), int(gb.pacotes.sum())
        q = lambda v, k: None if not len(v) else round(float(np.nanpercentile(v, k)), 3)
        resumo.append(dict(classe=c, janelas_ref=int(len(ga)), janelas_novo=int(len(gb)), fluxos_ref=ta, fluxos_novo=tb,
                           pacotes_ref=qa if has_pk else None, pacotes_novo=qb if has_pk else None,
                           razao_fluxos_total=round(tb / ta, 3) if ta else None,
                           razao_pacotes_total=round(qb / qa, 3) if (has_pk and qa) else None,
                           razao_pacotes_mediana=q(rp, 50) if has_pk else None, razao_pacotes_min=q(rp, 0) if has_pk else None,
                           razao_pacotes_max=q(rp, 100) if has_pk else None, razao_fluxos_mediana=q(rf, 50)))
    return pd.DataFrame(rows), resumo


def shap_top(shap_dir: Path | None, p: str, ref: str, new: str) -> tuple[list[dict], dict | None]:
    if shap_dir is None:
        return [], None
    f = next((c for c in (shap_dir / f"shap_{p}.npz", shap_dir / f"_{p}" / f"shap_{p}.npz") if c.exists()), None)
    if f is None:
        return [], None
    z = np.load(f, allow_pickle=True)
    if f"sv_{ref}" not in z.files or f"sv_{new}" not in z.files:
        return [], None
    feats = [str(x) for x in z["feats"]]
    classes = [str(x) for x in z["classes"]]
    ma = np.abs(z[f"sv_{ref}"]).mean(axis=0)                     # (features, classes)
    mb = np.abs(z[f"sv_{new}"]).mean(axis=0)
    rows = []
    for ci, c in enumerate(classes):
        oa, ob = np.argsort(-ma[:, ci]), np.argsort(-mb[:, ci])
        ra = {int(j): r for r, j in enumerate(oa, 1)}
        rb = {int(j): r for r, j in enumerate(ob, 1)}
        for j in sorted(set(oa[:5].tolist()) | set(ob[:5].tolist()), key=lambda j: ra[j]):
            rows.append(dict(classe=c, feature=feats[j], shap_ref=float(ma[j, ci]), shap_novo=float(mb[j, ci]),
                             rank_ref=ra[j], rank_novo=rb[j]))
    return rows, dict(feats=feats, classes=classes, ma=ma, mb=mb)


# ------------------------------------------------------------------ figuras
INK, MUTED, GRID, FLOOR = "#191919", "#666666", "#E3E3E3", "#8C8C8C"
C_NEW, C_OTHER, C_WARN = "#257de0", "#00b894", "#f47230"
num = lambda x, d=2: f"{x:.{d}f}".replace(".", ",")
NOME = {"ALL_ATTACKS": "Todos os ataques"}


def curto(c: str) -> str:
    return NOME.get(c, c).replace("XRCE-", "").replace("Zenoh-", "")


def setup():
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 8.5, "axes.edgecolor": "#9A9A9A",
                         "axes.labelcolor": INK, "text.color": INK, "xtick.color": MUTED, "ytick.color": INK,
                         "axes.spines.top": False, "axes.spines.right": False, "axes.linewidth": 0.6,
                         "legend.frameon": False, "figure.dpi": 200, "savefig.bbox": "tight",
                         "savefig.facecolor": "white"})
    return plt


def comma(ax, axis="x"):
    import matplotlib.ticker as mt
    fm = mt.FuncFormatter(lambda v, _: f"{v:g}".replace(".", ","))
    (ax.xaxis if axis == "x" else ax.yaxis).set_major_formatter(fm)


def fig_ranking(R: dict, cfg: dict, path: Path) -> None:
    plt = setup()
    ps = [p for p, _ in PROTOS if p in R]
    fig, axes = plt.subplots(1, len(ps), figsize=(4.6 * len(ps), 0.34 * max(len(R[p]["ataques"]) + 1 for p in ps) + 1.5),
                             squeeze=False)
    for ax, p in zip(axes[0], ps):
        atks = R[p]["ataques"] + ["ALL_ATTACKS"]
        y = np.arange(len(atks))[::-1]
        lo = 1.0
        for nome, cor, mk, sz in ([("piso", FLOOR, "|", 170)] + [(o, C_OTHER, "s", 26) for o in cfg["outros"]]
                                  + [("novo", C_NEW, "D", 34)]):
            tab = {r["ataque"]: r["spearman"] for r in R[p]["concordancia"].get(nome, [])}
            xs = [tab.get(a) for a in atks]
            ok = [(xi, yi) for xi, yi in zip(xs, y) if xi is not None]
            if not ok:
                continue
            lo = min(lo, min(v for v, _ in ok))
            lab = {"piso": f"piso: {cfg['piso_nome']}", "novo": f"{cfg['ref']} × {cfg['novo']}"}.get(nome, f"{cfg['ref']} × {nome}")
            ax.scatter([v for v, _ in ok], [v for _, v in ok], marker=mk, s=sz, color=cor, linewidths=1.6 if mk == "|" else 0.5,
                       edgecolors=cor if mk == "|" else "white", zorder=3 if nome == "novo" else 2, label=lab)
        ax.set_yticks(y, [curto(a) for a in atks])
        ax.set_xlim(min(0.0, lo - 0.05) if lo < 0.3 else max(0.0, lo - 0.1), 1.02)
        ax.grid(axis="x", color=GRID, linewidth=0.6)
        ax.set_axisbelow(True)
        ax.spines["left"].set_visible(False)
        ax.tick_params(axis="y", length=0)
        ax.set_xlabel("ρ de Spearman do ranking de features com o físico")
        ax.set_title(dict(PROTOS)[p], loc="left", fontsize=9.5, fontweight="bold")
        comma(ax)
    h, l = axes[0][0].get_legend_handles_labels()
    fig.legend(h, l, loc="upper center", ncol=len(l), bbox_to_anchor=(0.5, 1.04), fontsize=8)
    fig.tight_layout()
    fig.savefig(path)
    plt.close(fig)


def fig_score(R: dict, cfg: dict, gaps: pd.DataFrame, path: Path) -> None:
    plt = setup()
    ps = [p for p, _ in PROTOS if p in R]
    fig, axes = plt.subplots(1, len(ps), figsize=(3.9 * len(ps), 4.0), squeeze=False)
    for ax, p in zip(axes[0], ps):
        g = gaps[(gaps.protocolo == p) & (gaps.ataque != "ALL_ATTACKS")]
        fora = g.gap.abs() >= 0.3
        ax.fill_between([0, 1], [-0.1, 0.9], [0.1, 1.1], color="#EFEFEF", linewidth=0, zorder=0)
        ax.plot([0, 1], [0, 1], color=FLOOR, linewidth=0.8, zorder=1)
        ax.scatter(g.score_ref[~fora], g.score_novo[~fora], s=9, color=C_NEW, alpha=0.45, linewidths=0, zorder=2)
        ax.scatter(g.score_ref[fora], g.score_novo[fora], s=14, color=C_WARN, alpha=0.9, linewidths=0, zorder=3)
        ax.set_xlim(-0.02, 1.02)
        ax.set_ylim(-0.02, 1.02)
        ax.set_aspect("equal")
        ax.set_xlabel(f"score da feature no {cfg['ref']} (físico)")
        ax.set_ylabel(f"score no {cfg['novo']}")
        ax.set_title(f"{dict(PROTOS)[p]}\n{len(g)} pares ataque×feature, {int(fora.sum())} com diferença ≥ 0,3",
                     loc="left", fontsize=8.8, fontweight="bold")     # em duas linhas: numa só, os títulos dos painéis se sobrepõem
        comma(ax)
        comma(ax, "y")
    fig.tight_layout()
    fig.savefig(path)
    plt.close(fig)


def fig_ks(R: dict, cfg: dict, path: Path) -> None:
    plt = setup()
    ps = [p for p, _ in PROTOS if p in R]
    fig, axes = plt.subplots(1, len(ps), figsize=(4.6 * len(ps), 0.36 * max(len(R[p]["distribuicoes"]) for p in ps) + 1.5),
                             squeeze=False)
    for ax, p in zip(axes[0], ps):
        d = R[p]["distribuicoes"]
        y = np.arange(len(d))[::-1]
        for yi, r in zip(y, d):
            if r["ks_piso_mediana"] is not None:
                ax.plot([r["ks_piso_p25"], r["ks_piso_p75"]], [yi - 0.16, yi - 0.16], color=FLOOR, linewidth=2.2, solid_capstyle="round")
                ax.scatter([r["ks_piso_mediana"]], [yi - 0.16], marker="|", s=90, color=FLOOR, linewidths=1.6, zorder=3)
            ax.plot([r["ks_p25"], r["ks_p75"]], [yi + 0.12, yi + 0.12], color=C_NEW, linewidth=2.2, solid_capstyle="round")
            ax.scatter([r["ks_mediana"]], [yi + 0.12], marker="D", s=30, color=C_NEW, edgecolors="white", linewidths=0.5, zorder=4)
        ax.set_yticks(y, [curto(r["classe"]) for r in d])
        ax.set_xlim(-0.02, 1.02)
        ax.grid(axis="x", color=GRID, linewidth=0.6)
        ax.set_axisbelow(True)
        ax.spines["left"].set_visible(False)
        ax.tick_params(axis="y", length=0)
        ax.set_xlabel("KS de cada feature (0 = iguais, 1 = disjuntas)")
        ax.set_title(dict(PROTOS)[p], loc="left", fontsize=9.5, fontweight="bold")
        comma(ax)
    from matplotlib.lines import Line2D
    fig.legend([Line2D([0], [0], color=C_NEW, marker="D", markersize=5, linewidth=2.2),
                Line2D([0], [0], color=FLOOR, marker="|", markersize=8, linewidth=2.2)],
               [f"{cfg['ref']} × {cfg['novo']} (mediana e faixa central das features)", f"piso: {cfg['piso_nome']}"],
               loc="upper center", ncol=2, bbox_to_anchor=(0.5, 1.04), fontsize=8)
    fig.tight_layout()
    fig.savefig(path)
    plt.close(fig)


def fig_janelas(R: dict, cfg: dict, jan: pd.DataFrame, path: Path) -> None:
    plt = setup()
    ps = [p for p, _ in PROTOS if p in R and not jan[jan.protocolo == p].empty]
    if not ps:
        return
    col = "razao_pacotes" if jan.razao_pacotes.notna().any() else "razao_fluxos"
    fig, axes = plt.subplots(1, len(ps), figsize=(4.6 * len(ps), 0.36 * max(jan[jan.protocolo == p].classe.nunique() for p in ps) + 1.5),
                             squeeze=False)
    rng = np.random.default_rng(SEED)
    for ax, p in zip(axes[0], ps):
        j = jan[jan.protocolo == p]
        cls = [c for c in R[p]["ataques"] if c in set(j.classe)]
        y = np.arange(len(cls))[::-1]
        ax.axvline(1.0, color=FLOOR, linewidth=0.9, zorder=1)
        for yi, c in zip(y, cls):
            v = j[j.classe == c][col].dropna().to_numpy()
            v = np.clip(v, 0.2, 5.0)
            ax.scatter(v, yi + rng.uniform(-0.16, 0.16, len(v)), s=11, color=C_NEW, alpha=0.55, linewidths=0, zorder=2)
            if len(v):
                ax.scatter([np.median(v)], [yi], marker="|", s=170, color=INK, linewidths=1.5, zorder=3)
        ax.set_xscale("log")
        ax.set_xticks([0.25, 0.5, 1, 2, 4], ["0,25", "0,5", "1", "2", "4"])
        ax.minorticks_off()
        ax.set_xlim(0.2, 5.0)
        ax.set_yticks(y, [curto(c) for c in cls])
        ax.grid(axis="x", color=GRID, linewidth=0.6)
        ax.set_axisbelow(True)
        ax.spines["left"].set_visible(False)
        ax.tick_params(axis="y", length=0)
        ax.set_xlabel(("Pacotes" if col == "razao_pacotes" else "Fluxos") + " por janela: emulado ÷ físico")
        ax.set_title(dict(PROTOS)[p], loc="left", fontsize=9.5, fontweight="bold")
    fig.tight_layout()
    fig.savefig(path)
    plt.close(fig)


def fig_shap(sh: dict, cfg: dict, p: str, path: Path) -> None:
    plt = setup()
    classes, feats, ma, mb = sh["classes"], sh["feats"], sh["ma"], sh["mb"]
    ncol = 3 if len(classes) > 4 else 2
    nrow = int(np.ceil(len(classes) / ncol))
    fig, axes = plt.subplots(nrow, ncol, figsize=(3.7 * ncol, 1.75 * nrow + 0.5), squeeze=False)
    for k, ax in enumerate(axes.ravel()):
        if k >= len(classes):
            ax.axis("off")
            continue
        top = np.argsort(-ma[:, k])[:5]
        y = np.arange(len(top))[::-1]
        ax.barh(y + 0.19, ma[top, k], height=0.36, color=C_NEW, label=f"modelo do {cfg['ref']} (físico)")
        ax.barh(y - 0.19, mb[top, k], height=0.36, color=C_WARN, label=f"modelo do {cfg['novo']}")
        ax.set_yticks(y, [feats[j].replace("bidirectional", "bidir") for j in top], fontsize=7.2)
        ax.tick_params(axis="y", length=0)
        ax.spines["left"].set_visible(False)
        ax.grid(axis="x", color=GRID, linewidth=0.6)
        ax.set_axisbelow(True)
        ax.set_title(curto(classes[k]), loc="left", fontsize=8.8, fontweight="bold")
        comma(ax)
    h, l = axes[0][0].get_legend_handles_labels()
    fig.legend(h, l, loc="upper center", ncol=2, bbox_to_anchor=(0.5, 1.03), fontsize=8)
    fig.suptitle(f"{dict(PROTOS)[p]}: |SHAP| médio das 5 features que o modelo do físico mais usa em cada classe",
                 x=0.01, y=1.06, ha="left", fontsize=9.5, fontweight="bold")
    fig.tight_layout()
    fig.savefig(path)
    plt.close(fig)


# ------------------------------------------------------------------ principal
def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--ref", required=True)
    ap.add_argument("--new", required=True)
    ap.add_argument("--floor", default="", help="outro cenário físico (piso físico×físico)")
    ap.add_argument("--floor-split", action="store_true", help="piso = o físico dividido em janelas pares × ímpares")
    ap.add_argument("--others", nargs="*", default=[])
    ap.add_argument("--prep-tag", default="")
    ap.add_argument("--shap-dir", type=Path, default=None)
    ap.add_argument("--out", type=Path, required=True)
    a = ap.parse_args()
    out = ROOT / a.out
    out.mkdir(parents=True, exist_ok=True)
    shap_dir = (ROOT / a.shap_dir) if a.shap_dir else None
    piso_nome = (f"{a.ref} × {a.floor}" if a.floor else f"{a.ref} janelas pares × ímpares") if (a.floor or a.floor_split) else "—"
    cfg = dict(ref=a.ref, novo=a.new, piso=a.floor or ("pares×ímpares" if a.floor_split else ""), piso_nome=piso_nome,
               outros=a.others, cap=CAP, seed=SEED, gap_ms=GAP_MS, prep_tag=a.prep_tag, ks_tol=KS_TOL, ks_min=KS_MIN)
    R, all_scores, all_agr, all_gaps, all_dist, all_jan, all_shap = {}, [], [], [], [], [], []
    for p, pname in PROTOS:
        ref, new = load(a.prep_tag, a.ref, p), load(a.prep_tag, a.new, p)
        if ref is None or new is None:
            print(f"AVISO: sem preparo de {a.ref} ou {a.new} para {p}", flush=True)
            continue
        feats = [c for c in ref.columns if c not in META]
        classes = sorted(set(ref.Attack_Type.unique()) | set(new.Attack_Type.unique()), key=lambda c: (c != "Benign", c))
        attacks = [c for c in classes if c != "Benign"]
        if a.floor_split:
            w = real_windows(ref)
            fa, fb = ref[w % 2 == 0], ref[w % 2 == 1]
        elif a.floor:
            fa, fb = ref, load(a.prep_tag, a.floor, p)
        else:
            fa = fb = None
        S = {"ref": sample(ref), "novo": sample(new)}
        for o in a.others:
            d = load(a.prep_tag, o, p)
            if d is not None:
                S[o] = sample(d)
        if fb is not None:
            S["pisoA"] = S["ref"] if fa is ref else sample(fa)
            S["pisoB"] = sample(fb)
        SC = {k: scores_of(v, feats, k, p, attacks) for k, v in S.items()}
        for k, s in SC.items():
            if not s.empty:
                all_scores.append(s.assign(cenario={"ref": a.ref, "novo": a.new}.get(k, k)))
        conc = {"novo": agree(SC["ref"], SC["novo"], attacks)}
        for o in a.others:
            if o in SC:
                conc[o] = agree(SC["ref"], SC[o], attacks)
        if "pisoB" in SC:
            conc["piso"] = agree(SC["pisoA"], SC["pisoB"], attacks)
        for k, rows in conc.items():
            all_agr += [dict(protocolo=p, par=k, **r) for r in rows]
        # divergências de score
        g = SC["ref"].merge(SC["novo"], on=["attack", "feature"], suffixes=("_ref", "_novo"))
        g = g.assign(protocolo=p, ataque=g.attack, familia=g.family_ref, gap=g.score_novo - g.score_ref)
        g = g[["protocolo", "ataque", "feature", "familia", "score_ref", "score_novo", "gap",
               "median_attack_ref", "median_attack_novo", "median_benign_ref", "median_benign_novo"]]
        if "pisoB" in SC:
            gp = SC["pisoA"].merge(SC["pisoB"], on=["attack", "feature"], suffixes=("_a", "_b"))
            gp = gp.assign(ataque=gp.attack, gap_piso=gp.score_b - gp.score_a)[["ataque", "feature", "gap_piso"]]
            g = g.merge(gp, on=["ataque", "feature"], how="left")
        all_gaps.append(g)
        # distribuições
        d = dist(S["ref"], S["novo"], feats, classes)
        if "pisoB" in S:
            dp = dist(S["pisoA"], S["pisoB"], feats, classes)[["classe", "feature", "ks"]].rename(columns={"ks": "ks_piso"})
            d = d.merge(dp, on=["classe", "feature"], how="left")
        else:
            d["ks_piso"] = np.nan
        d["dentro_do_piso"] = (d.ks <= KS_MIN) | (d.ks <= d.ks_piso.fillna(0) + KS_TOL)
        all_dist.append(d.assign(protocolo=p))
        dres = []
        q = lambda s, k: None if s.dropna().empty else round(float(np.percentile(s.dropna(), k)), 3)
        for c in classes:
            x = d[d.classe == c]
            if x.empty:
                continue
            pior = x.sort_values("ks", ascending=False).head(3)
            dres.append(dict(classe=c, features=int(len(x)), n_ref=int(x.n_a.max()), n_novo=int(x.n_b.max()),
                             ks_mediana=q(x.ks, 50), ks_p25=q(x.ks, 25), ks_p75=q(x.ks, 75), ks_max=q(x.ks, 100),
                             ks_piso_mediana=q(x.ks_piso, 50), ks_piso_p25=q(x.ks_piso, 25), ks_piso_p75=q(x.ks_piso, 75),
                             dentro=int(x.dentro_do_piso.sum()), fora=int((~x.dentro_do_piso).sum()),
                             piores=[dict(feature=r.feature, ks=round(r.ks, 3), ks_piso=None if pd.isna(r.ks_piso) else round(r.ks_piso, 3),
                                          med_ref=r.med_a, med_novo=r.med_b) for r in pior.itertuples()],
                             destaque=[dict(feature=f, nome=n, med_ref=float(r.med_a), med_novo=float(r.med_b), ks=round(float(r.ks), 3),
                                            ks_piso=None if pd.isna(r.ks_piso) else round(float(r.ks_piso), 3),
                                            dentro=bool(r.dentro_do_piso))
                                       for f, n in DESTAQUE for r in x[x.feature == f].itertuples()]))
        # janelas
        jan, jres = win_table(ref, new, attacks)
        if not jan.empty:
            all_jan.append(jan.assign(protocolo=p))
        # SHAP
        srows, sh = shap_top(shap_dir, p, a.ref, a.new)
        all_shap += [dict(protocolo=p, **r) for r in srows]
        if sh:
            fig_shap(sh, cfg, p, out / f"fig-shap-top5-{p}.png")
        top_gaps = g[g.ataque != "ALL_ATTACKS"].assign(ab=lambda t: t.gap.abs()).sort_values("ab", ascending=False).head(15)
        R[p] = dict(classes=classes, ataques=attacks, features=len(feats),
                    fluxos={"ref": ref.Attack_Type.value_counts().to_dict(), "novo": new.Attack_Type.value_counts().to_dict()},
                    concordancia=conc, distribuicoes=dres, janelas=jres,
                    divergencias=json.loads(top_gaps.drop(columns="ab").round(4).to_json(orient="records")),
                    pares_fora=int((g[g.ataque != "ALL_ATTACKS"].gap.abs() >= 0.3).sum()),
                    pares=int(len(g[g.ataque != "ALL_ATTACKS"])),
                    shap=[dict(r, shap_ref=round(r["shap_ref"], 5), shap_novo=round(r["shap_novo"], 5)) for r in srows])
        print(f"{pname}: {len(classes)} classes, {len(feats)} features, ρ(todos)={[r['spearman'] for r in conc['novo'] if r['ataque'] == 'ALL_ATTACKS']}", flush=True)
    if not R:
        raise SystemExit("nenhum protocolo com preparo")
    pd.concat(all_scores).to_csv(out / "scores.csv", index=False)
    pd.DataFrame(all_agr).to_csv(out / "rank_agreement.csv", index=False)
    gaps = pd.concat(all_gaps)
    gaps.round(4).to_csv(out / "score_gaps.csv", index=False)
    pd.concat(all_dist).round(5).to_csv(out / "distribuicoes.csv", index=False)
    jan = pd.concat(all_jan) if all_jan else pd.DataFrame(columns=["protocolo", "classe", "razao_pacotes", "razao_fluxos"])
    jan.round(4).to_csv(out / "janelas.csv", index=False)
    if all_shap:
        pd.DataFrame(all_shap).to_csv(out / "shap_top5.csv", index=False)
    (out / "resumo.json").write_text(json.dumps(dict(config=cfg, protocolos=R), ensure_ascii=False, indent=1, default=float),
                                     encoding="utf-8")
    fig_ranking(R, cfg, out / "fig-ranking.png")
    fig_score(R, cfg, gaps, out / "fig-score-por-feature.png")
    fig_ks(R, cfg, out / "fig-ks-por-classe.png")
    fig_janelas(R, cfg, jan, out / "fig-razao-janelas.png")
    print(f"FEATURE_REPORT_FIM {out}", flush=True)


if __name__ == "__main__":
    main()
