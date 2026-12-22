#!/usr/bin/env python3
"""Diagnóstico da ideia ds_cadencia_ultimos_k (XRCE-DDS, campanha clássica, D1 e D2-wifi). Não treina nada.

Responde, com números pequenos (JSON na saída padrão):
  faixas      p10/p50/p90 de taxa_k_src_ip por classe e ambiente; razão emu/fís das medianas (risco e)
  relogio     fração de span_2 = 0 (dois fluxos da mesma origem terminando no mesmo ms) por classe e ambiente (f)
  janelas     nº de janelas (episódios) por classe e split; fluxos por janela
  rampa       nos DoS de TESTE: quantos fluxos têm n_src_ip_2s <= p99 do Scan (parecem Scan no b1) e quantos têm
              taxa_8 NaN ou <= p99 do Scan (parecem Scan na ideia); posição do fluxo dentro do episódio
  inicio      o 1º fluxo de cada episódio de ataque: taxa_2 (intervalo até o fluxo anterior da mesma origem)
  benigno_em_ataque  fluxos Benign que terminam dentro do intervalo de uma janela de DoS/Scan da mesma rede (b)
  identidade  origens (src_ip) por classe e sobreposição entre DoS-Heavy, DoS-Light e Scan (c)
  por_janela  mediana de taxa_8_src_ip por janela: min/máx entre janelas da mesma classe (a)

Uso (dentro do docker d2/xai, -w research/contexto-temporal):
  python3 /root/ctx/research/contexto-temporal/dos-scan-diag/ds_cadencia_diag.py \
      /root/ctx/research/contexto-temporal/dos-scan-diag/ds_cadencia_ultimos_k.py
"""
from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

import numpy as np
import pandas as pd

HERE = Path.cwd()
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parents[1] / "processing"))
import transfer_xai as tx  # noqa: E402
from harness import ctx_view, load  # noqa: E402
from ctxlib import group_codes, window_agg  # noqa: E402

CLS = ["Benign", "DoS-Heavy", "DoS-Light", "Scan", "MitM"]
ATQ = ["DoS-Heavy", "DoS-Light", "Scan"]


def q(v):
    v = np.asarray(v, dtype=np.float64)
    nan = float(np.isnan(v).mean()) if len(v) else None
    v = v[~np.isnan(v)]
    if not len(v):
        return dict(n=0, nan=nan)
    return dict(n=int(len(v)), nan=round(nan, 4), p01=round(float(np.quantile(v, 0.01)), 3),
                p10=round(float(np.quantile(v, 0.1)), 3), p50=round(float(np.quantile(v, 0.5)), 3),
                p90=round(float(np.quantile(v, 0.9)), 3), p99=round(float(np.quantile(v, 0.99)), 3))


def span2(ctx: pd.DataFrame, cols) -> np.ndarray:
    g = group_codes(ctx, cols)
    t = ctx["t_end"].to_numpy().astype(np.int64)
    n = len(t)
    o = np.lexsort((np.arange(n), t, g))
    gs, ts = g[o], t[o]
    s = np.full(n, np.nan)
    same = np.r_[False, gs[1:] == gs[:-1]]
    s[np.flatnonzero(same)] = (ts[1:] - ts[:-1])[same[1:]]
    inv = np.empty_like(o)
    inv[o] = np.arange(n)
    return s[inv]


def main() -> None:
    idea = Path(sys.argv[1])
    spec = importlib.util.spec_from_file_location("idea", idea)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    out = {}
    for scen in ("D1", "D2-wifi"):
        df = load(scen, "xrce")
        ctx = ctx_view(df, "xrce")
        f = mod.features(ctx)
        y = df["Attack_Type"].astype(str).to_numpy()
        jan = df["janela"].astype(str).to_numpy()
        split = df["split"].to_numpy()
        rede = df["rede"].to_numpy()
        t = df["t_end"].to_numpy().astype(np.int64)
        src = df["src_ip"].to_numpy()
        n2 = window_agg(ctx, ["src_ip"], 2_000, {}).iloc[:, 0].to_numpy()
        s2 = span2(ctx, ["src_ip"])
        r = {}
        r["faixas"] = {c: {k: q(f[f"taxa_{k}_src_ip"].to_numpy()[y == c]) for k in (2, 8, 32, 128)}
                       | {"rajada": q(f["rajada_8_128_src_ip"].to_numpy()[y == c]),
                          "taxa_8_srv": q(f["taxa_8_src_ip_dst_ip_dst_port"].to_numpy()[y == c])}
                       for c in CLS if (y == c).any()}
        r["relogio"] = {c: dict(frac_span2_zero=round(float(np.nanmean(s2[y == c] == 0)), 4),
                                frac_span2_le1=round(float(np.nanmean(s2[y == c] <= 1)), 4),
                                frac_tend_mult_1000=round(float(np.mean(t[y == c] % 1000 == 0)), 4))
                        for c in CLS if (y == c).any()}
        jw = pd.DataFrame(dict(y=y, jan=jan, split=split))
        r["janelas"] = {c: {s: dict(janelas=int(g.jan.nunique()), fluxos=int(len(g)),
                                    fluxos_por_janela_p50=float(g.jan.value_counts().median()))
                            for s, g in jw[jw.y == c].groupby("split")} for c in CLS if (y == c).any()}
        # limiar "parece Scan": p99 do próprio Scan (todas as janelas)
        sc = y == "Scan"
        thr_n2 = float(np.quantile(n2[sc], 0.99))
        t8 = f["taxa_8_src_ip"].to_numpy()
        thr_t8 = float(np.nanquantile(t8[sc], 0.99))
        rampa = dict(limiar_n_src_ip_2s=thr_n2, limiar_taxa_8=round(thr_t8, 3))
        for c in ("DoS-Heavy", "DoS-Light"):
            m = (y == c) & (split == "test")
            # posição do fluxo no episódio (ordem causal dentro da janela)
            d = pd.DataFrame(dict(jan=jan[m], t=t[m], i=np.flatnonzero(m))).sort_values(["jan", "t", "i"])
            pos = np.empty(m.sum(), dtype=np.int64)
            pos_s = d.groupby("jan").cumcount().to_numpy()
            pos[np.searchsorted(np.flatnonzero(m), d.i.to_numpy())] = pos_s
            pb1 = n2[m] <= thr_n2
            pid = np.isnan(t8[m]) | (t8[m] <= thr_t8)
            rampa[c] = dict(n_teste=int(m.sum()), parece_scan_b1=int(pb1.sum()), parece_scan_ideia=int(pid.sum()),
                            parece_scan_b1_pos_lt8=int((pb1 & (pos < 8)).sum()),
                            parece_scan_ideia_pos_lt8=int((pid & (pos < 8)).sum()),
                            pos_dos_parece_scan_b1=q(pos[pb1]), pos_dos_parece_scan_ideia=q(pos[pid]))
        r["rampa"] = rampa
        # 1º fluxo de cada episódio de ataque
        ini = {}
        t2 = f["taxa_2_src_ip"].to_numpy()
        for c in ATQ:
            m = np.flatnonzero(y == c)
            d = pd.DataFrame(dict(jan=jan[m], t=t[m], i=m)).sort_values(["jan", "t", "i"])
            first = d.groupby("jan").i.first().to_numpy()
            ini[c] = dict(episodios=int(len(first)), taxa_2=q(t2[first]), n_src_ip_2s=q(n2[first]),
                          taxa_8=q(t8[first]))
        r["inicio"] = ini
        # Benign dentro de janela de ataque (mesma rede)
        ben = np.flatnonzero(y == "Benign")
        dentro = np.zeros(len(ben), dtype=bool)
        jint = pd.DataFrame(dict(jan=jan, t=t, rede=rede, y=y))[np.isin(y, ATQ)].groupby("jan").agg(
            a=("t", "min"), b=("t", "max"), rede=("rede", "first"))
        for _, w in jint.iterrows():
            dentro |= (rede[ben] == w.rede) & (t[ben] >= w.a) & (t[ben] <= w.b)
        bd = ben[dentro]
        atk_src = set(np.unique(src[np.isin(y, ATQ)]).tolist())
        r["benigno_em_ataque"] = dict(
            n_benign=int(len(ben)), dentro=int(len(bd)), dentro_teste=int((split[bd] == "test").sum()),
            dentro_com_src_do_atacante=int(np.isin(src[bd], list(atk_src)).sum()),
            taxa_8_dentro=q(t8[bd]), taxa_8_fora=q(t8[ben[~dentro]]),
            n_src_ip_2s_dentro=q(n2[bd]))
        r["identidade"] = dict(
            origens_por_classe={c: int(len(np.unique(src[y == c]))) for c in CLS if (y == c).any()},
            origens_comuns_dosH_dosL_scan=int(len(set(np.unique(src[y == "DoS-Heavy"]))
                                                  & set(np.unique(src[y == "DoS-Light"]))
                                                  & set(np.unique(src[y == "Scan"])))),
            benign_com_origem_de_ataque=int(np.isin(src[ben], list(atk_src)).sum()))
        pj = {}
        for c in ATQ:
            m = y == c
            med = pd.Series(t8[m]).groupby(jan[m]).median()
            pj[c] = dict(janelas=int(len(med)), min_mediana=round(float(med.min()), 3),
                         max_mediana=round(float(med.max()), 3), desvio_entre_janelas=round(float(med.std()), 3))
        r["por_janela"] = pj
        out[scen] = r
        del df, ctx, f
    # razão emu/fís das medianas (em fluxos/s: exp da log-taxa)
    rz = {}
    for c in ATQ + ["Benign"]:
        rz[c] = {}
        for k in (2, 8, 32, 128):
            a, b = out["D1"]["faixas"][c][k].get("p50"), out["D2-wifi"]["faixas"][c][k].get("p50")
            rz[c][k] = None if a is None or b is None else round(float(np.exp(b - a)), 3)
    out["razao_emu_fis_mediana_taxa"] = rz
    print(json.dumps(out, ensure_ascii=False, default=str))


if __name__ == "__main__":
    main()
