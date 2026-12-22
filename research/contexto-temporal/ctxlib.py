"""Primitivas causais de contexto temporal, para as linhas de base e para as ideias dos agentes.

Convenção de causalidade (a mesma que o harness confere): a decisão sobre o fluxo i sai quando ele termina,
em t_end[i]. Só entram fluxos com t_end <= t_end[i] (empates inclusive). A ordem de processamento é
(t_end, posição original), estável, para que cortar a tabela em t_end <= T não mude nada nas linhas que sobram.
"""
from __future__ import annotations

import numpy as np
import pandas as pd
from numba import njit


def group_codes(ctx: pd.DataFrame, cols: list[str]) -> np.ndarray:
    """Código inteiro da chave (ex.: ["src_ip", "dst_ip"]). Só para agrupar; nunca devolver como feature.
    A coluna `rede` entra sempre na chave: o contexto não atravessa redes (fatias do emulado)."""
    cols = list(cols) + ([] if "rede" in cols or "rede" not in ctx.columns else ["rede"])
    return ctx.groupby(cols, sort=False).ngroup().to_numpy().astype(np.int64)


def end_order(ctx: pd.DataFrame) -> np.ndarray:
    return np.lexsort((np.arange(len(ctx)), ctx["t_end"].to_numpy()))


def window_agg(ctx: pd.DataFrame, cols: list[str], window_ms: int, values: dict[str, np.ndarray]) -> pd.DataFrame:
    """Para cada fluxo: nº de fluxos da mesma chave que terminaram em (t_end - window_ms, t_end] e a média de
    cada vetor em `values` sobre eles. Estilo das features de tráfego por tempo do KDD'99."""
    g = group_codes(ctx, cols)
    t = ctx["t_end"].to_numpy().astype(np.int64)
    order = np.lexsort((np.arange(len(t)), t, g))
    gs, ts = g[order], t[order]
    bounds = np.flatnonzero(np.diff(gs)) + 1
    starts = np.r_[0, bounds]
    ends = np.r_[bounds, len(gs)]
    cnt = np.empty(len(t), dtype=np.float64)
    sums = {k: np.empty(len(t)) for k in values}
    cums = {k: np.r_[0.0, np.cumsum(v[order].astype(np.float64))] for k, v in values.items()}
    for a, b in zip(starts, ends):
        tt = ts[a:b]
        left = np.searchsorted(tt, tt - window_ms, side="right") + a
        right = np.searchsorted(tt, tt, side="right") + a
        cnt[a:b] = right - left
        for k in values:
            sums[k][a:b] = cums[k][right] - cums[k][left]
    out = {}
    tag = "_".join(cols) + f"_{window_ms // 1000}s"
    inv = np.empty_like(order)
    inv[order] = np.arange(len(order))
    out[f"n_{tag}"] = cnt[inv]
    for k in values:
        out[f"media_{k}_{tag}"] = (sums[k] / np.maximum(cnt, 1))[inv]
    return pd.DataFrame(out)


@njit(cache=True)
def _damped(g, t_s, x, lam, n_groups):
    n = len(g)
    w = np.zeros(n_groups)
    ls = np.zeros(n_groups)
    ss = np.zeros(n_groups)
    last = np.full(n_groups, np.nan)
    jw = np.zeros(n_groups)
    jls = np.zeros(n_groups)
    jss = np.zeros(n_groups)
    out = np.empty((n, 5))
    for i in range(n):
        k = g[i]
        if not np.isnan(last[k]):
            dt = t_s[i] - last[k]
            d = 2.0 ** (-lam * dt)
            w[k] *= d
            ls[k] *= d
            ss[k] *= d
            jw[k] *= d
            jls[k] *= d
            jss[k] *= d
            jw[k] += 1.0
            jls[k] += dt
            jss[k] += dt * dt
        last[k] = t_s[i]
        w[k] += 1.0
        ls[k] += x[i]
        ss[k] += x[i] * x[i]
        mu = ls[k] / w[k]
        out[i, 0] = w[k]
        out[i, 1] = mu
        out[i, 2] = np.sqrt(max(ss[k] / w[k] - mu * mu, 0.0))
        if jw[k] > 0:
            jm = jls[k] / jw[k]
            out[i, 3] = jm
            out[i, 4] = np.sqrt(max(jss[k] / jw[k] - jm * jm, 0.0))
        else:
            out[i, 3] = np.nan
            out[i, 4] = np.nan
    return out


def damped_stats(ctx: pd.DataFrame, cols: list[str], x: np.ndarray, lambdas=(5, 3, 1, 0.1, 0.01),
                 name: str = "bytes") -> pd.DataFrame:
    """Estatísticas amortecidas incrementais (AfterImage do Kitsune, adaptado de pacote para fluxo):
    peso, média e desvio de x, e média/desvio do intervalo entre fins de fluxo, com decaimento 2^(-λ·Δt[s])."""
    g = group_codes(ctx, cols)
    order = end_order(ctx)
    t_s = ctx["t_end"].to_numpy().astype(np.float64)[order] / 1000.0
    inv = np.empty_like(order)
    inv[order] = np.arange(len(order))
    tag = "_".join(cols)
    out = {}
    for lam in lambdas:
        r = _damped(g[order], t_s, x.astype(np.float64)[order], float(lam), int(g.max()) + 1)[inv]
        for j, s in enumerate(["peso", f"media_{name}", f"desvio_{name}", "media_intervalo", "desvio_intervalo"]):
            out[f"ai_{tag}_l{lam}_{s}"] = r[:, j]
    return pd.DataFrame(out)


def binding_stats(ctx: pd.DataFrame, ip_col: str = "src_ip", mac_col: str = "src_mac") -> pd.DataFrame:
    """Vínculo IP-MAC ao longo do tempo (a ideia do arpwatch), por rede, em ordem de término dos fluxos:
    quantos MACs distintos o IP já usou, se o MAC deste fluxo difere do primeiro visto para o IP e a fração dos
    fluxos do IP (até aqui, este incluído) que usaram este mesmo MAC."""
    order = end_order(ctx)
    g_ip = group_codes(ctx, [ip_col])[order]
    g_pair = group_codes(ctx, [ip_col, mac_col])[order]
    d = pd.DataFrame({"ip": g_ip, "pair": g_pair})
    n_ip = d.groupby("ip").cumcount().to_numpy() + 1
    k_pair = d.groupby("pair").cumcount().to_numpy()
    novo = (k_pair == 0).astype(np.int64)
    distintos = pd.Series(novo).groupby(d["ip"]).cumsum().to_numpy()
    primeiro = d.groupby("ip")["pair"].transform("first").to_numpy()
    inv = np.empty_like(order)
    inv[order] = np.arange(len(order))
    tag = f"{ip_col}_{mac_col}"
    return pd.DataFrame({
        f"vinc_{tag}_macs_distintos": distintos[inv].astype(np.float64),
        f"vinc_{tag}_difere_do_primeiro": (g_pair != primeiro)[inv].astype(np.float64),
        f"vinc_{tag}_fracao_deste_mac": ((k_pair + 1) / n_ip)[inv],
    })
