"""B1: features de tráfego por janela de tempo no estilo KDD'99 (count, srv_count, médias), adaptadas a fluxos.

Para cada fluxo, nas janelas de 2 s e 60 s que terminam no fim dele: quantos fluxos da mesma origem, do mesmo
destino, do mesmo par origem→destino e do mesmo serviço (destino + porta) terminaram, e a média de bytes e de
pacotes desses fluxos. Mais a fração de fluxos da mesma origem que foram ao mesmo serviço (srv_rate).
"""
import numpy as np
import pandas as pd

from ctxlib import window_agg

USE_BASE = True
KEYS = [["src_ip"], ["dst_ip"], ["src_ip", "dst_ip"], ["dst_ip", "dst_port"]]


def features(ctx: pd.DataFrame) -> pd.DataFrame:
    vals = {"bytes": ctx["bidirectional_bytes"].to_numpy(), "pkts": ctx["bidirectional_packets"].to_numpy()}
    parts = [window_agg(ctx, k, w, vals) for w in (2_000, 60_000) for k in KEYS]
    f = pd.concat(parts, axis=1)
    for w in ("2s", "60s"):
        srv = window_agg(ctx, ["src_ip", "dst_ip", "dst_port"], int(w[:-1]) * 1000, {})
        f[f"srv_rate_{w}"] = srv.iloc[:, 0].to_numpy() / np.maximum(f[f"n_src_ip_{w}"].to_numpy(), 1)
    return f
