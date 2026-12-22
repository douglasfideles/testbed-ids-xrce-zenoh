"""B3: B1 (contagens por janela de tempo, estilo KDD'99) + vínculo IP-MAC ao longo do tempo (estilo arpwatch).

É a pilha clássica completa: taxa por origem/destino/serviço para os ataques de volume e mudança de MAC de um
IP para o desvio por ARP spoofing. O rótulo MitM do dataset é definido justamente por "IP da vítima com o MAC
do atacante" (processing/relabel_mitm.py), então o vínculo resolve o MitM quase por construção.
"""
import pandas as pd

from ctxlib import binding_stats, window_agg
import numpy as np

USE_BASE = True
KEYS = [["src_ip"], ["dst_ip"], ["src_ip", "dst_ip"], ["dst_ip", "dst_port"]]


def features(ctx: pd.DataFrame) -> pd.DataFrame:
    vals = {"bytes": ctx["bidirectional_bytes"].to_numpy(), "pkts": ctx["bidirectional_packets"].to_numpy()}
    parts = [window_agg(ctx, k, w, vals) for w in (2_000, 60_000) for k in KEYS]
    f = pd.concat(parts, axis=1)
    for w in ("2s", "60s"):
        srv = window_agg(ctx, ["src_ip", "dst_ip", "dst_port"], int(w[:-1]) * 1000, {})
        f[f"srv_rate_{w}"] = srv.iloc[:, 0].to_numpy() / np.maximum(f[f"n_src_ip_{w}"].to_numpy(), 1)
    return pd.concat([f, binding_stats(ctx, "src_ip", "src_mac"), binding_stats(ctx, "dst_ip", "dst_mac")], axis=1)
