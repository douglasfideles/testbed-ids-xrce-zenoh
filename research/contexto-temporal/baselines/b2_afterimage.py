"""B2: estatísticas amortecidas do Kitsune/AfterImage (Mirsky et al., NDSS 2018), adaptadas de pacote para fluxo.

Fluxos (não pacotes) entram em ordem de término. Por origem, por canal origem→destino e por socket
origem→destino:porta, com λ ∈ {5, 3, 1, 0,1, 0,01}: peso, média e desvio dos bytes do fluxo e média e desvio
do intervalo entre fins de fluxo (o "jitter" do AfterImage). 3 chaves × 5 λ × 5 = 75 features.
"""
import pandas as pd

from ctxlib import damped_stats

USE_BASE = True


def features(ctx: pd.DataFrame) -> pd.DataFrame:
    x = ctx["bidirectional_bytes"].to_numpy()
    keys = [["src_ip"], ["src_ip", "dst_ip"], ["src_ip", "dst_ip", "dst_port"]]
    return pd.concat([damped_stats(ctx, k, x) for k in keys], axis=1)
