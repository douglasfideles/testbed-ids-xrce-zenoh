"""Taxa multiescala CHAVEADA SÓ PELA ORIGEM — variante de ds_taxa_multiescala_sem_volume (11/12/2026).

Por que existe. O controle (v) do benign_episodio_perm reprovou TODOS os módulos (b1_kdd, b3_kdd_vinculo,
ds_cadencia_ultimos_k e o próprio ds_taxa_multiescala_sem_volume) no teste de corte na fronteira do episódio:
cortar a tabela de contexto no instante em que o episódio começa muda as features em mais de 1 %. A quebra por
coluna mostra uma causa única e sempre a mesma:

    D1      DoS-Heavy  outras_origens_mesmo_destino_60s  0,3177
    D1      DoS-Light  outras_origens_mesmo_destino_60s  0,1514
    D1      Scan       outras_origens_mesmo_destino_60s  0,2429 ; n_dst_ip_60s 0,0730
    D2-wifi DoS-Heavy  outras_origens_mesmo_destino_60s  0,3609
    D2-wifi Scan       outras_origens_mesmo_destino_60s  0,2046 ; n_dst_ip_60s 0,0638

São as features chaveadas pelo DESTINO. O destino de todo ataque é o broker, que também recebe o tráfego benigno
dos nós; numa janela de 60 s que cruza o início do episódio, elas contam o que aconteceu ANTES do ataque. Isso é
contexto do cronograma, não do ataque — exatamente o atalho que a trilha dos-scan foi investigar. As chaveadas
pela origem não têm o problema: a contaminação medida por src_ip (2 s e 60 s) é 0,0000 em todas as classes e nos
dois cenários.

O que muda em relação à ds_taxa_multiescala_sem_volume: saem n_dst_ip_*, n_dst_ip_dst_port_* e
outras_origens_mesmo_destino_*. Fica tudo que é contado a partir da ORIGEM (quem manda): a taxa de fluxos da
origem em 4 escalas, a taxa da origem para um serviço, a fração de serviço (srv_rate) e a razão de rajada. O
vínculo IP--MAC fica dos dois lados: não é contagem em janela (o controle (v) reprova igual sem ele, "sem_vinc").

A hipótese que isto testa é a mesma, mais limpa: se DoS-Heavy, DoS-Light e Scan se separam pela TAXA DE QUEM
ATACA, basta olhar para a origem. Se a separação sumir aqui, ela dependia do contexto do alvo, e aí era atalho.

Escolhida sem ver nenhum dado da v6 (requisito B13 do PREREG).
"""
import numpy as np
import pandas as pd

from ctxlib import binding_stats, window_agg

USE_BASE = True
KEYS = [["src_ip"], ["src_ip", "dst_ip", "dst_port"]]      # só origem; o destino saiu
WINDOWS = [(100, "0.1s"), (1_000, "1s"), (10_000, "10s"), (60_000, "60s")]


def _count(ctx: pd.DataFrame, key: list[str], w: int) -> np.ndarray:
    return window_agg(ctx, key, w, {}).iloc[:, 0].to_numpy()


def features(ctx: pd.DataFrame) -> pd.DataFrame:
    f = {}
    for w, lbl in WINDOWS:
        for k in KEYS:
            f[f"n_{'_'.join(k)}_{lbl}"] = _count(ctx, k, w)
        f[f"srv_rate_{lbl}"] = f[f"n_src_ip_dst_ip_dst_port_{lbl}"] / np.maximum(f[f"n_src_ip_{lbl}"], 1)
    f["rajada_src_ip_1s_10s"] = np.log((f["n_src_ip_1s"] + 1.0) / (f["n_src_ip_10s"] / 10.0 + 1.0))
    out = pd.DataFrame(f)
    return pd.concat([out, binding_stats(ctx, "src_ip", "src_mac"), binding_stats(ctx, "dst_ip", "dst_mac")], axis=1)
