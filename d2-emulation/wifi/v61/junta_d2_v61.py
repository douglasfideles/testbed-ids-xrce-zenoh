#!/usr/bin/env python3
"""Regra de escolha final do piloto v6.1 (adendo, seção 10): mediana de pacotes de ida dos fluxos
Benign (nó -> broker, TCP 7447) com >= 30 s dentro da inundação, juntando as fatias dadas.
Mesma seleção de fluxos do analisa_piloto_v61.py. Uso: junta_d2_v61.py <nome> <csv> [<csv> ...]"""
import sys, json
import numpy as np, pandas as pd

MC, FIS = "224.0.0.224", 624.0
nome, arquivos = sys.argv[1], sys.argv[2:]
todos, por_fatia = [], []
for f in arquivos:
    d = pd.read_csv(f, low_memory=False)
    d["Attack_Type"] = d["Attack_Type"].astype(str)
    df = d[(d.Attack_Type == "DiscoveryFlood") & (d.protocol == 17) & (d.dst_ip.astype(str) == MC)]
    iv = np.c_[df.bidirectional_first_seen_ms.to_numpy(float), df.bidirectional_last_seen_ms.to_numpy(float)]
    b = d[(d.Attack_Type == "Benign") & (d.protocol == 6) & ((d.dst_port == 7447) | (d.src_port == 7447))].copy()
    t0 = b.bidirectional_first_seen_ms.to_numpy(float)[:, None]; t1 = b.bidirectional_last_seen_ms.to_numpy(float)[:, None]
    b["ov_s"] = np.clip(np.minimum(iv[None, :, 1], t1) - np.maximum(iv[None, :, 0], t0), 0, None).max(axis=1) / 1000
    g = b[b.ov_s >= 30].src2dst_packets
    por_fatia.append(dict(arquivo=f, n=int(len(g)), mediana=float(g.median())))
    todos.append(g)
t = pd.concat(todos, ignore_index=True)
print(json.dumps(dict(nome=nome, n=int(len(t)), mediana_junta=float(t.median()), razao=float(t.median()) / FIS,
                      dist_624=abs(float(t.median()) - FIS), p10=float(t.quantile(.1)), p90=float(t.quantile(.9)),
                      por_fatia=por_fatia), ensure_ascii=False))
