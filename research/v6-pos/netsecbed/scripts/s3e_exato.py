"""Conferência do s3: igualdade EXATA (float32, sem arredondar) do vetor V60/V70 por classe e split, e o 1-NN com empate. Leve."""
import json

import numpy as np
import pandas as pd

from nsb_lib import OUT, T, load, log

cols = T.feature_sets("xrce")["A"]
rep = {}
for sc in ("D1-proto", "NetSecBed-wifi-v6f"):
    d = load(sc, "xrce")
    X = d[cols].to_numpy(np.float32)
    for nome, cond in (("V60", (d.bidirectional_packets == 1) & (d.bidirectional_bytes == 60) & (d.dst2src_packets == 0)),
                       ("V70", (d.bidirectional_packets == 1) & (d.bidirectional_bytes == 70))):
        if not cond.any():
            continue
        v = X[np.flatnonzero(cond.to_numpy())[0]]
        eq = (X == v).all(axis=1)
        rep[f"{sc}|{nome}"] = dict(vetor=dict(zip(cols, map(float, v))),
                                   exatos=d[eq].groupby(["Attack_Type", "split"]).size().rename("n").reset_index().to_dict("records"),
                                   criterio_simples=d[cond].groupby(["Attack_Type", "split"]).size().rename("n").reset_index().to_dict("records"))
        log(sc, nome, rep[f"{sc}|{nome}"]["exatos"])
(OUT / "s3e_exato.json").write_text(json.dumps(rep, ensure_ascii=False, indent=1))
log("S3E_FIM")
