"""P3, volta 2: contagem exata dos vetores que caem fora do UdpDos, por classe e split, nos dois cenários, e quem os envia.
Leve (só leitura e contagem)."""
import json

import numpy as np
import pandas as pd

from nsb_lib import DSROOT, OUT, T, load, log

proto = "xrce"
cols = T.feature_sets(proto)["A"]
P, E = "D1-proto", "NetSecBed-wifi-v6f"


def h(df):
    return pd.util.hash_pandas_object(df[cols].round(4), index=False).to_numpy()


vec = {}
for te in (P, E):
    e = pd.read_parquet(OUT / f"s3_udpdos_errados_{te}.parquet")
    pc = [c for c in e.columns if c.startswith("pred_")]
    # só os vetores dos erros dos modelos do §19 da 1ª semente que são comuns a todos (exclui os 5049 só do RF emulado)
    e = e[(e[pc] != "XRCE-UdpDos").sum(axis=1) >= 2]
    e["h"] = h(e)
    for hv, g in e.groupby("h"):
        vec[str(hv)] = dict(exemplo={c: float(g.iloc[0][c]) for c in ["bidirectional_packets", "bidirectional_bytes",
                                                                       "bidirectional_duration_ms", "src2dst_packets",
                                                                       "dst2src_packets"]},
                            src_dst=f"{g.iloc[0].src_ip}->{g.iloc[0].dst_ip}:{int(g.iloc[0].dst_port)}")
rep = dict(vetores=vec, contagem={})
META = ["src_ip", "dst_ip", "dst_port", "bidirectional_first_seen_ms", "Attack_Type"]
for sc in (P, E):
    d = load(sc, proto).reset_index(drop=True)
    r = pd.read_csv(DSROOT / sc / f"dataset-{proto}.csv", usecols=META, low_memory=False)
    assert len(r) == len(d) and (r.Attack_Type.astype(str).to_numpy() == d.Attack_Type.astype(str).to_numpy()).all()
    d["h"] = h(d).astype(str)
    d["par_ip"] = (r.src_ip.astype(str) + "->" + r.dst_ip.astype(str) + ":" + r.dst_port.astype(str)).to_numpy()
    d["t"] = r.bidirectional_first_seen_ms.to_numpy()
    out = {}
    for hv in vec:
        g = d[d.h == hv]
        out[hv] = dict(total=len(g), por_classe_split=g.groupby(["Attack_Type", "split"]).size().rename("n").reset_index().to_dict("records"),
                       por_classe_origem=g.groupby(["Attack_Type", "par_ip"]).size().rename("n").reset_index().to_dict("records"))
        # intervalo entre fluxos consecutivos do vetor dentro de cada janela
        gg = g.sort_values("t")
        dt = gg.groupby("janela").t.diff().dropna() / 1000
        out[hv]["intervalo_s"] = dt.describe().round(3).to_dict() if len(dt) else {}
    # todos os fluxos agente -> atacante na porta 7400, por classe
    m7400 = r.dst_port == 7400
    out["porta7400_por_classe_origem"] = (r[m7400].assign(o=r.src_ip.astype(str) + "->" + r.dst_ip.astype(str))
                                          .groupby(["Attack_Type", "o"]).size().rename("n").reset_index().to_dict("records"))
    rep["contagem"][sc] = out
    log(sc, {k[:8]: v["total"] for k, v in out.items() if k in vec})
(OUT / "s3b_vetores.json").write_text(json.dumps(rep, ensure_ascii=False, indent=1, default=str))
log("S3B_FIM")
