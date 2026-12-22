"""P1/H1b e P5 (base): como as metades par/ímpar foram montadas e o transporte por classe. Só leitura."""
import json

import numpy as np
import pandas as pd

from nsb_lib import DSROOT, OUT, load, log

TS = "bidirectional_first_seen_ms"
COLS = ["Attack_Type", TS, "bidirectional_last_seen_ms", "bidirectional_duration_ms", "bidirectional_packets",
        "bidirectional_bytes", "protocol", "src_ip", "dst_ip", "src_port", "dst_port",
        "bidirectional_syn_packets", "bidirectional_ack_packets", "bidirectional_fin_packets", "bidirectional_rst_packets",
        "bidirectional_psh_packets"]


def janelas60(df):
    """Cópia exata da regra de /root/analise/wifi_prep_cenarios.py (intervalo de 60 s)."""
    ts = df[TS].to_numpy(dtype=np.int64)
    cls = df["Attack_Type"].astype(str).to_numpy()
    w = np.zeros(len(df), dtype=np.int64)
    b = cls == "Benign"
    if b.any():
        w[b] = (ts[b] - ts[b].min()) // 600_000
    for c in sorted(set(cls) - {"Benign"}):
        idx = np.flatnonzero(cls == c)
        o = idx[np.argsort(ts[idx], kind="mergesort")]
        g = np.zeros(len(o), dtype=np.int64)
        g[1:] = (np.diff(ts[o]) > 60_000).astype(np.int64)
        w[o] = np.cumsum(g)
    return w, cls


res = {}
for proto in ("zenoh", "xrce"):
    csv = pd.read_csv(DSROOT / "D1-proto" / f"dataset-{proto}.csv", usecols=COLS, low_memory=False)
    pq = load("D1-proto", proto)
    assert len(csv) == len(pq)
    assert (csv.Attack_Type.astype(str).to_numpy() == pq.Attack_Type.astype(str).to_numpy()).all()
    assert np.allclose(csv.bidirectional_packets.to_numpy(), pq.bidirectional_packets.to_numpy())
    csv["janela150"] = pq.janela.astype(str).to_numpy()
    w60, cls = janelas60(csv)
    nwin = pd.Series(w60).groupby(cls).nunique()
    fora = sorted(nwin[nwin < 4].index)
    keep = ~np.isin(cls, fora)
    csv["metade"] = np.where(~keep, "fora", np.where(w60 % 2 == 0, "par", "impar"))
    # confere com os CSV das metades
    conf = {}
    for h in ("par", "impar"):
        n_arq = pd.read_csv(DSROOT / f"D1-proto-{h}" / f"dataset-{proto}.csv", usecols=["Attack_Type"]).Attack_Type.value_counts().to_dict()
        n_rec = csv.loc[csv.metade == h, "Attack_Type"].value_counts().to_dict()
        conf[h] = dict(igual=n_arq == n_rec, arquivo=n_arq)
        assert n_arq == n_rec, (proto, h, n_arq, n_rec)
    out = dict(classes_fora=fora, conferencia_contagens=conf, por_classe={})
    for c, g in csv.groupby("Attack_Type"):
        if c in fora:
            continue
        per = g.groupby("janela150").metade.agg(lambda s: tuple(sorted(set(s))))
        both = int(sum(1 for v in per if v == ("impar", "par")))
        prof = {}
        for h in ("par", "impar"):
            gh = g[g.metade == h]
            prof[h] = dict(fluxos=len(gh), pacotes_med=float(gh.bidirectional_packets.median()),
                           duracao_ms_med=float(gh.bidirectional_duration_ms.median()),
                           bytes_med=float(gh.bidirectional_bytes.median()),
                           desloc_s_med=float(((gh[TS] - g.groupby("janela150")[TS].transform("min").loc[gh.index]) / 1000).median()))
        out["por_classe"][c] = dict(janelas150=int(per.size), janelas150_nas_duas=both,
                                    janelas150_so_par=int(sum(1 for v in per if v == ("par",))),
                                    janelas150_so_impar=int(sum(1 for v in per if v == ("impar",))), perfil=prof)
    # transporte por classe (P5) nos dois cenários
    tr = {}
    for scen in ("D1-proto", "NetSecBed-wifi-v6f"):
        d = csv if scen == "D1-proto" else pd.read_csv(DSROOT / scen / f"dataset-{proto}.csv", usecols=COLS, low_memory=False)
        flags = d[["bidirectional_syn_packets", "bidirectional_ack_packets", "bidirectional_fin_packets",
                   "bidirectional_rst_packets", "bidirectional_psh_packets"]].sum(axis=1)
        tr[scen] = {c: dict(protocolo={int(k): int(v) for k, v in g.protocol.value_counts().items()},
                            com_flag_tcp=int((flags.loc[g.index] > 0).sum()), fluxos=len(g),
                            dst_port_top={int(k): int(v) for k, v in g.dst_port.value_counts().head(3).items()})
                    for c, g in d.groupby("Attack_Type")}
        regra = (flags > 0).to_numpy()
        isb = (d.Attack_Type == "Benign").to_numpy()
        tr[scen]["_regra_flagTCP_igual_Benign"] = dict(benign_acertos=int((regra & isb).sum()), benign=int(isb.sum()),
                                                       ataque_com_flag=int((regra & ~isb).sum()), ataque=int((~isb).sum()))
    out["transporte"] = tr
    res[proto] = out
    log(proto, json.dumps({c: (v["janelas150"], v["janelas150_nas_duas"]) for c, v in out["por_classe"].items()}))
(OUT / "s0_estrutura.json").write_text(json.dumps(res, ensure_ascii=False, indent=1, default=int))
log("S0_FIM")
