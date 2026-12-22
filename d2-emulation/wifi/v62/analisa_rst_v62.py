#!/usr/bin/env python3
"""v6.2 (ADENDO-v6.1 §27.3): critérios R1–R3 do fim de sessão do nó Zenoh num CSV de fluxos, contra o D1-v6.

Mesmas definições do cal_lwip_rst.py: sessão = (src_ip, src_port) Benign nó -> broker:7447; episódio = sessão com RST
do broker; resíduo = registro com >= 2 RST, <= 60 pacotes e sem FIN.
  R1: FIN do nó em 0 sessões; das sessões que terminam antes da última sessão do nó, >= 0,90 com RST do broker no
      último registro.
  R2: mediana do RST do broker no registro do reset em [12; 22].
  R3: fração de episódios com resíduo dentro do IC binomial de 95 % em torno de p_residuo do D1-v6 para o n
      observado, e >= 80 % dos resíduos com 34 ou 38 pacotes.
Uso: analisa_rst_v62.py --cal <cal-lwip-rst-D1v6.json> --nome X <dataset.csv> [...]
"""
import argparse
import json

import numpy as np
import pandas as pd
from scipy.stats import binom

COLS = ["src_ip", "dst_ip", "src_port", "dst_port", "bidirectional_first_seen_ms", "bidirectional_last_seen_ms",
        "bidirectional_packets", "bidirectional_rst_packets", "dst2src_rst_packets", "src2dst_rst_packets",
        "bidirectional_fin_packets", "src2dst_fin_packets", "dst2src_fin_packets", "Attack_Type"]

def orienta(d):
    """Registros que o exportador abriu com um pacote do broker (src = broker:7447) vêm invertidos: o fluxo é
    partido a cada 120 s e o registro seguinte começa por quem mandou o primeiro pacote. Põe tudo na direção
    nó -> broker:7447 trocando src/dst e src2dst/dst2src."""
    inv = (d.src_port == 7447) & (d.dst_port != 7447)
    d = d.copy()
    pares = [("src_ip", "dst_ip"), ("src_port", "dst_port")] + [
        (c, "dst2src_" + c[8:]) for c in d.columns if c.startswith("src2dst_") and "dst2src_" + c[8:] in d.columns]
    for a, b in pares:
        if a in d.columns and b in d.columns:
            va, vb = d.loc[inv, a].to_numpy(), d.loc[inv, b].to_numpy()
            d.loc[inv, a], d.loc[inv, b] = vb, va
    return d



def mede(csv):
    d = orienta(pd.read_csv(csv, usecols=lambda c: c in COLS))
    b = d[(d.Attack_Type == "Benign") & (d.dst_port == 7447)].sort_values("bidirectional_first_seen_ms")
    b = b.assign(resid=(b.bidirectional_rst_packets >= 2) & (b.bidirectional_packets <= 60)
                 & (b.bidirectional_fin_packets == 0))
    ses = []
    for (ip, pt), s in b.groupby(["src_ip", "src_port"]):
        s = s.sort_values("bidirectional_first_seen_ms")
        nr = s[~s.resid]
        ses.append(dict(ip=ip, ini=s.bidirectional_first_seen_ms.min(), fim=s.bidirectional_last_seen_ms.max(),
                        fin_no=int(s.src2dst_fin_packets.sum() > 0), fin_br=int(s.dst2src_fin_packets.sum() > 0), rst_no=int(s.src2dst_rst_packets.sum() > 0),
                        rst_br_ult=int(s.iloc[-1].dst2src_rst_packets > 0),
                        sinal_ult=int(s.iloc[-1].bidirectional_rst_packets + s.iloc[-1].bidirectional_fin_packets > 0), ep=int(s.dst2src_rst_packets.sum() > 0),
                        aglo=int(nr.iloc[-1].dst2src_rst_packets) if len(nr) else 0, n_resid=int(s.resid.sum()),
                        pk_resid=[int(x) for x in s[s.resid].bidirectional_packets]))
    S = pd.DataFrame(ses)
    if S.empty:
        return dict(sessoes=0)
    S["ultima_do_no"] = S.groupby("ip").fim.transform("max") == S.fim
    enc = S[~S.ultima_do_no & (S.sinal_ult == 1)]   # §27.3: sessões encerradas com FIN ou RST (D1-v6: 132 de 135)
    sil = int((~S.ultima_do_no & (S.sinal_ult == 0)).sum())
    ep = S[S.ep == 1]
    pk = [p for x in ep.pk_resid for p in x]
    return dict(sessoes=len(S), encerradas=len(enc), silenciosas=sil, fin_no=int(S.fin_no.sum()), fin_broker=int(S.fin_br.sum()), rst_no=int(S.rst_no.sum()),
                frac_rst_broker=round(float(enc.rst_br_ult.mean()), 3) if len(enc) else None,
                episodios=len(ep), aglo_mediana=float(np.median(ep.aglo)) if len(ep) else None,
                aglo_dist=ep.aglo.value_counts().head(8).to_dict(),
                ep_com_residuo=int((ep.n_resid > 0).sum()), residuos=len(pk),
                frac_pk_34_38=round(float(np.mean([p in (34, 38) for p in pk])), 3) if pk else None)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--cal", required=True)
    ap.add_argument("--nome", nargs="+", required=True)
    ap.add_argument("csv", nargs="+")
    a = ap.parse_args()
    p0 = json.load(open(a.cal))["p_residuo"]
    for nome, csv in zip(a.nome, a.csv):
        m = mede(csv)
        if m.get("episodios"):
            n = m["episodios"]
            lo, hi = binom.ppf(0.025, n, p0), binom.ppf(0.975, n, p0)
            m["R3_faixa_ep_com_residuo"] = [int(lo), int(hi)]
            m["R1"] = m["fin_no"] == 0 and (m["frac_rst_broker"] or 0) >= 0.90
            m["R2"] = m["aglo_mediana"] is not None and 12 <= m["aglo_mediana"] <= 22
            m["R3"] = lo <= m["ep_com_residuo"] <= hi and (m["frac_pk_34_38"] or 0) >= 0.80
        print(nome, json.dumps(m, ensure_ascii=False))


if __name__ == "__main__":
    main()
