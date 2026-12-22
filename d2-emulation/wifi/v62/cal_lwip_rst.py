#!/usr/bin/env python3
"""v6.2 (ADENDO-v6.1 §27): calibração do fim de sessão do nó Zenoh físico, SÓ no D1-v6 (conjunto de calibração).

Lê o CSV limpo do D1-v6 (Benign, nó -> broker:7447). Episódio = sessão (src_ip, src_port) encerrada com RST do broker.
Resíduo = registro com >= 2 RST, <= 60 pacotes e sem FIN (rajada de retransmissão do lwIP respondida com RST).
Saída (JSON) usada pelo lwip_rst.py:
  aglomerado_rst     RST do broker no registro que contém o reset (último registro que não é resíduo)
  p_residuo          fração dos episódios com ao menos um resíduo
  n_rajadas          nº de resíduos por episódio com resíduo (lista empírica)
  off_1a_s           do reset ao 1º resíduo (s; reset = fim do registro que contém o reset)
  entre_s            entre resíduos consecutivos (s)
  segs_rajada        segmentos de dados por resíduo (= metade dos pacotes do registro)
  reconexao_sem_s    do reset à próxima sessão do mesmo nó, episódios sem resíduo
  reconexao_apos_s   do último resíduo à próxima sessão, episódios com resíduo
Uso: cal_lwip_rst.py <dataset-zenoh.csv do D1-v6> <saida.json>
"""
import json
import sys

import numpy as np
import pandas as pd

COLS = ["src_ip", "dst_ip", "src_port", "dst_port", "bidirectional_first_seen_ms", "bidirectional_last_seen_ms",
        "bidirectional_packets", "bidirectional_rst_packets", "src2dst_rst_packets", "dst2src_rst_packets",
        "bidirectional_fin_packets", "Attack_Type"]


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


def main() -> None:
    src, out = sys.argv[1], sys.argv[2]
    d = orienta(pd.read_csv(src, usecols=COLS))
    b = d[(d.Attack_Type == "Benign") & (d.dst_port == 7447)].sort_values("bidirectional_first_seen_ms")
    b = b.assign(resid=(b.bidirectional_rst_packets >= 2) & (b.bidirectional_packets <= 60)
                 & (b.bidirectional_fin_packets == 0))
    agl, nraj, off1, entre, segs, rec_sem, rec_apos = [], [], [], [], [], [], []
    n_ep = 0
    for (ip, pt), s in b.groupby(["src_ip", "src_port"]):
        s = s.sort_values("bidirectional_first_seen_ms")
        if s.dst2src_rst_packets.sum() == 0:
            continue
        n_ep += 1
        nr, r = s[~s.resid], s[s.resid]
        if len(nr):
            agl.append(int(nr.iloc[-1].dst2src_rst_packets))
            t_rst = int(nr.iloc[-1].bidirectional_last_seen_ms)
        else:
            t_rst = int(s.bidirectional_first_seen_ms.min())
        nxt = b[(b.src_ip == ip) & (b.bidirectional_first_seen_ms > s.bidirectional_last_seen_ms.max())]
        t_next = int(nxt.bidirectional_first_seen_ms.min()) if len(nxt) else None
        if len(r):
            ts = r.bidirectional_first_seen_ms.tolist()
            nraj.append(len(r))
            off1.append(round((ts[0] - t_rst) / 1000, 2))
            entre += [round((b_ - a_) / 1000, 2) for a_, b_ in zip(ts, ts[1:])]
            segs += [int(p) // 2 for p in r.bidirectional_packets]
            if t_next:
                rec_apos.append(round((t_next - int(r.bidirectional_last_seen_ms.max())) / 1000, 2))
        elif t_next:
            rec_sem.append(round((t_next - t_rst) / 1000, 2))
    cal = dict(fonte=src, cenario="D1-v6", episodios=n_ep, aglomerado_rst=agl,
               p_residuo=round(len(nraj) / n_ep, 4), n_rajadas=nraj, off_1a_s=off1, entre_s=entre,
               segs_rajada=segs, reconexao_sem_s=rec_sem, reconexao_apos_s=rec_apos)
    json.dump(cal, open(out, "w"), indent=1)
    q = lambda x: np.percentile(x, [10, 50, 90]).round(1).tolist() if x else None
    print(f"episodios={n_ep} p_residuo={cal['p_residuo']} aglomerado p10/50/90={q(agl)} off_1a={q(off1)} "
          f"entre={entre} segs={pd.Series(segs).value_counts().to_dict()} rec_sem={q(rec_sem)} rec_apos={q(rec_apos)}")


if __name__ == "__main__":
    main()
