#!/usr/bin/env python3
"""Piloto v6.2, rodada 2 (ADENDO-v6.1 §27.5): R1-R3 agrupados nas fatias com injetor, contra o D1-v6 (script com a
direção corrigida). R4 e R5 continuam no avalia_piloto_v62.sh.
  R1: FIN do nó em 0 sessões e >= 0,90 das sessões encerradas (FIN ou RST no fim) com RST do broker no último registro.
  R2a: aglomerado no CSV = sorteio do injetor + 0..2, ou sorteio + 1 + segmentos de uma rajada imediata, em >= 90 %
       dos episódios casados pela porta.
  R2b: Mann-Whitney bilateral entre os aglomerados agrupados e os do D1-v6, p >= 0,05.
  R3: episódios com resíduo dentro do IC binomial de 95 % em torno do p_residuo da calibração corrigida, e >= 0,50
      dos resíduos com 34 ou 38 pacotes (D1-v6 0,61; D1-r2 0,59).
uso: avalia_r2_v62.py --cal <json> --d1 <csv D1-v6 ou json com aglo> --fatia <dir> [--fatia <dir> ...]
"""
import argparse, glob, json, os, sys
import numpy as np, pandas as pd
from scipy.stats import binom, mannwhitneyu, ks_2samp
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import analisa_rst_v62 as A


def sessoes(csv):
    d = A.orienta(pd.read_csv(csv, usecols=lambda c: c in A.COLS))
    b = d[(d.Attack_Type == "Benign") & (d.dst_port == 7447)].sort_values("bidirectional_first_seen_ms")
    b = b.assign(resid=(b.bidirectional_rst_packets >= 2) & (b.bidirectional_packets <= 60) & (b.bidirectional_fin_packets == 0))
    out = {}
    for (ip, pt), s in b.groupby(["src_ip", "src_port"]):
        if s.dst2src_rst_packets.sum() == 0:
            continue
        nr = s[~s.resid]
        out[int(pt)] = dict(aglo=int(nr.iloc[-1].dst2src_rst_packets) if len(nr) else 0,
                            pk_resid=[int(x) for x in s[s.resid].bidirectional_packets])
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--cal", required=True); ap.add_argument("--d1", required=True)
    ap.add_argument("--fatia", action="append", required=True); ap.add_argument("--out")
    a = ap.parse_args()
    p0 = json.load(open(a.cal))["p_residuo"]
    if a.d1.endswith(".json"):
        d1 = json.load(open(a.d1))["aglo"]
    else:
        d1 = [v["aglo"] for v in sessoes(a.d1).values()]
    tot = dict(fin_no=0, enc=0, rst_br=0, ep=0, ep_res=0, pk=[], aglo=[], casados=0, mec_ok=0)
    por = []
    for f in a.fatia:
        csv = os.path.join(f, "data-pad", "dataset-zenoh-emu.csv")
        m = A.mede(csv)
        S = sessoes(csv)
        sort = {}
        for lg in glob.glob(os.path.join(f, "lwip_rst-*.log")):
            for l in open(lg):
                e = json.loads(l)
                if e.get("ev") == "episodio":
                    sort[int(e["sport"])] = e
        mec = []
        for pt, e in sort.items():
            if pt not in S:
                continue
            k, ag = e["aglomerado"], S[pt]["aglo"]
            ime = [r["segs"] for r in e["rajadas"] if r["t_s"] < 1.0]
            ok = (k <= ag <= k + 2) or (ime and ag in [k + 1 + sum(ime[:j + 1]) for j in range(len(ime))])
            mec.append(bool(ok))
        por.append(dict(fatia=os.path.basename(f.rstrip("/")), **{k: m.get(k) for k in ("sessoes", "encerradas", "fin_no", "fin_broker", "frac_rst_broker", "episodios", "ep_com_residuo", "residuos", "aglo_mediana")},
                        log_episodios=len(sort), casados=len(mec), mec_ok=int(sum(mec))))
        tot["fin_no"] += m["fin_no"]; tot["enc"] += m.get("encerradas", 0)
        tot["rst_br"] += round((m.get("frac_rst_broker") or 0) * m.get("encerradas", 0))
        tot["ep"] += len(S); tot["ep_res"] += sum(1 for v in S.values() if v["pk_resid"])
        tot["pk"] += [p for v in S.values() for p in v["pk_resid"]]; tot["aglo"] += [v["aglo"] for v in S.values()]
        tot["casados"] += len(mec); tot["mec_ok"] += int(sum(mec))
    n = tot["ep"]
    lo, hi = (int(binom.ppf(0.025, n, p0)), int(binom.ppf(0.975, n, p0))) if n else (0, 0)
    mw = mannwhitneyu(tot["aglo"], d1, alternative="two-sided").pvalue if n else float("nan")
    ks = ks_2samp(tot["aglo"], d1).pvalue if n else float("nan")
    f3438 = float(np.mean([p in (34, 38) for p in tot["pk"]])) if tot["pk"] else float("nan")
    R = dict(por_fatia=por, episodios=n, aglo_mediana=float(np.median(tot["aglo"])) if n else None,
             aglo_mediana_d1=float(np.median(d1)), d1_n=len(d1),
             R1=dict(fin_no=tot["fin_no"], frac_rst_broker=tot["rst_br"] / tot["enc"] if tot["enc"] else None,
                     ok=tot["fin_no"] == 0 and tot["enc"] > 0 and tot["rst_br"] / tot["enc"] >= 0.90),
             R2a=dict(casados=tot["casados"], ok_n=tot["mec_ok"], frac=tot["mec_ok"] / tot["casados"] if tot["casados"] else None,
                      ok=tot["casados"] > 0 and tot["mec_ok"] / tot["casados"] >= 0.90),
             R2b=dict(p_mannwhitney=mw, p_ks=ks, ok=bool(mw >= 0.05)),
             R3=dict(ep_com_residuo=tot["ep_res"], faixa=[lo, hi], p0=p0, residuos=len(tot["pk"]), frac_34_38=f3438,
                     ok=bool(lo <= tot["ep_res"] <= hi and f3438 >= 0.50)))
    R["passa_R1_R3"] = bool(R["R1"]["ok"] and R["R2a"]["ok"] and R["R2b"]["ok"] and R["R3"]["ok"])
    s = json.dumps(R, ensure_ascii=False, indent=1, default=float)
    print(s)
    if a.out:
        open(a.out, "w").write(s)


if __name__ == "__main__":
    main()
