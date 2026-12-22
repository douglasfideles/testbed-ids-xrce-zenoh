#!/usr/bin/env python3
"""Piloto v6.1 do Benign do Zenoh (docs/v6/ADENDO-v6.1.md, seções 2 e 3): condições C1-C3 e regra 3.4.

Uma fatia-piloto por chamada. Mesmas definições do processing/verify_v6.py (check_benign_zenoh, check_df) e do
docs/v6/qualidade/diag/alvo_benign_df.py (dentro/fora da inundação pelo intervalo dos fluxos do ataque para o
multicast). Não lê o físico: os alvos são os números já medidos nas janelas de calibração do D1-v6 e escritos no
adendo antes do piloto. Não roda classificador.

uso: analisa_piloto_v61.py --piloto <data-pad/dataset-zenoh-emu.csv> --nome <config> --out <analise-v61.json>
"""
import argparse, json
import numpy as np, pandas as pd

ap = argparse.ArgumentParser()
ap.add_argument("--piloto", required=True); ap.add_argument("--nome", required=True); ap.add_argument("--out", required=True)
ap.add_argument("--ref-fora", type=float, default=1237.0, help="mediana de pacotes de ida fora da inundação (C3)")
a = ap.parse_args()

# alvos escritos no adendo (seção 3) e no relatório do D2 Zenoh (ref-cal do D1-v6)
MC, LONGO = "224.0.0.224", 1000
REF_FRAC, TOL_FRAC = 40 / 42, 0.15          # caudas por longo: ref-cal 40/42, tolerância do PREREG
REF_PK, FAIXA_PK = 28.0, (0.5, 2.0)         # mediana de pacotes da cauda: ref-cal 28
FIS_DF30, FAIXA_34 = 624.0, (0.75, 1.25)    # regra 3.4: físico, fluxos com >= 30 s dentro da inundação
PAUSA, MED_VOLTA, SEG_B = (250, 500), (130, 230), 200

_parts, _cls = [], {}
for ch in pd.read_csv(a.piloto, chunksize=500_000, low_memory=False):   # em pedaços: também serve num dataset inteiro
    ch["Attack_Type"] = ch["Attack_Type"].astype(str)
    for k, v in ch.Attack_Type.value_counts().items():
        _cls[k] = _cls.get(k, 0) + int(v)
    _parts.append(ch[ch.Attack_Type.isin(["Benign", "DiscoveryFlood"])])
d = pd.concat(_parts, ignore_index=True)
df = d[(d.Attack_Type == "DiscoveryFlood") & (d.protocol == 17) & (d.dst_ip.astype(str) == MC)]
iv = np.c_[df.bidirectional_first_seen_ms.to_numpy(float), df.bidirectional_last_seen_ms.to_numpy(float)]
b = d[(d.Attack_Type == "Benign") & (d.protocol == 6) & ((d.dst_port == 7447) | (d.src_port == 7447))].copy()
if len(iv) and len(b):
    t0 = b.bidirectional_first_seen_ms.to_numpy(float)[:, None]; t1 = b.bidirectional_last_seen_ms.to_numpy(float)[:, None]
    b["ov_s"] = np.clip(np.minimum(iv[None, :, 1], t1) - np.maximum(iv[None, :, 0], t0), 0, None).max(axis=1) / 1000
else:
    b["ov_s"] = 0.0

def grupo(g):
    if not len(g):
        return dict(n=0)
    q = lambda s, p: float(s.quantile(p))
    return dict(n=int(len(g)), dur_s_p50=q(g.bidirectional_duration_ms, .5) / 1000,
                ida_pk_p10=q(g.src2dst_packets, .1), ida_pk_p50=q(g.src2dst_packets, .5), ida_pk_p90=q(g.src2dst_packets, .9),
                volta_pk_p50=q(g.dst2src_packets, .5), ida_bytes_p50=q(g.src2dst_bytes, .5),
                ida_piat_medio_p50=q(g.src2dst_mean_piat_ms, .5), ida_piat_max_p50=q(g.src2dst_max_piat_ms, .5),
                ida_max_ps_max=float(g.src2dst_max_ps.max()), frac_seg_gt200=float((g.bidirectional_max_ps > SEG_B).mean()))

# DiscoveryFlood: cauda (check_df do verify)
u = d[(d.Attack_Type == "DiscoveryFlood") & (d.protocol == 17) & (d.dst_ip.astype(str) == MC)]
big = u[u.src2dst_packets > LONGO]
t = u[(u.src2dst_packets <= LONGO) & u.src_port.isin(set(big.src_port)) & u.src_ip.astype(str).isin(set(big.src_ip.astype(str)))]
frac = len(t) / len(big) if len(big) else float("nan")
pk = float(t.src2dst_packets.median()) if len(t) else float("nan")

n = len(b)
p = b["bidirectional_max_piat_ms"]
c1 = float((b.bidirectional_max_ps > SEG_B).mean()) if n else float("nan")
c2a = float(((p >= PAUSA[0]) & (p < PAUSA[1])).mean()) if n else float("nan")
c2b = float(b.dst2src_max_piat_ms.median()) if n else float("nan")
fora, em30, em100 = b[b.ov_s < 30], b[b.ov_s >= 30], b[b.ov_s >= 100]
med_fora = float(fora.src2dst_packets.median()) if len(fora) else float("nan")
med_df = float(em30.src2dst_packets.median()) if len(em30) else float("nan")

R = dict(
    nome=a.nome, benign_tcp7447=n, janelas_df_fluxos_multicast=int(len(df)),
    C1=dict(frac_seg_gt200=c1, fluxos_gt200=int((b.bidirectional_max_ps > SEG_B).sum()), teto=0.01, ok=bool(n and c1 <= 0.01)),
    C2=dict(frac_pausa_250_500=c2a, teto_pausa=0.10, mediana_dst2src_max_piat_ms=c2b, faixa_mediana=MED_VOLTA,
            ok=bool(n and c2a <= 0.10 and MED_VOLTA[0] <= c2b <= MED_VOLTA[1])),
    C3=dict(df_longos=int(len(big)), df_caudas=int(len(t)), caudas_por_longo=frac, ref_caudas_por_longo=REF_FRAC,
            ok_frac=bool(abs(frac - REF_FRAC) <= TOL_FRAC), pacotes_cauda_mediana=pk, razao_pacotes_cauda=pk / REF_PK,
            ok_pk=bool(FAIXA_PK[0] <= pk / REF_PK <= FAIXA_PK[1]),
            ida_pk_p50_fora=med_fora, ref_fora=a.ref_fora, razao_fora=med_fora / a.ref_fora,
            ok_fora=bool(abs(med_fora / a.ref_fora - 1) <= 0.03)),
    regra_3_4=dict(ida_pk_p50_em_df30=med_df, fisico=FIS_DF30, razao=med_df / FIS_DF30,
                   na_faixa=bool(FAIXA_34[0] <= med_df / FIS_DF30 <= FAIXA_34[1])),
    grupos={"fora (< 30 s)": grupo(fora), "em DF (>= 30 s)": grupo(em30), "inteiro em DF (>= 100 s)": grupo(em100)},
    por_classe=_cls,
)
R["C3"]["ok"] = bool(R["C3"]["ok_frac"] and R["C3"]["ok_pk"] and R["C3"]["ok_fora"])
R["passa_C1_C2_C3"] = bool(R["C1"]["ok"] and R["C2"]["ok"] and R["C3"]["ok"])
json.dump(R, open(a.out, "w"), ensure_ascii=False, indent=1)
print("%-12s Benign=%d | C1 >200B %.2f %% (%s) | C2 pausa %.1f %% med %.0f ms (%s) | C3 caudas/longo %.2f pk %.0f fora %.0f=%.3fx (%s) | 3.4 em DF %.0f = %.2fx" % (
    a.nome, n, 100 * c1, "ok" if R["C1"]["ok"] else "NÃO", 100 * c2a, c2b, "ok" if R["C2"]["ok"] else "NÃO",
    frac, pk, med_fora, med_fora / a.ref_fora, "ok" if R["C3"]["ok"] else "NÃO", med_df, med_df / FIS_DF30))
