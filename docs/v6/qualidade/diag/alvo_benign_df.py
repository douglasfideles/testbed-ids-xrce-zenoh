# Alvos do piloto v6.1: Benign Zenoh (TCP 7447) dentro x fora das janelas de DiscoveryFlood.
# Físico: SÓ janelas de calibração do D1-v6 (split=train). Emulado: D2-wifi-v6 inteiro. Não lê D1-r2.
import pandas as pd, numpy as np
R = "/root/analise/datasets-sem-ruido"
cal = pd.read_csv("/repo/docs/v6/janelas-calibracao.csv")
cal = cal[(cal.cenario == "D1-v6") & (cal.protocolo == "zenoh")]
print("splits no CSV:", cal.split.value_counts().to_dict())
caldf = cal[cal.classe == "DiscoveryFlood"][["t_ini_ms", "t_fim_ms"]].to_numpy()
calbn = cal[cal.classe == "Benign"][["t_ini_ms", "t_fim_ms"]].to_numpy()
print("janelas cal: DF", len(caldf), "Benign", len(calbn), " duração DF (s) mediana", np.median(caldf[:, 1] - caldf[:, 0]) / 1000)
use = ["src_ip","dst_ip","src_port","dst_port","protocol","bidirectional_first_seen_ms","bidirectional_last_seen_ms","bidirectional_duration_ms",
       "src2dst_packets","dst2src_packets","src2dst_bytes","dst2src_bytes","bidirectional_max_ps","src2dst_max_ps","dst2src_max_ps","src2dst_mean_ps",
       "src2dst_mean_piat_ms","src2dst_max_piat_ms","src2dst_stddev_piat_ms","dst2src_mean_piat_ms","dst2src_max_piat_ms","bidirectional_max_piat_ms",
       "src2dst_psh_packets","Attack_Type"]
def load(nome):
    out = []
    for ch in pd.read_csv(f"{R}/{nome}/dataset-zenoh.csv", usecols=use, chunksize=500000):
        out.append(ch[ch.Attack_Type.isin(["Benign", "DiscoveryFlood"])])
    return pd.concat(out)
def ovmax(b, iv):
    a = b.bidirectional_first_seen_ms.to_numpy()[:, None]; z = b.bidirectional_last_seen_ms.to_numpy()[:, None]
    return np.clip(np.minimum(iv[None, :, 1], z) - np.maximum(iv[None, :, 0], a), 0, None).max(axis=1) / 1000
def q(s, ps=(.1, .5, .9)): return "/".join(f"{s.quantile(p):.0f}" for p in ps)
for nome in ("D1-v6", "D2-wifi-v6"):
    d = load(nome)
    df = d[(d.Attack_Type == "DiscoveryFlood") & (d.dst_ip == "224.0.0.224")]
    iv = np.c_[df.bidirectional_first_seen_ms.to_numpy(), df.bidirectional_last_seen_ms.to_numpy()]
    b = d[(d.Attack_Type == "Benign") & (d.protocol == 6) & ((d.dst_port == 7447) | (d.src_port == 7447))].copy()
    b["ov_s"] = ovmax(b, iv); b["em_df"] = b.ov_s >= 30
    if nome == "D1-v6":
        mid = ((b.bidirectional_first_seen_ms + b.bidirectional_last_seen_ms) / 2).to_numpy()[:, None]
        allw = np.r_[caldf, calbn]
        b = b[((mid >= allw[None, :, 0] - 30000) & (mid <= allw[None, :, 1] + 30000)).any(axis=1)]
    print("=" * 12, nome, "Benign TCP 7447:", len(b), " em DF:", int(b.em_df.sum()), " inteiros em DF (ov>=100 s):", int((b.ov_s >= 100).sum()))
    for nm, g in (("fora DF", b[~b.em_df]), ("em DF (>=30 s)", b[b.em_df]), ("inteiro em DF (>=100 s)", b[b.ov_s >= 100])):
        if not len(g): continue
        print(f"  [{nm}] n={len(g)} dur_s p50={g.bidirectional_duration_ms.median()/1000:.0f}")
        print(f"     pacotes ida p10/50/90={q(g.src2dst_packets)}  volta={q(g.dst2src_packets)}  psh ida={q(g.src2dst_psh_packets)}")
        print(f"     bytes ida p50={g.src2dst_bytes.median():.0f}  ps médio ida p50={g.src2dst_mean_ps.median():.1f}  max_ps ida p50/90/max={g.src2dst_max_ps.quantile(.5):.0f}/{g.src2dst_max_ps.quantile(.9):.0f}/{g.src2dst_max_ps.max():.0f}")
        print(f"     piat ida: médio={q(g.src2dst_mean_piat_ms)}  máx={q(g.src2dst_max_piat_ms)}  desvio={q(g.src2dst_stddev_piat_ms)}")
        print(f"     piat volta: médio={q(g.dst2src_mean_piat_ms)}  máx={q(g.dst2src_max_piat_ms)}")
        print(f"     >200 B: {100*(g.bidirectional_max_ps>200).mean():.2f} %   max_ps mais comuns: {g.bidirectional_max_ps.value_counts().head(5).to_dict()}")
