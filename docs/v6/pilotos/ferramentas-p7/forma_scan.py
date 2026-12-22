#!/usr/bin/env python3
"""P7 (Vultr): forma dos fluxos TCP do Scan por porta de destino (22, 8080, 7447, resto), por janela.
Lê um dataset rotulado (D1-v6 ou piloto) e as janelas (janelas-calibracao.csv split=train, ou labels-<p>-emu.csv).
Saída: JSON com, por grupo de porta, fluxos por janela, combinação (pacotes ida, pacotes volta) mais comum e sua
fração, flags (FIN/RST de cada lado), duração p50, fração com handshake completo (SYN-ACK = volta com SYN).
uso: forma_scan.py --dataset D --janelas J [--cenario D1-v6 --proto zenoh] --broker IP --out saida.json
"""
import argparse, collections, datetime, json
import numpy as np, pandas as pd
ap = argparse.ArgumentParser()
for k in ("--dataset", "--janelas", "--broker", "--out"): ap.add_argument(k, required=True)
ap.add_argument("--cenario", default="D1-v6"); ap.add_argument("--proto", default="zenoh")
ap.add_argument("--margem-ms", type=int, default=5000)
a = ap.parse_args()
J = pd.read_csv(a.janelas)
if "rotulo" in J.columns:
    f = lambda s: datetime.datetime.fromisoformat(str(s)).replace(tzinfo=datetime.timezone.utc).timestamp() * 1000
    W = [(f(r.inicio), f(r.fim), i) for i, r in enumerate(J.itertuples()) if "Scan" in str(r.rotulo)]
else:
    J = J[(J.cenario == a.cenario) & (J.protocolo == a.proto) & (J.split == "train") & (J.classe == "Scan")]
    W = [(float(r.t_ini_ms), float(r.t_fim_ms), r.janela) for r in J.itertuples()]
C = ["Attack_Type", "protocol", "dst_ip", "dst_port", "bidirectional_first_seen_ms", "bidirectional_duration_ms",
     "src2dst_packets", "dst2src_packets", "src2dst_bytes", "dst2src_bytes", "dst2src_syn_packets", "dst2src_fin_packets",
     "dst2src_rst_packets", "src2dst_fin_packets", "src2dst_rst_packets", "src2dst_ack_packets", "src2dst_max_ps", "dst2src_max_ps"]
hdr = pd.read_csv(a.dataset, nrows=0).columns; use = [c for c in C if c in hdr]
parts = []
for ch in pd.read_csv(a.dataset, usecols=use, chunksize=1_000_000, low_memory=False):
    ch = ch[(ch.Attack_Type.astype(str) == "Scan") & (ch.protocol == 6) & (ch.dst_ip.astype(str) == a.broker)]
    if len(ch): parts.append(ch)
D = pd.concat(parts, ignore_index=True) if parts else pd.DataFrame(columns=use)
ts = D.bidirectional_first_seen_ms.to_numpy(np.int64)
res = dict(dataset=a.dataset, janelas=len(W), broker=a.broker, grupos={})
def grp(p): return str(p) if p in (22, 8080, 7447) else "resto"
D["g"] = D.dst_port.map(grp)
sel = np.zeros(len(D), bool); jan = np.full(len(D), -1)
for k, (t0, t1, wid) in enumerate(W):
    m = (ts >= t0 - a.margem_ms) & (ts <= t1 + a.margem_ms); sel |= m; jan[m] = k
D = D[sel].copy(); D["jan"] = jan[sel]
for g in ("22", "8080", "7447", "resto"):
    d = D[D.g == g]
    if not len(d): res["grupos"][g] = dict(fluxos=0); continue
    combo = collections.Counter(zip(d.src2dst_packets, d.dst2src_packets))
    pj = d.groupby("jan").size().reindex(range(len(W)), fill_value=0)
    e = dict(fluxos=int(len(d)), fluxos_por_janela=round(float(pj.mean()), 2), por_janela=[int(x) for x in pj],
             combos_top=[["%dx%d" % k, v, round(v / len(d), 4)] for k, v in combo.most_common(5)],
             handshake_completo=round(float((d.dst2src_syn_packets > 0).mean()), 4) if "dst2src_syn_packets" in d else None,
             volta_rst=round(float((d.dst2src_rst_packets > 0).mean()), 4) if "dst2src_rst_packets" in d else None,
             volta_fin=round(float((d.dst2src_fin_packets > 0).mean()), 4) if "dst2src_fin_packets" in d else None,
             ida_rst=round(float((d.src2dst_rst_packets > 0).mean()), 4) if "src2dst_rst_packets" in d else None,
             ida_fin=round(float((d.src2dst_fin_packets > 0).mean()), 4) if "src2dst_fin_packets" in d else None,
             ida_media=round(float(d.src2dst_packets.mean()), 3), volta_media=round(float(d.dst2src_packets.mean()), 3),
             ida_bytes_med=float(d.src2dst_bytes.median()) if "src2dst_bytes" in d else None,
             volta_bytes_med=float(d.dst2src_bytes.median()) if "dst2src_bytes" in d else None,
             volta_max_ps_moda=int(d.dst2src_max_ps.mode().iloc[0]) if "dst2src_max_ps" in d else None,
             dur_ms_p50=float(d.bidirectional_duration_ms.median()), dur_ms_p90=float(d.bidirectional_duration_ms.quantile(.9)))
    res["grupos"][g] = e
tot = D.groupby("jan").size().reindex(range(len(W)), fill_value=0)
res["tcp_por_janela"] = round(float(tot.mean()), 2)
json.dump(res, open(a.out, "w"), indent=1, default=float)
for g, e in res["grupos"].items(): print(g, json.dumps(e, default=float))
print("TCP por janela:", res["tcp_por_janela"])
