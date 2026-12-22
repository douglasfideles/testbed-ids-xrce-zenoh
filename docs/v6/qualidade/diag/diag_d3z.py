# D3-wifi-v6 Zenoh: a contagem do DiscoveryFlood reprova pela mesma causa do D2 (LP2)? E o Benign > 200 B está nas janelas de DF?
import pandas as pd, numpy as np
p = "/root/analise/datasets-sem-ruido/D3-wifi-v6/dataset-zenoh.csv"
use = ["src_ip","dst_ip","dst_port","src_port","protocol","bidirectional_first_seen_ms","bidirectional_last_seen_ms","bidirectional_packets","bidirectional_max_ps","src2dst_packets","Attack_Type"]
out = []
for ch in pd.read_csv(p, usecols=use, chunksize=500000):
    out.append(ch[ch.Attack_Type.isin(["Benign", "DiscoveryFlood"])])
d = pd.concat(out); df = d[d.Attack_Type == "DiscoveryFlood"]
main = df[df.dst_ip == "224.0.0.224"]; icmp = df[df.protocol == 1]; resp = df[(df.protocol == 17) & (df.dst_ip != "224.0.0.224")]
print(f"DF: total {len(df)}  ataque(224.0.0.224) {len(main)}  ICMP {len(icmp)}  respostas UDP {len(resp)}  outros {len(df)-len(main)-len(icmp)-len(resp)}")
iv = np.c_[main.bidirectional_first_seen_ms.to_numpy(), main.bidirectional_last_seen_ms.to_numpy()]
b = d[(d.Attack_Type == "Benign") & (d.protocol == 6) & ((d.dst_port == 7447) | (d.src_port == 7447))].copy()
a = b.bidirectional_first_seen_ms.to_numpy()[:, None]; z = b.bidirectional_last_seen_ms.to_numpy()[:, None]
b["ov"] = np.clip(np.minimum(iv[None, :, 1], z) - np.maximum(iv[None, :, 0], a), 0, None).max(axis=1) / 1000
g = b[b.bidirectional_max_ps > 200]
print(f"Benign TCP 7447: {len(b)}; >200 B: {len(g)} ({100*len(g)/len(b):.2f} %); desses, com >=1 s em janela de DF: {int((g.ov >= 1).sum())} ({100*(g.ov>=1).mean():.1f} %)")
x = b[b.ov >= 30]; y = b[b.ov < 1]
print(f"pacotes de ida (mediana): em DF (>=30 s) {x.src2dst_packets.median():.0f} (n={len(x)}); fora {y.src2dst_packets.median():.0f} (n={len(y)}); >200 B em DF {100*(x.bidirectional_max_ps>200).mean():.1f} %, fora {100*(y.bidirectional_max_ps>200).mean():.2f} %")
