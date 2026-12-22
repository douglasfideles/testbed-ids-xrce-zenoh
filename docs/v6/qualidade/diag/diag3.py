# Benign Zenoh dentro × fora das janelas de DiscoveryFlood: emulado (D2-wifi-v6) × físico (D1-v6). Não lê D1-r2.
import pandas as pd, numpy as np
for nome in ("D2-wifi-v6", "D1-v6"):
    d = pd.read_pickle(f"/out/diag-{nome}.pkl")
    df = d[(d.label == "DiscoveryFlood") & (d.dst_ip == "224.0.0.224")]
    iv = np.c_[df.bidirectional_first_seen_ms.to_numpy(), df.bidirectional_last_seen_ms.to_numpy()]
    b = d[(d.label == "Benign") & (d.protocol == 6) & ((d.dst_port == 7447) | (d.src_port == 7447))].copy()
    def ov(r):
        a, z = r.bidirectional_first_seen_ms, r.bidirectional_last_seen_ms
        return float(np.clip(np.minimum(iv[:, 1], z) - np.maximum(iv[:, 0], a), 0, None).max()) / 1000 if len(iv) else 0.0
    b["ov_s"] = b.apply(ov, axis=1)
    b["em_df"] = b.ov_s >= 30
    print("=" * 10, nome, "Benign TCP 7447:", len(b), " em DF (>=30 s de sobreposição):", int(b.em_df.sum()))
    for k, g in b.groupby("em_df"):
        print(f"  em_df={k}: n={len(g)} pacotes ida med={g.src2dst_packets.median():.0f} volta med={g.dst2src_packets.median():.0f} "
              f"bytes med={g.bidirectional_bytes.median():.0f} max_ps ida p50/p90/max={g.src2dst_max_ps.quantile(.5):.0f}/{g.src2dst_max_ps.quantile(.9):.0f}/{g.src2dst_max_ps.max():.0f} "
              f"frac>200={100*(g.bidirectional_max_ps>200).mean():.1f}% frac>=130={100*(g.bidirectional_max_ps>=130).mean():.1f}%")
    print("  max_ps em DF, mais comuns:", b[b.em_df].bidirectional_max_ps.value_counts().head(6).to_dict())
