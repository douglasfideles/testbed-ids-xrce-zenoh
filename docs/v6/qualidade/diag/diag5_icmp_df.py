# Fluxos auxiliares do DiscoveryFlood no Zenoh: o que são os ICMP e as respostas UDP.
# Físico: SÓ janelas de calibração do D1-v6 (split=train). Emulado: D2-wifi-v6 inteiro. Não lê D1-r2.
import pandas as pd, numpy as np
cal = pd.read_csv("/repo/docs/v6/janelas-calibracao.csv")
cal = cal[(cal.cenario == "D1-v6") & (cal.protocolo == "zenoh") & (cal.classe == "DiscoveryFlood")]
print("janelas DF no CSV por split:", cal.split.value_counts().to_dict())
cw = cal[cal.split == "train"][["t_ini_ms", "t_fim_ms"]].to_numpy()
pd.set_option("display.width", 250)
for nome in ("D1-v6", "D2-wifi-v6"):
    d = pd.read_pickle(f"/out/diag-{nome}.pkl"); df = d[d.label == "DiscoveryFlood"].copy()
    mc = df[(df.protocol == 17) & (df.dst_ip.astype(str) == "224.0.0.224") & (df.src2dst_packets > 1000)]
    if nome == "D1-v6":
        mid = ((df.bidirectional_first_seen_ms + df.bidirectional_last_seen_ms) / 2).to_numpy()[:, None]
        df = df[((mid >= cw[None, :, 0] - 30000) & (mid <= cw[None, :, 1] + 30000)).any(axis=1)]
        w = cw
    else:
        w = np.c_[mc.bidirectional_first_seen_ms.to_numpy(), mc.bidirectional_last_seen_ms.to_numpy()]
    st = df.bidirectional_first_seen_ms.to_numpy()[:, None]
    k = np.abs(st - w[None, :, 0]).argmin(axis=1); df["jan"] = k; df["t_rel_s"] = (df.bidirectional_first_seen_ms.to_numpy() - w[k, 0]) / 1000
    df["bpp"] = (df.bidirectional_bytes / df.bidirectional_packets).round(1)
    df["dur_s"] = df.bidirectional_duration_ms / 1000
    print("=" * 12, nome, "fluxos DF:", len(df), " janelas:", len(w))
    df["tipo"] = np.where(df.protocol == 1, "icmp", np.where(df.dst_ip.astype(str).str.startswith("224."), "multicast", "resp_udp"))
    print(df.groupby("tipo").size().to_dict(), " por janela:", {t: round(n / len(w), 2) for t, n in df.groupby("tipo").size().items()})
    ic = df[df.tipo == "icmp"]; ru = df[df.tipo == "resp_udp"]; m = df[df.tipo == "multicast"]
    print("ICMP origem->destino:", ic.groupby(["src_ip", "dst_ip"]).size().to_dict())
    print("ICMP: janelas com >=1:", ic.jan.nunique(), " fluxos por janela:", ic.groupby("jan").size().value_counts().sort_index().to_dict())
    cols = ["jan", "t_rel_s", "dur_s", "src2dst_packets", "dst2src_packets", "bpp", "bidirectional_max_ps"]
    print(ic.sort_values(["jan", "t_rel_s"])[cols].head(25).to_string())
    for c in ("src2dst_packets", "dst2src_packets", "bpp", "dur_s", "t_rel_s"):
        print(f"  ICMP {c}: p10/50/90/max = {ic[c].quantile(.1):.1f}/{ic[c].median():.1f}/{ic[c].quantile(.9):.1f}/{ic[c].max():.1f}")
    print("resp UDP origem->destino:", ru.groupby(["src_ip", "dst_ip", "src_port"]).size().to_dict())
    print("resp UDP: janelas com >=1:", ru.jan.nunique(), " fluxos por janela:", ru.groupby("jan").size().value_counts().sort_index().to_dict())
    print("  portas de destino distintas por janela (mediana):", ru.groupby("jan").dst_port.nunique().median(), " fluxos por (janela, porta) >1:", int((ru.groupby(["jan", "dst_port"]).size() > 1).sum()))
    for c in ("src2dst_packets", "dst2src_packets", "bpp", "dur_s", "t_rel_s"):
        print(f"  respUDP {c}: p10/50/90/max = {ru[c].quantile(.1):.1f}/{ru[c].median():.1f}/{ru[c].quantile(.9):.1f}/{ru[c].max():.1f}")
    print("  respUDP pacotes totais por janela (mediana):", ru.groupby("jan").bidirectional_packets.sum().median(), " ICMP pacotes por janela (mediana, janelas com ICMP):", ic.groupby("jan").bidirectional_packets.sum().median() if len(ic) else 0)
    print("multicast: fluxos por janela:", m.groupby("jan").size().value_counts().sort_index().to_dict(), " portas de origem distintas:", m.src_port.nunique(), " pacotes do longo p50:", m[m.src2dst_packets > 1000].src2dst_packets.median())
    print(ru.sort_values(["jan", "t_rel_s"])[cols + ["src_port", "dst_port"]].head(14).to_string())
