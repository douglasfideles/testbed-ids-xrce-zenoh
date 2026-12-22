# Fluxos DiscoveryFlood por janela (Zenoh): físico SÓ nas janelas de calibração do D1-v6, atribuídos pelo início
# do fluxo ([t_ini - 5 s; t_ini + 150 s]); emulado D2-wifi-v6 inteiro, janela = fluxo longo da inundação. Não lê D1-r2.
import pandas as pd, numpy as np
cal = pd.read_csv("/repo/docs/v6/janelas-calibracao.csv")
cw = np.sort(cal[(cal.cenario == "D1-v6") & (cal.protocolo == "zenoh") & (cal.classe == "DiscoveryFlood") & (cal.split == "train")].t_ini_ms.to_numpy(float))
for nome in ("D1-v6", "D2-wifi-v6"):
    d = pd.read_pickle(f"/out/diag-{nome}.pkl"); df = d[d.label == "DiscoveryFlood"].copy()
    lg = df[(df.protocol == 17) & (df.dst_ip.astype(str) == "224.0.0.224") & (df.src2dst_packets > 1000)]
    w = cw if nome == "D1-v6" else np.sort(lg.bidirectional_first_seen_ms.to_numpy(float))
    st = df.bidirectional_first_seen_ms.to_numpy(float)
    k = np.abs(st[:, None] - w[None, :]).argmin(axis=1); rel = (st - w[k]) / 1000
    df = df[(rel >= -5) & (rel <= 150)].assign(jan=k[(rel >= -5) & (rel <= 150)], rel=rel[(rel >= -5) & (rel <= 150)])
    df["tipo"] = np.where(df.protocol == 1, "icmp", np.where(df.dst_ip.astype(str).str.startswith("224."), np.where(df.src2dst_packets > 1000, "longo", "cauda"), "resp_udp"))
    n = len(w); c = df.groupby("tipo").size()
    print("=" * 10, nome, "janelas:", n, " fluxos DF atribuídos:", len(df), " por janela:", round(len(df) / n, 3))
    print("  por tipo:", {t: (int(v), round(v / n, 3)) for t, v in c.items()})
    print("  janelas com longo:", df[df.tipo == "longo"].jan.nunique(), " fluxos por janela (distribuição):", df.groupby("jan").size().reindex(range(n), fill_value=0).value_counts().sort_index().to_dict())
    r = df[df.tipo == "resp_udp"]
    print("  resp_udp: janelas com 2+:", int((r.groupby("jan").size() >= 2).sum()), " início rel. do 1º (p10/50/90):", r.sort_values("rel").groupby("jan").rel.first().quantile([.1, .5, .9]).round(3).tolist(),
          " início rel. do longo:", df[df.tipo == "longo"].rel.quantile([.1, .5, .9]).round(3).tolist(), " duração do longo p50 (s):", round(float(lg.bidirectional_duration_ms.median()) / 1000, 2))
