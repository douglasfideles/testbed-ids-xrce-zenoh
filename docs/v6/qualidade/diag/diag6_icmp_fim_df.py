# ICMP atacante<->broker perto do FIM das janelas de DiscoveryFlood, com qualquer rótulo.
# Físico: SÓ janelas de calibração do D1-v6. Emulado: D2-wifi-v6 inteiro. Não lê D1-r2.
import pandas as pd, numpy as np
R = "/root/analise/datasets-sem-ruido"
cal = pd.read_csv("/repo/docs/v6/janelas-calibracao.csv")
cw = cal[(cal.cenario == "D1-v6") & (cal.protocolo == "zenoh") & (cal.classe == "DiscoveryFlood") & (cal.split == "train")][["t_ini_ms", "t_fim_ms"]].to_numpy()
use = ["src_ip","dst_ip","src_port","dst_port","protocol","bidirectional_first_seen_ms","bidirectional_last_seen_ms","bidirectional_packets","bidirectional_bytes",
       "src2dst_packets","dst2src_packets","bidirectional_max_ps","bidirectional_min_ps","Attack_Type"]
pd.set_option("display.width", 250)
for nome in ("D1-v6", "D2-wifi-v6"):
    ic, mc = [], []
    for ch in pd.read_csv(f"{R}/{nome}/dataset-zenoh.csv", usecols=use, chunksize=500000):
        ic.append(ch[ch.protocol == 1]); mc.append(ch[(ch.Attack_Type == "DiscoveryFlood") & (ch.protocol == 17) & (ch.dst_ip.astype(str) == "224.0.0.224") & (ch.src2dst_packets > 1000)])
    ic = pd.concat(ic); mc = pd.concat(mc)
    w = cw[:, 0] if nome == "D1-v6" else mc.bidirectional_first_seen_ms.to_numpy(float)
    print("=" * 12, nome, "ICMP total:", len(ic), " por rótulo:", ic.Attack_Type.value_counts().to_dict(), " janelas:", len(w))
    st = ic.bidirectional_first_seen_ms.to_numpy(float)[:, None]
    k = np.abs(st - (w[None, :] + 120000)).argmin(axis=1)
    ic["jan"] = k; ic["t_rel_s"] = (ic.bidirectional_first_seen_ms.to_numpy(float) - w[k]) / 1000
    ic["fim_rel_s"] = (ic.bidirectional_last_seen_ms.to_numpy(float) - w[k]) / 1000
    ic["bpp"] = (ic.bidirectional_bytes / ic.bidirectional_packets).round(1)
    viz = ic[(ic.t_rel_s > 85) & (ic.t_rel_s < 140)]
    print("ICMP com início entre 85 e 140 s do começo da janela:", len(viz), " janelas com >=1:", viz.jan.nunique(), " por rótulo:", viz.Attack_Type.value_counts().to_dict())
    viz = viz.assign(tem_unreach=viz.bidirectional_max_ps >= 130)
    print("  com pacote >= 130 B (port unreachable):", int(viz.tem_unreach.sum()), " janelas:", viz[viz.tem_unreach].jan.nunique(), " rótulos:", viz[viz.tem_unreach].Attack_Type.value_counts().to_dict())
    u = viz[viz.tem_unreach]
    # nº de unreachables no fluxo: pacotes de ida menos os de eco (ida de 98 B = igual aos de volta, quando há volta)
    u = u.assign(n_unreach=u.src2dst_packets - u.dst2src_packets)
    print("  unreachables por fluxo (ida - volta): ", u.n_unreach.value_counts().sort_index().to_dict(), " com eco junto:", int((u.dst2src_packets > 0).sum()))
    print("  início rel. p10/50/90:", u.t_rel_s.quantile([.1, .5, .9]).round(1).tolist(), " fim rel.:", u.fim_rel_s.quantile([.1, .5, .9]).round(1).tolist())
    print(viz.sort_values(["jan", "t_rel_s"])[["jan", "Attack_Type", "src_ip", "dst_ip", "t_rel_s", "fim_rel_s", "src2dst_packets", "dst2src_packets", "bpp", "bidirectional_max_ps"]].head(30).to_string())
    # cadência do watchdog fora das janelas
    o = ic[(ic.bidirectional_max_ps < 130)]
    print("ICMP sem unreachable: n=", len(o), " rótulos:", o.Attack_Type.value_counts().to_dict(), " pares mais comuns:", o.groupby(["src_ip", "dst_ip"]).size().sort_values(ascending=False).head(4).to_dict())
