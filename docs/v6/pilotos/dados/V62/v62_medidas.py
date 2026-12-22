# Piloto v6.2 (ADENDO-v6.1 §23): medidas (a)-(d) por braço e por janela de DoS-Heavy, nos CSVs de fluxo do lado do broker.
# Definições reusadas de pos/diag16_resets.py e pos/diag17_pos.py (Linode): "SYN-ACK repetido" = dst2src_syn_packets >= 2
# (dst = broker 10.0.1.101:7447); posição na janela = bidirectional_first_seen_ms - (1º first_seen de DoS-Heavy da janela).
# Uso (imagem d2/analysis): python3 v62_medidas.py <saida_csv> <rodada_csv> <braço>=<dir> ...
import sys, pandas as pd, numpy as np, datetime as dt
C = ["Attack_Type", "src_port", "bidirectional_first_seen_ms", "bidirectional_duration_ms", "bidirectional_packets", "dst2src_syn_packets"]
# alvo físico: janelas de calibração do D1-v6 (docs/v6/janelas-calibracao.csv, linhas D1-v6,zenoh,DoS-Heavy), fluxos por janela
D1CAL = [219135, 217038, 218841, 209857, 212207, 220614]
FAIXA = (0.90, 1.10)  # PREREG: contagem por classe em [0,90; 1,10]x a referência
def mede(g, braco, jan):
    t0 = g.bidirectional_first_seen_ms.min(); pos = g.bidirectional_first_seen_ms - t0
    dur = (g.bidirectional_first_seen_ms.max() - t0) / 1000.0
    a, b = g[pos < 5000], g[pos >= 5000]
    r = dict(braco=braco, janela=jan, t0_utc=dt.datetime.utcfromtimestamp(t0 / 1000).strftime("%F %T"), dur_s=round(dur, 1),
             fluxos=len(g), pacotes=int(g.bidirectional_packets.sum()),
             fps_5s=len(a) / 5.0, fps_resto=len(b) / max(dur - 5.0, 1e-9),
             n_5s=len(a), n_resto=len(b),
             rep2_5s=int((a.dst2src_syn_packets >= 2).sum()), rep2_resto=int((b.dst2src_syn_packets >= 2).sum()),
             rep3_5s=int((a.dst2src_syn_packets >= 3).sum()), rep3_resto=int((b.dst2src_syn_packets >= 3).sum()),
             dur5_5s=int((a.bidirectional_duration_ms >= 5000).sum()), dur5_resto=int((b.bidirectional_duration_ms >= 5000).sum()))
    for k in ("rep2", "rep3"):
        r[k + "_frac_5s"] = r[k + "_5s"] / max(len(a), 1); r[k + "_frac_resto"] = r[k + "_resto"] / max(len(b), 1)
    r["dur5_total"] = r["dur5_5s"] + r["dur5_resto"]
    r["fluxos_x_d1cal"] = len(g) / np.mean(D1CAL); r["na_faixa_d1cal"] = FAIXA[0] <= r["fluxos_x_d1cal"] <= FAIXA[1]
    return r
out, rodada, bracos = sys.argv[1], sys.argv[2], sys.argv[3:]
rows = []
for spec in bracos:
    nome, d = spec.split("=", 1)
    df = pd.read_csv(d + "/data-pad/dataset-zenoh-emu.csv", usecols=C)
    lab = pd.read_csv(d + "/labels/labels-zenoh-emu.csv")
    lab = lab[lab.rotulo == "ATTACK-DoS-Heavy"].reset_index(drop=True)
    x = df[df.Attack_Type == "DoS-Heavy"]
    tot = 0
    for i, l in lab.iterrows():
        ini = dt.datetime.fromisoformat(l.inicio).replace(tzinfo=dt.timezone.utc).timestamp() * 1000
        fim = dt.datetime.fromisoformat(l.fim).replace(tzinfo=dt.timezone.utc).timestamp() * 1000
        g = x[(x.bidirectional_first_seen_ms >= ini - 5000) & (x.bidirectional_first_seen_ms <= fim + 5000)]
        tot += len(g); rows.append(mede(g, nome, i + 1))
    print(nome, "DoS-Heavy no CSV", len(x), "atribuídos a janelas", tot, flush=True)
# rodada v6.1 (referência do "ctl repete o que a rodada mostrou"): janelas = DoS-Heavy por fatia, separadas por intervalo > 60 s
df = pd.read_csv(rodada, usecols=C + ["fatia"]); x = df[df.Attack_Type == "DoS-Heavy"].sort_values(["fatia", "bidirectional_first_seen_ms"])
for f, g in x.groupby("fatia"):
    cut = (g.bidirectional_first_seen_ms.diff() > 60000).cumsum()
    for j, h in g.groupby(cut):
        if len(h) > 1000: rows.append(mede(h, "rodada-v6.1", f"f{f}w{j + 1}"))
R = pd.DataFrame(rows); R.to_csv(out, index=False)
pd.set_option("display.width", 250); pd.set_option("display.max_columns", 40)
print(R[["braco", "janela", "t0_utc", "dur_s", "fluxos", "pacotes", "fps_5s", "fps_resto", "rep2_frac_5s", "rep2_frac_resto", "rep3_frac_5s", "rep3_frac_resto", "dur5_total", "fluxos_x_d1cal"]].round(4).to_string(index=False))
