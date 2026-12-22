# Pergunta 2, volta 3: o RoguePublisher do D2 tem 27 fluxos com origem no broker (porta 7447 -> atacante); o do físico, nenhum.
# (a) perfil desses fluxos; (b) teste causal: RF do D2 retreinado SEM os RP invertidos (e, controle, sem o mesmo número de RP
# normais sorteados): os Benign curtos do D1-r2 ainda viram RoguePublisher? 5 sementes.
import sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import numpy as np, pandas as pd
import ztr as Z
from sklearn.metrics import f1_score

pd.set_option("display.width", 250)
d2, m2 = Z.load("D2-wifi-v6f"); r2, mr = Z.load("D1-r2")
classes = sorted(d2.Attack_Type.unique()); idx = {c: i for i, c in enumerate(classes)}; iB, iR = idx["Benign"], idx["RoguePublisher"]
rp = (d2.Attack_Type == "RoguePublisher").to_numpy(); inv = rp & (m2.src_port.to_numpy() == 7447)
W = pd.read_csv("/root/analise/xai/prep-split20261210/D2-wifi-v6f_zenoh.janelas.csv").set_index("janela")
t0 = W.t_ini_ms.reindex(d2.janela.astype(str)).to_numpy()
P = pd.DataFrame({"inv": inv[rp], "split": d2.split.to_numpy()[rp], "pk": d2.bidirectional_packets.to_numpy()[rp],
                  "dur_ms": d2.bidirectional_duration_ms.to_numpy()[rp], "pos_s": ((d2.t.to_numpy() - t0) / 1000)[rp],
                  "s2d_pk": d2.src2dst_packets.to_numpy()[rp], "d2s_pk": d2.dst2src_packets.to_numpy()[rp],
                  "syn_s2d": d2.src2dst_syn_packets.to_numpy()[rp], "syn_d2s": d2.dst2src_syn_packets.to_numpy()[rp],
                  "janela": d2.janela.to_numpy()[rp]})
print("RP do D2 por orientação: perfil (mediana)"); print(P.groupby("inv")[["pk", "dur_ms", "pos_s", "s2d_pk", "d2s_pk", "syn_s2d", "syn_d2s"]].median().to_string())
print("fluxos RP por janela (normal, invertido):", P.groupby("janela").inv.agg(["size", "sum"]).value_counts().to_dict())
print("RP invertidos, quantis de pacotes e duração:", P[P.inv].pk.quantile([0, .5, 1]).tolist(), P[P.inv].dur_ms.quantile([0, .5, 1]).tolist())
print("RP normais curtos (<1 s):", int(((~P.inv) & (P.dur_ms < 1000)).sum()), "de", int((~P.inv).sum()), "| invertidos curtos:", int((P.inv & (P.dur_ms < 1000)).sum()), "de", int(P.inv.sum()))
for sc in ["D1-v6", "D1-r2", "D3-wifi-v6f"]:
    d, m = Z.load(sc); r = (d.Attack_Type == "RoguePublisher").to_numpy()
    print(sc, "RP invertidos:", int((r & (m.src_port.to_numpy() == 7447)).sum()), "de", int(r.sum()), "| RP < 1 s:", int((r & (d.bidirectional_duration_ms.to_numpy() < 1000)).sum()))

tr = (d2.split == "train").to_numpy(); X = d2[Z.COLS].to_numpy(np.float32); y = d2.Attack_Type.map(idx).to_numpy(np.int32)
Xr = r2[Z.COLS].to_numpy(np.float32); yr = r2.Attack_Type.map(idx).to_numpy()
curto = (yr == iB) & (r2.bidirectional_duration_ms.to_numpy() < 1000) & (r2.bidirectional_packets.to_numpy() <= 60)
rng = np.random.default_rng(0)
n_inv_tr = int((tr & inv).sum()); normal_tr = np.flatnonzero(tr & rp & ~inv)
rows = []
for s in Z.SEEDS:
    for var, keep in [("tudo", tr), ("sem_RP_invertido", tr & ~inv),
                      ("sem_RP_normal_sorteado", tr & ~np.isin(np.arange(len(tr)), rng.choice(normal_tr, n_inv_tr, replace=False)))]:
        import ztr; P_ = dict(Z.T.RF_PARAMS); P_["random_state"] = s
        from sklearn.ensemble import RandomForestClassifier
        m = RandomForestClassifier(**P_).fit(X[keep], y[keep]); p = m.predict(Xr)
        f = f1_score(yr, p, labels=list(range(len(classes))), average=None, zero_division=0)
        rows.append(dict(semente=s, variante=var, n_treino=int(keep.sum()), benign_para_rp=int(((p == iR) & (yr == iB)).sum()),
                         curtos_para_rp=int(((p == iR) & curto).sum()), curtos_certos=int(((p == iB) & curto).sum()),
                         macro=float(f.mean()), Benign=float(f[iB]), RoguePublisher=float(f[iR]), MitM=float(f[idx["MitM"]])))
        Z.log(rows[-1])
R = pd.DataFrame(rows); R.to_csv(f"{Z.OUT}/q2c_rp_invertido.csv", index=False)
print(R.round(4).to_string()); print(R.groupby("variante").mean(numeric_only=True).round(4).to_string())
Z.log("Q2C_FIM")
