"""P3: o que são os UdpDos do XRCE que os modelos do §19 mandam para EntityFlood, FragmentAbuse ou DiscoveryPoison.
Refaz os modelos de 8 classes da 1ª semente (mesmo protocolo do §19), confere com as matrizes da abertura e mede os fluxos."""
import json

import numpy as np
import pandas as pd

from nsb_lib import DSROOT, OUT, T, fit, load, log, xy

proto = "xrce"
P, E = "D1-proto", "NetSecBed-wifi-v6f"
S = 20261123
cols = T.feature_sets(proto)["A"]
META = ["src_ip", "dst_ip", "src_mac", "src_port", "dst_port", "bidirectional_first_seen_ms", "bidirectional_last_seen_ms",
        "src2dst_packets", "dst2src_packets", "id"]
d, raw = {}, {}
for s in (P, E):
    d[s] = load(s, proto).reset_index(drop=True)
    r = pd.read_csv(DSROOT / s / f"dataset-{proto}.csv", usecols=META + ["Attack_Type", "bidirectional_packets",
                                                                          "bidirectional_bytes"], low_memory=False)
    assert len(r) == len(d[s])
    assert (r.Attack_Type.astype(str).to_numpy() == d[s].Attack_Type.astype(str).to_numpy()).all()
    assert np.allclose(r.bidirectional_packets.to_numpy(), d[s].bidirectional_packets.to_numpy())
    assert np.allclose(r.bidirectional_bytes.to_numpy(), d[s].bidirectional_bytes.to_numpy())
    raw[s] = r
classes = sorted(d[P].Attack_Type.unique())
assert classes == sorted(d[E].Attack_Type.unique()) and len(classes) == 8
idx = {c: i for i, c in enumerate(classes)}
arch = json.loads(open("/root/analise/v6-abertura/netsecbed-xrce/seed-20261123/matrizes_confusao.json").read())
lab = {"xgb": "XGBoost", "rf": "RandomForest"}
pred = {}   # (modelo, treino, teste) -> previsões no teste do split
conf = {}
for tr in (P, E):
    m_tr = d[tr].split == "train"
    Xtr, ytr, _ = xy(d[tr][m_tr], cols, idx)
    for mod in ("xgb", "rf"):
        m = fit(mod, Xtr, ytr, S, len(classes))
        for te in (P, E):
            m_te = d[te].split == "test"
            Xte, yte, _ = xy(d[te][m_te], cols, idx)
            p = np.argmax(m.predict_proba(Xte), axis=1)
            pred[(mod, tr, te)] = pd.Series(p, index=d[te].index[m_te])
            from sklearn.metrics import confusion_matrix
            cm = confusion_matrix(yte, p, labels=list(range(len(classes)))).tolist()
            a = arch[f"xrce|{lab[mod]}|{tr}->{te}|A"]["cm"]
            conf[f"{mod}|{tr}->{te}"] = dict(igual_abertura=cm == a, cm=cm)
            log(f"{mod} {tr}->{te} igual à abertura: {cm == a}")
        del m
# ---- fluxos UdpDos do teste e onde cada modelo os põe
rep = dict(conferencia=conf, classes=classes, grupos={})
U = "XRCE-UdpDos"
for te in (P, E):
    dt, rt = d[te], raw[te]
    ut = dt.index[(dt.split == "test") & (dt.Attack_Type == U)]
    tab = rt.loc[ut, META + ["bidirectional_packets", "bidirectional_bytes"]].copy()
    for c in cols:
        tab[c] = dt.loc[ut, c].to_numpy()
    tab["janela"] = dt.loc[ut, "janela"].to_numpy()
    w = rt.loc[dt.Attack_Type == U].groupby(dt.loc[dt.Attack_Type == U, "janela"])["bidirectional_first_seen_ms"]
    t0, t1 = w.min(), w.max()
    tab["t_desde_inicio_s"] = (tab.bidirectional_first_seen_ms - tab.janela.map(t0)) / 1000
    tab["t_ate_fim_s"] = (tab.janela.map(t1) - tab.bidirectional_first_seen_ms) / 1000
    for (mod, tr, te2), p in pred.items():
        if te2 == te:
            tab[f"pred_{mod}_{tr}"] = [classes[i] for i in p.loc[ut]]
    tab.to_parquet(OUT / f"s3_udpdos_teste_{te}.parquet")
    pc = [c for c in tab.columns if c.startswith("pred_")]
    tab["algum_erro"] = (tab[pc] != U).any(axis=1)
    def perfil(g):
        return dict(fluxos=len(g), src_ip=g.src_ip.value_counts().head(4).to_dict(), dst_ip=g.dst_ip.value_counts().head(3).to_dict(),
                    dst_port=g.dst_port.value_counts().head(3).to_dict(),
                    src_port_unicas=int(g.src_port.nunique()),
                    pacotes=g.bidirectional_packets.describe().round(2).to_dict(),
                    bytes=g.bidirectional_bytes.describe().round(1).to_dict(),
                    src2dst_pk=g.src2dst_packets.value_counts().head(4).to_dict(), dst2src_pk=g.dst2src_packets.value_counts().head(4).to_dict(),
                    duracao_ms=g.bidirectional_duration_ms.describe().round(1).to_dict(),
                    mean_ps=g.bidirectional_mean_ps.describe().round(1).to_dict(),
                    t_desde_inicio_s=g.t_desde_inicio_s.describe().round(1).to_dict(),
                    t_ate_fim_s=g.t_ate_fim_s.describe().round(1).to_dict(),
                    janelas=g.janela.value_counts().to_dict(),
                    vetores_distintos=int(g[cols].drop_duplicates().shape[0]))
    grp = {"certos_todos": tab[~tab.algum_erro]}
    for p_ in pc:
        for c in sorted(set(tab[p_]) - {U}):
            grp[f"{p_}={c}"] = tab[tab[p_] == c]
    rep["grupos"][te] = {k: perfil(g) for k, g in grp.items()}
    # sobreposição entre conjuntos de erro
    sets = {k: set(g.index) for k, g in grp.items() if k != "certos_todos"}
    rep["grupos"][te]["_sobreposicao"] = {f"{a}&{b}": len(sets[a] & sets[b]) for a in sets for b in sets if a < b}
    rep["grupos"][te]["_padrao_previsoes"] = tab[tab.algum_erro].groupby(pc).size().sort_values(ascending=False).head(12).reset_index().to_dict("records")
    log(te, {k: len(g) for k, g in grp.items()})
# ---- vetores idênticos e vizinho mais próximo nos treinos
def h(df):
    return pd.util.hash_pandas_object(df[cols].round(4), index=False).to_numpy()
trh = {}
for tr in (P, E):
    m_tr = d[tr].split == "train"
    trh[tr] = pd.DataFrame({"h": h(d[tr][m_tr]), "c": d[tr].loc[m_tr, "Attack_Type"].to_numpy()})
from sklearn.neighbors import NearestNeighbors
viz = {}
for te in (P, E):
    tab = pd.read_parquet(OUT / f"s3_udpdos_teste_{te}.parquet")
    pc = [c for c in tab.columns if c.startswith("pred_")]
    err = tab[(tab[pc] != U).any(axis=1)].copy()
    err["h"] = h(err)
    out = {}
    for tr in (P, E):
        cnt = trh[tr].groupby(["h", "c"]).size().unstack(fill_value=0)
        hit = cnt.reindex(err.h.unique()).fillna(0)
        out[f"identicos_no_treino_{tr}"] = dict(
            vetores_distintos_errados=int(err.h.nunique()),
            vetores_com_identico_no_treino=int((hit.sum(axis=1) > 0).sum()),
            fluxos_treino_identicos_por_classe={c: int(v) for c, v in hit.sum().items() if v > 0},
            fluxos_errados_com_identico_por_classe={c: int(err.h.map(hit[c]).gt(0).sum()) for c in hit.columns if hit[c].sum() > 0})
        # 1-NN em log1p padronizado pelo treino
        m_tr = d[tr].split == "train"
        Xtr = np.log1p(np.clip(d[tr].loc[m_tr, cols].to_numpy(np.float64), 0, None))
        mu, sd = Xtr.mean(0), Xtr.std(0) + 1e-9
        nn = NearestNeighbors(n_neighbors=5).fit((Xtr - mu) / sd)
        Xq = (np.log1p(np.clip(err[cols].to_numpy(np.float64), 0, None)) - mu) / sd
        dist, ind = nn.kneighbors(Xq)
        ytr = d[tr].loc[m_tr, "Attack_Type"].to_numpy()
        err[f"nn1_{tr}"] = ytr[ind[:, 0]]
        err[f"nn1d_{tr}"] = dist[:, 0]
        err[f"nn5maj_{tr}"] = [pd.Series(ytr[r]).value_counts().index[0] for r in ind]
        for p_ in pc:
            if p_.endswith(tr):
                out[f"{p_}_vs_nn1_{tr}"] = pd.crosstab(err[p_], err[f"nn1_{tr}"]).to_dict()
                out[f"{p_}_vs_nn5_{tr}"] = pd.crosstab(err[p_], err[f"nn5maj_{tr}"]).to_dict()
        out[f"dist_nn1_{tr}"] = err[f"nn1d_{tr}"].describe().round(4).to_dict()
    err.drop(columns=["h"]).to_parquet(OUT / f"s3_udpdos_errados_{te}.parquet")
    viz[te] = out
rep["vizinhanca"] = viz
# ---- perfil das classes de destino no treino (para comparar)
dest = {}
for tr in (P, E):
    m_tr = d[tr].split == "train"
    for c in ("XRCE-EntityFlood", "XRCE-FragmentAbuse", "XRCE-DiscoveryPoison", U):
        g = d[tr][m_tr & (d[tr].Attack_Type == c)]
        rg = raw[tr].loc[g.index]
        dest[f"{tr}|{c}"] = dict(fluxos=len(g), dst_port=rg.dst_port.value_counts().head(3).to_dict(),
                                 src_ip=rg.src_ip.value_counts().head(3).to_dict(),
                                 pacotes=g.bidirectional_packets.describe().round(2).to_dict(),
                                 bytes=g.bidirectional_bytes.describe().round(1).to_dict(),
                                 duracao_ms=g.bidirectional_duration_ms.describe().round(1).to_dict(),
                                 mean_ps=g.bidirectional_mean_ps.describe().round(1).to_dict())
rep["classes_destino_treino"] = dest
(OUT / "s3_udpdos.json").write_text(json.dumps(rep, ensure_ascii=False, indent=1, default=str))
log("S3_FIM")
