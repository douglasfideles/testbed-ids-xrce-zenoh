#!/usr/bin/env python3
"""Trilha xrce-contexto, pergunta 5 (análise POSTERIOR): por que o XGBoost do D3-wifi-v6f chama de Benign os
DiscoveryFlood grandes do D1-r2. Mesmo preparo e mesmas features da abertura (contexto sobre o cenário inteiro),
1ª semente, corte 20.000/janela (reproduz o modelo do diag13/diag18).

Saídas (pasta --out): quantis.csv, ks_df_grande.csv, shap_42.csv, contrafactual.csv, sobreposicao.csv, diag_df.json
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import numpy as np
import pandas as pd

sys.path.insert(0, "/root/testbed-d2wifi/processing")
import transfer_xai as tx  # noqa: E402

CT = Path("/root/ctx/research/contexto-temporal")
sys.path.insert(0, str(CT))
import harness as H  # noqa: E402

H.PREP = tx.ROOT / "xai" / "prep-ctx-v6"
MOD = CT / "dos-scan-diag" / "mods" / "ds_taxa_so_origem.py"
SEED = 20261123
GRANDE = 1000


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", type=Path, required=True)
    a = ap.parse_args()
    a.out.mkdir(parents=True, exist_ok=True)
    from scipy.stats import ks_2samp
    import xgboost as xgb
    mod = H.load_idea(MOD)
    names = ["D1-v6", "D1-r2", "D2-wifi-v6f", "D3-wifi-v6f"]
    S = {s: H.Scen(mod, s, "xrce", rules=False) for s in names}
    feat = tx.base_features("xrce") + S["D1-r2"].cols
    classes = sorted({c for v in S.values() for c in np.unique(v.label)})
    code = {c: i for i, c in enumerate(classes)}
    Y = {s: np.array([code[c] for c in v.label], dtype=np.int32) for s, v in S.items()}
    pk = feat.index("bidirectional_packets")
    out = {}

    # 1. quantis por grupo
    q = [0.01, 0.1, 0.5, 0.9, 0.99]
    rows = []
    grp = {}
    for s in names:
        Xa = S[s].X(np.arange(len(S[s].label)))
        isdf = S[s].label == "DiscoveryFlood"
        g = {"DF_grande": isdf & (Xa[:, pk] > GRANDE), "DF_pequeno": isdf & (Xa[:, pk] <= GRANDE),
             "Benign": S[s].label == "Benign",
             "Benign_treino": (S[s].label == "Benign") & (S[s].split == "train"),
             "DF_grande_treino": isdf & (Xa[:, pk] > GRANDE) & (S[s].split == "train")}
        grp[s] = g
        for gn, m in g.items():
            if not m.any():
                continue
            qq = np.quantile(Xa[m], q, axis=0)
            for j, f in enumerate(feat):
                rows.append(dict(cenario=s, grupo=gn, n=int(m.sum()), feature=f,
                                 **{f"p{int(x * 100)}": float(qq[i, j]) for i, x in enumerate(q)},
                                 min=float(Xa[m][:, j].min()), max=float(Xa[m][:, j].max())))
        out[f"n_{s}"] = {gn: int(m.sum()) for gn, m in g.items()}
    pd.DataFrame(rows).to_csv(a.out / "quantis.csv", index=False)

    # 2. KS dos DF grandes contra o D1-r2
    ref = S["D1-r2"].X(np.flatnonzero(grp["D1-r2"]["DF_grande"]))
    ks = []
    for s in ["D1-v6", "D2-wifi-v6f", "D3-wifi-v6f"]:
        o = S[s].X(np.flatnonzero(grp[s]["DF_grande"]))
        for j, f in enumerate(feat):
            ks.append(dict(cenario=s, feature=f, ks=float(ks_2samp(o[:, j], ref[:, j]).statistic)))
    ksd = pd.DataFrame(ks).pivot(index="feature", columns="cenario", values="ks")
    ksd.to_csv(a.out / "ks_df_grande.csv")

    # 3. modelos XGBoost (1ª semente, corte 20.000) e SHAP nos DF do D1-r2
    r = S["D1-r2"]
    idf = np.flatnonzero(r.label == "DiscoveryFlood")
    Xdf = r.X(idf)
    grande = Xdf[:, pk] > GRANDE
    models = {}
    pred_all = {}
    for tr in ["D3-wifi-v6f", "D2-wifi-v6f", "D1-v6"]:
        itr = S[tr].rows("", "train", 20000, SEED)
        m, present = H.fit("xgb", SEED, S[tr].X(itr), Y[tr][itr])
        models[tr] = (m, present)
        p = np.array(classes)[H.predict(m, present, Xdf)]
        pred_all[tr] = p
        out[f"pred_DF_D1r2_{tr}"] = pd.Series(p).value_counts().to_dict()
        out[f"pred_DF_D1r2_grande_{tr}"] = pd.Series(p[grande]).value_counts().to_dict()
    p3 = pred_all["D3-wifi-v6f"]
    err = (p3 == "Benign")
    ok_g = (p3 == "DiscoveryFlood") & grande
    out["n_err_benign"] = int(err.sum())
    out["n_err_benign_grandes"] = int((err & grande).sum())
    out["n_grandes_acertados"] = int(ok_g.sum())
    out["pacotes_err"] = [float(x) for x in np.quantile(Xdf[err, pk], [0, 0.5, 1])] if err.any() else None
    out["pacotes_grandes_ok"] = [float(x) for x in np.quantile(Xdf[ok_g, pk], [0, 0.5, 1])] if ok_g.any() else None
    sh = []
    for tr, (m, present) in models.items():
        cb = m.get_booster().predict(xgb.DMatrix(Xdf), pred_contribs=True)   # (n, n_class, n_feat+1)
        loc = {classes[c]: i for i, c in enumerate(present)}
        dB = cb[:, loc["Benign"], :-1] - cb[:, loc["DiscoveryFlood"], :-1]   # >0 empurra para Benign
        for j, f in enumerate(feat):
            sh.append(dict(modelo=tr, feature=f, err42=float(dB[err, j].mean()) if err.any() else np.nan,
                           grandes_ok=float(dB[ok_g, j].mean()) if ok_g.any() else np.nan,
                           pequenos=float(dB[~grande, j].mean())))
    shd = pd.DataFrame(sh)
    shd.to_csv(a.out / "shap_42.csv", index=False)
    top = shd[shd.modelo == "D3-wifi-v6f"].sort_values("err42", ascending=False).head(12)
    out["shap_top_D3_err42"] = top[["feature", "err42", "grandes_ok"]].round(4).to_dict("records")

    # 4. contrafactual: troca feature a feature (e as k primeiras juntas) pela mediana dos DF grandes de treino do D3
    m3, pr3 = models["D3-wifi-v6f"]
    d3 = S["D3-wifi-v6f"]
    med = np.median(d3.X(np.flatnonzero(grp["D3-wifi-v6f"]["DF_grande_treino"])), axis=0)
    medr = np.median(Xdf[err], axis=0) if err.any() else None
    cf = []
    Xe = Xdf[err]
    order = list(top.feature)
    for k, f in enumerate(order):
        j = feat.index(f)
        Z = Xe.copy(); Z[:, j] = med[j]
        p1 = np.array(classes)[H.predict(m3, pr3, Z)]
        Zk = Xe.copy(); Zk[:, [feat.index(g) for g in order[:k + 1]]] = med[[feat.index(g) for g in order[:k + 1]]]
        pk_ = np.array(classes)[H.predict(m3, pr3, Zk)]
        cf.append(dict(feature=f, valor_42_mediana=float(medr[j]), mediana_DFgrande_D3=float(med[j]),
                       vira_DF_so_esta=int((p1 == "DiscoveryFlood").sum()),
                       vira_DF_ate_esta=int((pk_ == "DiscoveryFlood").sum())))
    # só as 33 por fluxo e só as 19 de contexto
    for nome, js in [("todas_33_fluxo", range(33)), ("todas_19_contexto", range(33, len(feat)))]:
        Z = Xe.copy(); js = list(js); Z[:, js] = med[js]
        cf.append(dict(feature=nome, vira_DF_so_esta=int((np.array(classes)[H.predict(m3, pr3, Z)] == "DiscoveryFlood").sum())))
    pd.DataFrame(cf).to_csv(a.out / "contrafactual.csv", index=False)

    # 5. sobreposição: fluxos de treino por classe na caixa [min, max] dos 42 nas 3 features de maior contribuição
    box = order[:3]
    sob = []
    for s in names:
        itr = np.flatnonzero(S[s].split == "train")
        Xt = S[s].X(itr)
        inside = np.ones(len(itr), dtype=bool)
        for f in box:
            j = feat.index(f)
            inside &= (Xt[:, j] >= Xe[:, j].min()) & (Xt[:, j] <= Xe[:, j].max())
        vc = pd.Series(S[s].label[itr][inside]).value_counts().to_dict()
        sob.append(dict(cenario=s, caixa=" & ".join(box), **{f"n_{k}": int(v) for k, v in vc.items()}))
    pd.DataFrame(sob).to_csv(a.out / "sobreposicao.csv", index=False)
    out["caixa"] = box
    (a.out / "diag_df.json").write_text(json.dumps(out, ensure_ascii=False, indent=1, default=float))
    print(json.dumps(out, ensure_ascii=False, indent=1, default=float))
    print("top SHAP D3 err42:\n", top.to_string())
    print("contrafactual:\n", pd.DataFrame(cf).to_string())
    print("sobreposicao:\n", pd.DataFrame(sob).to_string())
    print("KS DF grandes x D1-r2 (maiores no D3):\n", ksd.sort_values("D3-wifi-v6f", ascending=False).head(15).round(3).to_string())
    print("DIAG_DF_FIM")


if __name__ == "__main__":
    main()
