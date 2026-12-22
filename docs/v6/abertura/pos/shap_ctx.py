# Análise posterior (adendo §20 item 3): SHAP (TreeSHAP do XGBoost, pred_contribs) dos modelos XRCE com contexto, 1ª semente.
# Amostra comum: até 400 fluxos por classe do D1-r2. Top-10 por classe e Jaccard contra o modelo do D1-v6.
import sys, json, numpy as np, pandas as pd, xgboost as xgb
from pathlib import Path
sys.path.insert(0, "/root/testbed-d2wifi/processing"); import transfer_xai as tx
sys.path.insert(0, "/root/ctx/research/contexto-temporal"); import harness as H
H.PREP = tx.ROOT/"xai"/"prep-ctx-v6"
mod = H.load_idea(Path("/root/ctx/research/contexto-temporal/dos-scan-diag/mods/ds_taxa_so_origem.py"))
names=["D1-v6","D1-r2","D2-wifi-v6f","D3-wifi-v6f"]; seed=20261123
S={s:H.Scen(mod,s,"xrce",rules=False) for s in names}
classes=sorted({c for v in S.values() for c in np.unique(v.label)}); code={c:i for i,c in enumerate(classes)}
feat=tx.base_features("xrce")+S["D1-r2"].cols
r=S["D1-r2"]; rng=np.random.default_rng(seed)
idx=np.sort(np.concatenate([rng.choice(np.flatnonzero(r.label==c),min(400,int((r.label==c).sum())),replace=False) for c in classes]))
Xs=r.X(idx); ys=r.label[idx]; top={}
for s in names:
    itr=S[s].rows("","train",20000,seed); y=np.array([code[c] for c in S[s].label[itr]])
    m,present=H.fit("xgb",seed,S[s].X(itr),y); assert len(present)==len(classes)
    c=m.get_booster().predict(xgb.DMatrix(Xs),pred_contribs=True)[:,:,:-1]
    top[s]={cl:[feat[j] for j in np.argsort(-np.abs(c[ys==cl,k,:]).mean(0))[:10]] for k,cl in enumerate(classes)}
rows=[]
for s in names[1:]:
    for cl in classes:
        a,b=set(top["D1-v6"][cl]),set(top[s][cl]); rows.append(dict(par=f"D1-v6x{s}",classe=cl,jaccard=len(a&b)/len(a|b),comuns=", ".join(sorted(a&b))))
j=pd.DataFrame(rows); j.to_csv("/root/analise/v6-abertura/pos/shap_ctx_jaccard.csv",index=False)
json.dump(top,open("/root/analise/v6-abertura/pos/shap_ctx_top10.json","w"),indent=1)
print(j.pivot(index="classe",columns="par",values="jaccard").round(2).to_string()); print(j.groupby("par").jaccard.mean().round(3).to_string())
for cl in ["MitM","Scan","DoS-Light","DiscoveryFlood"]: print(cl, {s:top[s][cl][:5] for s in names})
