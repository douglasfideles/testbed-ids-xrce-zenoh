# Análise posterior (adendo §20): Jaccard do top-10 SHAP com 5 sementes (XGBoost, pred_contribs), amostra comum do D1-r2 (até 400 por classe).
# XRCE: features de fluxo + 19 de contexto (harness). Zenoh: conjunto A, DoS unido (XAI_MERGE_DOS=1 no ambiente).
import sys, numpy as np, pandas as pd, xgboost as xgb
from pathlib import Path
from sklearn.utils.class_weight import compute_sample_weight
sys.path.insert(0,"/root/testbed-d2wifi/processing"); import transfer_xai as tx
sys.path.insert(0,"/root/ctx/research/contexto-temporal"); import harness as H
SC=["D1-v6","D1-r2","D2-wifi-v6f","D3-wifi-v6f"]; SE=[20261123,1,2,3,4]; rows=[]
def jac(top,proto,seed):
    for s in SC[1:]:
        for cl in top["D1-v6"]:
            a,b=set(top["D1-v6"][cl]),set(top[s][cl]); rows.append(dict(protocolo=proto,semente=seed,par=f"D1-v6x{s}",classe=cl,jaccard=len(a&b)/len(a|b)))
which=sys.argv[1]
if which=="xrce":
    H.PREP=tx.ROOT/"xai"/"prep-ctx-v6"; mod=H.load_idea(Path("/root/ctx/research/contexto-temporal/dos-scan-diag/mods/ds_taxa_so_origem.py"))
    S={s:H.Scen(mod,s,"xrce",rules=False) for s in SC}; classes=sorted({c for v in S.values() for c in np.unique(v.label)}); code={c:i for i,c in enumerate(classes)}
    feat=tx.base_features("xrce")+S["D1-r2"].cols; r=S["D1-r2"]; rng=np.random.default_rng(20261123)
    idx=np.sort(np.concatenate([rng.choice(np.flatnonzero(r.label==c),min(400,int((r.label==c).sum())),replace=False) for c in classes])); Xs=r.X(idx); ys=r.label[idx]
    for seed in SE:
        top={}
        for s in SC:
            itr=S[s].rows("","train",20000,seed); m,_=H.fit("xgb",seed,S[s].X(itr),np.array([code[c] for c in S[s].label[itr]]))
            c=m.get_booster().predict(xgb.DMatrix(Xs),pred_contribs=True)[:,:,:-1]
            top[s]={cl:[feat[j] for j in np.argsort(-np.abs(c[ys==cl,k,:]).mean(0))[:10]] for k,cl in enumerate(classes)}
        jac(top,"xrce",seed); print("xrce",seed,flush=True)
else:
    cols=tx.feature_sets("zenoh")["A"]; D={s:tx.load_prep(s,"zenoh") for s in SC}; classes=sorted(D["D1-v6"].Attack_Type.unique()); code={c:i for i,c in enumerate(classes)}
    r=D["D1-r2"]; lab=r.Attack_Type.to_numpy(); rng=np.random.default_rng(20261123)
    idx=np.sort(np.concatenate([rng.choice(np.flatnonzero(lab==c),min(400,int((lab==c).sum())),replace=False) for c in classes])); Xs=r.iloc[idx][cols].to_numpy(np.float32); ys=lab[idx]
    for seed in SE:
        top={}
        for s in SC:
            d=D[s][D[s].split=="train"]; y=d.Attack_Type.map(code).to_numpy(np.int32)
            m=xgb.XGBClassifier(num_class=len(classes),**{**tx.XGB_PARAMS,"random_state":seed}); m.fit(d[cols].to_numpy(np.float32),y,sample_weight=compute_sample_weight("balanced",y).astype(np.float32))
            c=m.get_booster().predict(xgb.DMatrix(Xs),pred_contribs=True)[:,:,:-1]
            top[s]={cl:[cols[j] for j in np.argsort(-np.abs(c[ys==cl,k,:]).mean(0))[:10]] for k,cl in enumerate(classes)}
        jac(top,"zenoh",seed); print("zenoh",seed,flush=True)
o=pd.DataFrame(rows); o.to_csv(f"/root/analise/v6-abertura/pos/shap5_{which}.csv",index=False)
g=o.groupby(["par","semente"]).jaccard.mean().unstack(); print(g.round(3).to_string()); print(g.mean(1).round(3).to_string(), g.std(1).round(3).to_string())
