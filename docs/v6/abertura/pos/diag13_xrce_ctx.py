# Diagnóstico posterior (adendo §20 itens 6b e 6c): XRCE com contexto temporal, 1ª semente, XGBoost.
import os, sys, numpy as np, pandas as pd
from pathlib import Path
sys.path.insert(0, "/root/testbed-d2wifi/processing"); import transfer_xai as tx
sys.path.insert(0, "/root/ctx/research/contexto-temporal"); import harness as H
H.PREP = tx.ROOT/"xai"/"prep-ctx-v6"
mod = H.load_idea(Path("/root/ctx/research/contexto-temporal/dos-scan-diag/mods/ds_taxa_so_origem.py"))
names = ["D1-v6","D1-r2","D3-wifi-v6f"]
S = {s: H.Scen(mod, s, "xrce", rules=False) for s in names}
D = {s: H.load(s,"xrce") for s in names}
classes = sorted({c for v in S.values() for c in np.unique(v.label)}); code={c:i for i,c in enumerate(classes)}
Y = {s: np.array([code[c] for c in v.label]) for s,v in S.items()}
seed=20261123
def model(tr):
    itr=S[tr].rows("","train",20000,seed); return H.fit("xgb",seed,S[tr].X(itr),Y[tr][itr])
allr=S["D1-r2"].rows("","all",None,seed); Xr=S["D1-r2"].X(allr); yr=Y["D1-r2"][allr]
feat = tx.base_features("xrce")+S["D1-r2"].cols
for tr in ["D3-wifi-v6f","D1-v6"]:
    m,present=model(tr); p=H.predict(m,present,Xr)
    cm=pd.crosstab(pd.Series(np.array(classes)[yr],name="real"),pd.Series(np.array(classes)[p],name="pred")); print("treino",tr); print(cm.to_string())
    if tr=="D3-wifi-v6f":
        df=D["D1-r2"].iloc[allr].reset_index(drop=True); df["pred"]=np.array(classes)[p]
        fp=df[(df.pred=="DiscoveryFlood")&(df.Attack_Type!="DiscoveryFlood")]
        print("falsos DiscoveryFlood:",len(fp), fp.Attack_Type.value_counts().to_dict(), "janelas", fp.janela.value_counts().head(6).to_dict())
        cols=["bidirectional_packets","bidirectional_bytes","bidirectional_duration_ms","src_port","dst_port","src_ip","dst_ip","l4"]
        print(fp[cols].value_counts().head(8).to_string())
        tdf=df[df.Attack_Type=="DiscoveryFlood"]; print("DF reais no D1-r2:"); print(tdf[cols[:3]+["dst_port","l4"]].describe().loc[["min","50%","max"]].to_string())
    if tr=="D1-v6":
        imp=pd.Series(m.feature_importances_,index=feat).sort_values(ascending=False); print("importancia (gain) top 12:"); print(imp.head(12).round(4).to_string())
# 6c: MitM
for s in ["D1-v6","D1-r2"]:
    d=D[s]; mm=d[d.Attack_Type=="MitM"]
    print(s,"MitM",len(mm),"src_ip",mm.src_ip.value_counts().to_dict(),"dst_ip",mm.dst_ip.value_counts().to_dict(),"l4",mm.l4.value_counts().to_dict(),"dst_port",mm.dst_port.value_counts().head(4).to_dict())
    ips=set(mm.src_ip); o=d[d.src_ip.isin(ips)&(d.Attack_Type!="MitM")]; print("  outras classes com a mesma origem:",o.Attack_Type.value_counts().to_dict())
    fv=pd.DataFrame(S[s].fv,columns=S[s].cols); fv["cls"]=d.Attack_Type.to_numpy(); fv["src"]=d.src_ip.to_numpy()
    sub=fv[fv.src.isin(ips)&fv.cls.isin(["MitM","Benign"])]
    print(sub.groupby("cls")[S[s].cols].median().T.to_string())
