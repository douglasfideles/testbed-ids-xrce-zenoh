# Diagnóstico posterior: quais fluxos de DiscoveryFlood do D1-r2 (XRCE) o modelo do D3-wifi-v6f chama de Benign (1ª semente, XGBoost, contexto).
import sys, numpy as np, pandas as pd
from pathlib import Path
sys.path.insert(0,"/root/testbed-d2wifi/processing"); import transfer_xai as tx
sys.path.insert(0,"/root/ctx/research/contexto-temporal"); import harness as H
H.PREP=tx.ROOT/"xai"/"prep-ctx-v6"; mod=H.load_idea(Path("/root/ctx/research/contexto-temporal/dos-scan-diag/mods/ds_taxa_so_origem.py"))
S={s:H.Scen(mod,s,"xrce",rules=False) for s in ["D1-r2","D3-wifi-v6f","D1-v6"]}; D={s:H.load(s,"xrce") for s in S}
classes=sorted({c for v in S.values() for c in np.unique(v.label)}); code={c:i for i,c in enumerate(classes)}; seed=20261123
itr=S["D3-wifi-v6f"].rows("","train",20000,seed); m,pr=H.fit("xgb",seed,S["D3-wifi-v6f"].X(itr),np.array([code[c] for c in S["D3-wifi-v6f"].label[itr]]))
r=S["D1-r2"]; i=np.flatnonzero(r.label=="DiscoveryFlood"); p=np.array(classes)[H.predict(m,pr,r.X(i))]
d=D["D1-r2"].iloc[i].copy(); d["pred"]=p
C=["bidirectional_packets","src2dst_packets","dst2src_packets","bidirectional_bytes","bidirectional_duration_ms","bidirectional_max_ps","src_ip","dst_ip","src_port","dst_port"]
pd.set_option("display.width",250)
for k,g in d.groupby("pred"): print("pred",k,len(g)); print(g[C].describe().loc[["min","50%","max"]].round(0).to_string()); print(" src_ip",g.src_ip.value_counts().to_dict()," dst_ip",g.dst_ip.value_counts().to_dict()," dst_port",g.dst_port.value_counts().to_dict())
for s in ["D1-v6","D3-wifi-v6f","D1-r2"]:
    x=D[s][D[s].Attack_Type=="DiscoveryFlood"]; print(s,"DF",len(x),"| pacotes<=10:",int((x.bidirectional_packets<=10).sum()),"| >1000:",int((x.bidirectional_packets>1000).sum()),"| dst_port",x.dst_port.value_counts().head(4).to_dict(),"| src_ip",x.src_ip.value_counts().head(6).to_dict())
