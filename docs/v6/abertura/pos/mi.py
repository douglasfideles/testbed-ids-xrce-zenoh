# Análise posterior (adendo §20 item 5): informação mútua feature × alvo um-contra-o-resto por classe, só janelas de treino,
# até 150 fluxos por bloco de 3 h e classe, 5 sementes; Jaccard do top-10 (só MI>0) entre datasets. Features de fluxo (conj. A).
import sys, numpy as np, pandas as pd
from sklearn.feature_selection import mutual_info_classif
sys.path.insert(0,"/root/testbed-d2wifi/processing"); import transfer_xai as T
SE=[20261123,1,2,3,4]; out=[]
for proto in ["xrce","zenoh"]:
    cols=T.feature_sets(proto)["A"]; tops={}
    for sc in ["D1-v6","D1-r2","D2-wifi-v6f","D3-wifi-v6f"]:
        raw=pd.read_csv(f"/root/analise/datasets-limpos/{sc}/dataset-{proto}.csv",usecols=["bidirectional_first_seen_ms"])
        df=T.load_prep(sc,proto); assert len(df)==len(raw)
        df=df.assign(bl=((raw.bidirectional_first_seen_ms-raw.bidirectional_first_seen_ms.min())//10_800_000).to_numpy())
        df=df[df.split=="train"]; classes=sorted(df.Attack_Type.unique()); mi={c:[] for c in classes}
        for s in SE:
            sm=df.sample(frac=1,random_state=s).groupby(["bl","Attack_Type"]).head(150)
            X=sm[cols].to_numpy(np.float32)
            for c in classes: mi[c].append(mutual_info_classif(X,(sm.Attack_Type==c).to_numpy(),random_state=s))
        tops[sc]={c:[cols[i] for i in np.argsort(-np.mean(mi[c],0))[:10] if np.mean(mi[c],0)[i]>0] for c in classes}
        print(proto,sc,"ok",flush=True)
    for sc in ["D1-r2","D2-wifi-v6f","D3-wifi-v6f"]:
        for c in tops["D1-v6"]:
            a,b=set(tops["D1-v6"][c]),set(tops[sc][c]); out.append(dict(protocolo=proto,par=f"D1-v6x{sc}",classe=c,jaccard=len(a&b)/max(1,len(a|b))))
o=pd.DataFrame(out); o.to_csv("/root/analise/v6-abertura/pos/mi_jaccard.csv",index=False)
print(o.pivot_table(index=["protocolo","classe"],columns="par",values="jaccard").round(2).to_string()); print(o.groupby(["protocolo","par"]).jaccard.mean().round(3).to_string())
