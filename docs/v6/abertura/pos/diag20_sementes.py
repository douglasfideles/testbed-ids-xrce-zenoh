# Diagnóstico posterior (14/12, pedido pelo painel): os DoS emulados que o modelo do D1-v6 chama de Benign,
# POR SEMENTE do modelo: quantos, em que segundo da janela, com quantos SYN-ACK e que duração; macro sem os 5 primeiros s.
import sys, numpy as np, pandas as pd
sys.path.insert(0,"/root/testbed-d2wifi/processing"); import transfer_xai as T
from xgboost import XGBClassifier
from sklearn.ensemble import RandomForestClassifier
from sklearn.utils.class_weight import compute_sample_weight
from sklearn.metrics import f1_score
cols=T.feature_sets("zenoh")["A"]; tr=T.load_prep("D1-v6","zenoh"); classes=sorted(tr.Attack_Type.unique()); idx={c:i for i,c in enumerate(classes)}
d=tr[tr.split=="train"]; y=d.Attack_Type.map(idx).to_numpy(np.int32); X=d[cols].to_numpy(np.float32)
ms={}
m=XGBClassifier(num_class=len(classes),**T.XGB_PARAMS); m.fit(X,y,sample_weight=compute_sample_weight("balanced",y).astype(np.float32)); ms["XGB"]=m
m=RandomForestClassifier(**T.RF_PARAMS); m.fit(X,y); ms["RF"]=m
print("semente do modelo",T.MODEL_SEED)
for sc in ["D2-wifi-v6f","D3-wifi-v6f"]:
    df=T.load_prep(sc,"zenoh"); raw=pd.read_csv(f"/root/analise/datasets-limpos/{sc}/dataset-zenoh.csv",usecols=["bidirectional_first_seen_ms","dst2src_syn_packets","bidirectional_duration_ms","bidirectional_packets"]); assert len(df)==len(raw)
    df=df.assign(t=raw.bidirectional_first_seen_ms.to_numpy(),sa=raw.dst2src_syn_packets.to_numpy(),dur=raw.bidirectional_duration_ms.to_numpy(),pk=raw.bidirectional_packets.to_numpy()); te=df[df.split!="train"].copy()
    te["pos"]=(te.t-te.groupby("janela").t.transform("min"))/1000
    dos=te[te.Attack_Type=="DoS"]
    print(sc,"| DoS de teste por SYN-ACK:",dos.sa.value_counts().sort_index().to_dict(),"| DoS com SYN-ACK>=2 nos 5 primeiros s:",int(((dos.sa>=2)&(dos.pos<5)).sum()),"de",int((dos.sa>=2).sum()))
    for nm,m in ms.items():
        te["p"]=np.array(classes)[m.predict(te[cols].to_numpy(np.float32))]
        bad=te[(te.Attack_Type=="DoS")&(te.p=="Benign")]
        print("  ",nm,"DoS->Benign",len(bad),"| SYN-ACK:",bad.sa.value_counts().sort_index().to_dict(),"| pacotes:",bad.pk.value_counts().sort_index().to_dict(),"| duracao s (min/med/max):",round(bad.dur.min()/1000,2),round(bad.dur.median()/1000,2),round(bad.dur.max()/1000,2),"| pos s (min/med/max):",round(bad.pos.min(),1),round(bad.pos.median(),1),round(bad.pos.max(),1),"| nos 5 primeiros s:",int((bad.pos<5).sum()))
        f=lambda q:(round(f1_score(q.Attack_Type,q.p,labels=classes,average="macro",zero_division=0),4),round(f1_score(q.Attack_Type,q.p,labels=["Benign"],average="macro",zero_division=0),4))
        keep=te[~((te.Attack_Type=="DoS")&(te.pos<5))]
        print("     macro e F1 Benign: tudo",f(te),"| sem os 5 primeiros s das janelas de DoS",f(keep),"| tirados",len(te)-len(keep))
