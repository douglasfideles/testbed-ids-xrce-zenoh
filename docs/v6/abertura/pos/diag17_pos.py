import pandas as pd, numpy as np
df=pd.read_csv("/root/analise/datasets-limpos/D2-wifi-v6.1/dataset-zenoh.csv",usecols=["Attack_Type","bidirectional_first_seen_ms","dst2src_syn_packets","fatia"])
x=df[df.Attack_Type=="DoS-Heavy"].copy(); x["s"]=x.bidirectional_first_seen_ms//1000
for f,g in x.groupby("fatia"):
    t0=g.s.min(); a=g.groupby(g.s-t0).agg(n=("s","size"),rep=("dst2src_syn_packets",lambda v:int((v>=2).sum())))
    b=a[a.rep>0]; print(f"fatia {f}: janela {int(a.index.max())+1} s, fluxos {len(g)}; segundos com repeticao: {[(int(i),int(r.rep),int(r.n)) for i,r in b.iterrows()][:16]}")
