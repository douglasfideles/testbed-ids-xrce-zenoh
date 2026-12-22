import pandas as pd, numpy as np, sys
res={}
for name in sys.argv[1:]:
    p=f"/root/analise/datasets-sem-ruido/{name}/dataset-zenoh.csv"
    parts=[]
    for ch in pd.read_csv(p,usecols=["Attack_Type","src2dst_min_piat_ms","bidirectional_first_seen_ms"],chunksize=1_000_000):
        d=ch[ch["Attack_Type"]=="DoS-Heavy"]
        parts.append(pd.DataFrame({"t":d["bidirectional_first_seen_ms"].values,"le1":(d["src2dst_min_piat_ms"].values<=1)}))
    d=pd.concat(parts).sort_values("t")
    w=(d["t"].diff()>600_000).cumsum()
    g=d.groupby(w)["le1"].agg(["mean","size"])
    g=g[g["size"]>1000]
    f=(g["mean"]*100).values
    res[name]=f
    print(name,"janelas",len(f),"media %.2f dp %.2f min %.2f max %.2f"%(f.mean(),f.std(ddof=1),f.min(),f.max()))
    print("  ",np.round(f,1).tolist())
a,b=res.get("D2-wifi-v6"),res.get("D2-wifi-v6.1")
if a is not None and b is not None:
    from scipy import stats
    print("Mann-Whitney v6 x v6.1:",stats.mannwhitneyu(a,b))
    if len(a)==len(b): print("pareado (mesma janela do cronograma): dif media %.2f; Wilcoxon"%(b-a).mean(),stats.wilcoxon(a,b), "janelas com v6.1>v6:",int((b>a).sum()),"de",len(a))
