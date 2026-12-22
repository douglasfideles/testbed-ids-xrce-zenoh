import pandas as pd, sys
for name in sys.argv[1:]:
    p=f"/root/analise/datasets-sem-ruido/{name}/dataset-zenoh.csv"
    h=pd.read_csv(p,nrows=0).columns
    lab=[c for c in h if c.lower() in ("label","attack_type")][0]
    vc=None;n=0;pk=None
    for ch in pd.read_csv(p,usecols=[lab,"src2dst_min_piat_ms","src2dst_packets","bidirectional_first_seen_ms"],chunksize=1_000_000):
        d=ch[ch[lab]=="DoS-Heavy"]
        v=d["src2dst_min_piat_ms"].clip(upper=30).round().value_counts()
        vc=v if vc is None else vc.add(v,fill_value=0)
        q=d["src2dst_packets"].clip(upper=6).value_counts(); pk=q if pk is None else pk.add(q,fill_value=0)
    vc=vc.sort_index(); tot=vc.sum()
    print(name,int(tot)); print((vc/tot*100).round(2).head(12).to_dict()); print("pk",(pk.sort_index()/pk.sum()*100).round(2).to_dict())
