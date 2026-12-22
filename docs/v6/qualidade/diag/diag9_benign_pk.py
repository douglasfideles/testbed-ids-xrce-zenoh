import pandas as pd, sys
for name in sys.argv[1:]:
    p=f"/root/analise/datasets-sem-ruido/{name}/dataset-zenoh.csv"
    a={}
    for ch in pd.read_csv(p,usecols=["Attack_Type","src2dst_packets","dst2src_packets","src2dst_bytes","dst2src_bytes","bidirectional_duration_ms"],chunksize=1_000_000):
        d=ch[ch["Attack_Type"]=="Benign"]
        for c in ["src2dst_packets","dst2src_packets","src2dst_bytes","dst2src_bytes","bidirectional_duration_ms"]:
            a[c]=a.get(c,0)+d[c].sum()
        a["n"]=a.get("n",0)+len(d)
    h=a["bidirectional_duration_ms"]/3.6e6
    print(name,"fluxos",a["n"],"pk ida/h-fluxo",round(a["src2dst_packets"]/h),"pk volta/h-fluxo",round(a["dst2src_packets"]/h),"B ida/pk",round(a["src2dst_bytes"]/a["src2dst_packets"],1),"B ida/h",round(a["src2dst_bytes"]/h))
