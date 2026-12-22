import pandas as pd, sys
root="/root/analise/datasets-sem-ruido"
cal=pd.read_csv("/repo/docs/v6/janelas-calibracao.csv")
cal=cal[(cal.cenario=="D1-proto")&(cal.protocolo=="zenoh")]
def load(n):
    d=pd.read_csv(f"{root}/{n}/dataset-zenoh.csv",low_memory=False)
    lab="Attack_Type"
    return d,lab
for n in ("NetSecBed-wifi-v6","D1-proto"):
    d,lab=load(n)
    print("==",n,"label col",lab)
    for cls in sys.argv[1:]:
        x=d[d[lab]==cls].sort_values("bidirectional_first_seen_ms").copy()
        if n=="D1-proto":
            w=cal[cal.classe==cls]
            keep=pd.Series(False,index=x.index)
            for _,r in w.iterrows():
                keep|=(x.bidirectional_first_seen_ms>=r.t_ini_ms-30000)&(x.bidirectional_first_seen_ms<=r.t_fim_ms+30000)
            x=x[keep]
        g=(x.bidirectional_first_seen_ms.diff()>150000).cumsum()
        t=x.groupby(g).agg(fl=("src2dst_packets","size"),ida=("src2dst_packets","sum"),volta=("dst2src_packets","sum"),
                           bi=("bidirectional_packets","sum"),dur=("bidirectional_duration_ms","max"),
                           idab=("src2dst_bytes","sum"),voltab=("dst2src_bytes","sum"))
        print(cls,"janelas",len(t))
        print(t.round(0).to_string())
        print("media:",t.mean().round(0).to_dict())
