import pandas as pd
C=["Attack_Type","protocol","src2dst_packets","dst2src_packets","bidirectional_max_ps","bidirectional_min_ps"]
for d,p in [("D1-v6","xrce"),("D1-v6","zenoh"),("D1-r2","xrce"),("D2-wifi-v6","xrce"),("D2-wifi-v6.1","zenoh"),("D3-wifi-v6","xrce"),("D3-wifi-v6.1","zenoh")]:
    df=pd.read_csv(f"/root/analise/datasets-sem-ruido/{d}/dataset-{p}.csv",usecols=C); m=df[df.Attack_Type=="MitM"]; i=m[m.protocol==1]
    print(d,p,"MitM",len(m),"ICMP",len(i),"| pacotes atacante med",i.src2dst_packets.median(),"resposta med",i.dst2src_packets.median(),"| tamanho max moda",i.bidirectional_max_ps.mode().tolist()[:2],"| com resposta",int((i.dst2src_packets>0).sum()))
