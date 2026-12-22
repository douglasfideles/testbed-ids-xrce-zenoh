import pandas as pd
for d in ["D1-proto","NetSecBed-wifi-v6f"]:
    df=pd.read_csv(f"/root/analise/datasets-limpos/{d}/dataset-xrce.csv",usecols=["Attack_Type","src_ip","dst_ip","dst_port","src_port","protocol"])
    b=df[df.Attack_Type=="Benign"]
    print(d,"Benign",len(b)); print(b.groupby(["protocol","dst_port"]).size().sort_values(ascending=False).head(6).to_string())
    print(" por destino:",b.dst_ip.value_counts().head(5).to_dict())
