import pandas as pd
for d in ["D1-v6","D1-r2","D2-wifi-v6f","D3-wifi-v6f","D2-wifi-v6","D3-wifi-v6"]:
    df=pd.read_csv(f"/root/analise/datasets-limpos/{d}/dataset-zenoh.csv",usecols=["Attack_Type","dst2src_packets","bidirectional_duration_ms","dst2src_syn_packets"])
    dos=df[df.Attack_Type.str.startswith("DoS")]
    print(d, "DoS", len(dos), "| SYN-ACK por fluxo:", dos.dst2src_syn_packets.value_counts().sort_index().to_dict(), "| duracao>=5s:", int((dos.bidirectional_duration_ms>=5000).sum()), dos[dos.bidirectional_duration_ms>=5000].Attack_Type.value_counts().to_dict())
