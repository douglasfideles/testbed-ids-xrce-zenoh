# Diagnóstico posterior: fluxos de DoS com SYN-ACK repetido no Zenoh emulado; agrupamento no tempo e por fatia.
import pandas as pd, numpy as np
C=["Attack_Type","src_port","bidirectional_first_seen_ms","bidirectional_duration_ms","dst2src_syn_packets","src2dst_packets","dst2src_packets","fatia"]
for d in ["D2-wifi-v6.1","D3-wifi-v6.1"]:
    f=f"/root/analise/datasets-limpos/{d}/dataset-zenoh.csv"; cols=pd.read_csv(f,nrows=0).columns
    df=pd.read_csv(f,usecols=[c for c in C if c in cols]+[c for c in cols if "slice" in c.lower()][:1])
    sl=[c for c in df.columns if "slice" in c.lower() or c=="fatia"]; print(d,"coluna de fatia:",sl)
    for cls in ["DoS-Heavy","DoS-Light"]:
        x=df[df.Attack_Type==cls]; r=x[x.dst2src_syn_packets>=2]; l=x[x.bidirectional_duration_ms>=5000]
        t=(x.bidirectional_first_seen_ms//1000); tr=(r.bidirectional_first_seen_ms//1000)
        per=tr.value_counts(); tot=t.value_counts()
        print(f" {cls}: fluxos {len(x)}, com SYN-ACK repetido {len(r)} ({100*len(r)/len(x):.2f} %), >=5 s {len(l)}; segundos com repeticao {len(per)} de {len(tot)}; "
              f"metade das repeticoes cabe em {int((per.sort_values(ascending=False).cumsum()<=len(r)/2).sum())+1} s; max num segundo {int(per.max()) if len(per) else 0} (fluxos nesse segundo {int(tot.get(per.idxmax(),0)) if len(per) else 0})")
        if sl and len(r): print("   por fatia:",(r[sl[0]].value_counts().sort_index()).to_dict())
        # taxa de fluxos por segundo: nos segundos com repetição × sem
        if len(per): print("   fluxos/s mediana: com repeticao",float(tot[per.index].median()),"sem",float(tot.drop(per.index).median()))
    # duração dos fluxos com k SYN-ACK
    h=df[df.Attack_Type=="DoS-Heavy"]; print(h.groupby("dst2src_syn_packets").bidirectional_duration_ms.describe(percentiles=[.5])[["count","min","50%","max"]].to_string())
