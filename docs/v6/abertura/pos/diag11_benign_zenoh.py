# Diagnóstico posterior (adendo §20 item 6a): quais fluxos o modelo XGB do D1-v6 (Zenoh, DoS unido, conj. A, 1ª semente) chama de Benign no teste do D2-wifi-v6f.
import sys, numpy as np, pandas as pd
sys.path.insert(0, "/root/testbed-d2wifi/processing")
import transfer_xai as T
from xgboost import XGBClassifier
proto="zenoh"; cols=T.feature_sets(proto)["A"]
dfs={s:T.load_prep(s,proto) for s in ["D1-v6","D2-wifi-v6f","D1-r2"]}
classes=sorted(dfs["D1-v6"].Attack_Type.unique()); print(classes)
def pred(model_sc, te):
    m=XGBClassifier(); m.load_model(T.MODELS/f"xgb_{proto}_{model_sc}_A.json")
    return np.array(classes)[m.predict(te[cols].to_numpy(dtype=np.float32))]
te=dfs["D2-wifi-v6f"]; te=te[te.split!="train"].copy()
for msc in ["D1-v6","D1-r2"]:
    te["p_"+msc]=pred(msc,te); print(msc); print(pd.crosstab(te.Attack_Type,te["p_"+msc]).to_string())
bad=te[(te.Attack_Type=="DoS")&(te["p_D1-v6"]=="Benign")]; ok=te[(te.Attack_Type=="DoS")&(te["p_D1-v6"]=="DoS")]
print("erradas",len(bad),"janelas",bad.janela.nunique(),"de",te[te.Attack_Type=="DoS"].janela.nunique())
print(bad.janela.value_counts().head(12).to_string())
show=["bidirectional_packets","src2dst_packets","dst2src_packets","bidirectional_bytes","bidirectional_duration_ms","bidirectional_min_ps","bidirectional_max_ps","src2dst_min_piat_ms","dst2src_max_piat_ms","bidirectional_syn_packets","bidirectional_rst_packets","bidirectional_ack_packets","dst2src_syn_packets"]
show=[c for c in show if c in te.columns]
q=lambda d: d[show].describe(percentiles=[.1,.5,.9]).loc[["10%","50%","90%","max"]].T
print("ERRADAS"); print(q(bad).to_string()); print("CERTAS"); print(q(ok).to_string())
print("perfil mais comum das erradas"); print(bad.groupby(show[:6]).size().sort_values(ascending=False).head(8).to_string())
# o mesmo perfil existe no DoS e no Benign do D1-v6 (treino)?
d1=dfs["D1-v6"]; d1tr=d1[d1.split=="train"]
top=bad.groupby(["bidirectional_packets","src2dst_packets","dst2src_packets"]).size().sort_values(ascending=False).head(4)
for (bp,sp_,dp),n in top.items():
    f=lambda d:(d.bidirectional_packets==bp)&(d.src2dst_packets==sp_)&(d.dst2src_packets==dp)
    print(f"perfil pacotes {bp}/{sp_}/{dp}: erradas {n}; DoS D2 teste {int(f(te[te.Attack_Type==chr(68)+chr(111)+chr(83)]).sum())}; D1 treino por classe", d1tr[f(d1tr)].Attack_Type.value_counts().to_dict())
