# Diagnóstico v3 (config. do grupo, DoS unido, XRCE): quais fluxos do D1 o modelo do D2-wifi chama de DiscoveryFlood,
# e por que o MitM do D1 vira Benign. Compara com o modelo da rodada anterior (pre-v3) e com o do D1-r2 (piso).
import sys, numpy as np, pandas as pd
sys.path.insert(0, "processing")
import transfer_xai as t
from xgboost import XGBClassifier
pd.set_option("display.width", 250); pd.set_option("display.max_columns", 40)
feats = t.feature_sets("xrce")["A"]
d1 = t.load_prep("D1", "xrce"); w = t.load_prep("D2-wifi", "xrce")
lab = lambda df: df.Attack_Type.replace({"DoS-Heavy": "DoS", "DoS-Light": "DoS"})
d1["y"] = lab(d1); w["y"] = lab(w)
classes = sorted(d1.y.unique().tolist()); print("classes", classes, "feats", len(feats))
te = d1[d1.split == "test"].reset_index(drop=True)
X = te[feats].to_numpy(dtype=np.float32)
mods = {"v3": t.MODELS / "xgb_xrce_D2-wifi_A.json", "v2": t.ROOT / "pre-v3" / "xai-models-grupo-dos1" / "xgb_xrce_D2-wifi_A.json",
        "piso": t.MODELS / "xgb_xrce_D1-r2_A.json"}
for k, p in mods.items():
    m = XGBClassifier(); m.load_model(p); te["p_" + k] = np.array(classes)[m.predict(X)]
cols = [c for c in ["src_ip", "dst_ip", "dst_port", "src_port", "protocol", "bidirectional_packets", "src2dst_packets", "dst2src_packets",
        "bidirectional_duration_ms", "src2dst_min_ps", "src2dst_max_ps", "dst2src_min_ps", "dst2src_max_ps"] if c in te.columns]
g = te[(te.y == "Scan") & (te.p_v3 == "DiscoveryFlood")]
print(f"\n== Scan do D1 previsto DiscoveryFlood pelo v3: {len(g)} (v2 previa: {g.p_v2.value_counts().to_dict()}; piso: {g.p_piso.value_counts().to_dict()})")
print(g.groupby([c for c in ["protocol", "dst_port", "src2dst_packets", "dst2src_packets", "src2dst_max_ps"] if c in g.columns]).size().sort_values(ascending=False).head(10).to_string())
print(g[cols].describe(include="all").T.head(20).to_string())
print("\n== DiscoveryFlood de treino: D1 x D2-wifi v3")
for n, df in (("D1", d1), ("D2-wifi", w)):
    f = df[(df.split == "train") & (df.y == "DiscoveryFlood")]
    print(n, len(f)); print(f.groupby([c for c in ["protocol", "dst_port", "src2dst_packets", "dst2src_packets"] if c in f.columns]).size().sort_values(ascending=False).head(6).to_string())
    print(f[[c for c in cols if c not in ("src_ip", "dst_ip")]].describe().loc[["min", "50%", "max"]].round(1).to_string())
mm = te[te.y == "MitM"]
print(f"\n== MitM do D1 (teste {len(mm)}): previsões", {k: mm["p_" + k].value_counts().to_dict() for k in mods})
print(mm.groupby([c for c in ["protocol", "dst_port", "p_v3", "p_v2", "p_piso"] if c in mm.columns]).size().to_string())
print("\n== MitM de treino D2-wifi v3 x D1 por protocolo/porta")
for n, df in (("D1", d1), ("D2-wifi", w)):
    f = df[(df.split == "train") & (df.y == "MitM")]
    print(n, len(f), f.groupby([c for c in ["protocol", "dst_port"] if c in f.columns]).size().to_dict())
    print(f[[c for c in cols if c not in ("src_ip", "dst_ip")]].describe().loc[["min", "50%", "max"]].round(1).to_string())
