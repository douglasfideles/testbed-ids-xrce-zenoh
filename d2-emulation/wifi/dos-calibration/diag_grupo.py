# Diagnóstico: por que o modelo do D2-wifi (config. do grupo, XRCE) passou a chamar Benign do D1 de Fuzzing
import sys, numpy as np, pandas as pd
sys.path.insert(0, "processing")
import transfer_xai as t
from xgboost import XGBClassifier
feats = t.feature_sets("xrce")["A"]
d1 = t.load_prep("D1", "xrce"); w = t.load_prep("D2-wifi", "xrce")
classes = sorted(d1.Attack_Type.unique().tolist()); print("classes", classes, "feats", len(feats))
te = d1[(d1.split == "test") & (d1.Attack_Type == "Benign")].reset_index(drop=True)
X = te[feats].to_numpy(dtype=np.float32)
pred = {}
for tag, path in (("novo", t.MODELS / "xgb_xrce_D2-wifi_A.json"), ("antigo", t.ROOT / "pre-pad" / "xai-models-grupo" / "xgb_xrce_D2-wifi_A.json")):
    m = XGBClassifier(); m.load_model(path); p = m.predict(X); pred[tag] = np.array(classes)[p]
    print(tag, pd.Series(pred[tag]).value_counts().to_dict())
te["pred"] = pred["novo"]
cols = ["dst_port", "src_port", "bidirectional_packets", "src2dst_packets", "dst2src_packets", "bidirectional_bytes", "bidirectional_min_ps", "bidirectional_max_ps", "src2dst_min_ps", "src2dst_max_ps", "dst2src_min_ps", "dst2src_max_ps"]
cols = [c for c in cols if c in te.columns]
pd.set_option("display.width", 250); pd.set_option("display.max_columns", 30)
for k in ("Fuzzing", "Benign"):
    g = te[te.pred == k]
    print(f"\n== Benign do D1 previsto como {k}: {len(g)}")
    print(g.groupby(["dst_port", "src2dst_min_ps", "src2dst_max_ps", "dst2src_min_ps"]).size().sort_values(ascending=False).head(8).to_string())
    print(g[cols].describe().loc[["min", "50%", "max"]].round(1).to_string())
print("\n== Benign de treino do D2-wifi (com padding), grupos mais comuns")
b = w[(w.split == "train") & (w.Attack_Type == "Benign")]
print(len(b)); print(b.groupby(["dst_port", "src2dst_min_ps", "src2dst_max_ps", "dst2src_min_ps"]).size().sort_values(ascending=False).head(8).to_string())
print("\n== Fuzzing de treino do D2-wifi (com padding)")
f = w[(w.split == "train") & (w.Attack_Type == "Fuzzing")]
print(len(f)); print(f.groupby(["dst_port", "src2dst_min_ps", "dst2src_min_ps"]).size().sort_values(ascending=False).head(6).to_string())
print(f[cols].describe().loc[["min", "50%", "max"]].round(1).to_string())
print("\n== Benign de treino do D1, grupos mais comuns")
b1 = d1[(d1.split == "train") & (d1.Attack_Type == "Benign")]
print(len(b1)); print(b1.groupby(["dst_port", "src2dst_min_ps", "src2dst_max_ps", "dst2src_min_ps"]).size().sort_values(ascending=False).head(8).to_string())
