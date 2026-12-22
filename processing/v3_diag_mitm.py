import sys, pandas as pd
sys.path.insert(0, "processing")
import transfer_xai as t
pd.set_option("display.width", 250); pd.set_option("display.max_columns", 40)
cols = ["src_ip", "dst_ip", "bidirectional_packets", "src2dst_packets", "dst2src_packets", "bidirectional_duration_ms", "src2dst_min_ps", "src2dst_max_ps", "dst2src_min_ps"]
def show(n, df):
    f = df[(df.Attack_Type == "MitM") & (df.dst_port == 0)]
    c = [x for x in cols if x in f.columns]
    print(f"\n== {n}: MitM ICMP {len(f)} fluxos")
    print(f.groupby(c[:2]).size().to_string())
    print(f[c[2:]].describe().loc[["min", "25%", "50%", "75%", "max"]].round(0).to_string())
show("D1", t.load_prep("D1", "xrce")); show("D1-r2", t.load_prep("D1-r2", "xrce")); show("D2-wifi v3", t.load_prep("D2-wifi", "xrce"))
t.PREP = t.ROOT / "pre-v3" / "xai-prep-grupo"
show("D2-wifi v2 (03/12)", t.load_prep("D2-wifi", "xrce"))
