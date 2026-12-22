"""P3/P1 complemento: vetores de 33 features idênticos entre classes diferentes, por cenário (XRCE). Leve."""
import json

import pandas as pd

from nsb_lib import OUT, T, load, log

cols = T.feature_sets("xrce")["A"]
rep = {}
for sc in ("D1-proto", "NetSecBed-wifi-v6f"):
    d = load(sc, "xrce")
    d["h"] = pd.util.hash_pandas_object(d[cols].round(4), index=False).astype(str).to_numpy()
    g = d.groupby("h").Attack_Type.agg(lambda s: tuple(sorted(set(s))))
    multi = g[g.map(len) > 1]
    sub = d[d.h.isin(multi.index)]
    tab = sub.groupby(["h", "Attack_Type"]).size().unstack(fill_value=0)
    ex = d.drop_duplicates("h").set_index("h").loc[tab.index, ["bidirectional_packets", "bidirectional_bytes", "bidirectional_duration_ms", "src2dst_packets", "dst2src_packets"]]
    rep[sc] = dict(vetores_em_mais_de_uma_classe=len(multi),
                   fluxos_por_classe_nesses_vetores=sub.Attack_Type.value_counts().to_dict(),
                   fluxos_por_classe_total=d.Attack_Type.value_counts().to_dict(),
                   vetores=[dict(exemplo=ex.loc[h].to_dict(), contagem={k: int(v) for k, v in tab.loc[h].items() if v}) for h in tab.index])
    log(sc, len(multi), sub.Attack_Type.value_counts().to_dict())
(OUT / "s3d_identicos.json").write_text(json.dumps(rep, ensure_ascii=False, indent=1, default=float))
log("S3D_FIM")
