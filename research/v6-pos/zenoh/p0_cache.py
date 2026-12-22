# Passo 0: colunas brutas (tempo, endereços, portas) alinhadas ao preparo, e hash do vetor A de cada fluxo.
import sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import numpy as np, pandas as pd
import ztr as Z

os.makedirs(Z.CACHE, exist_ok=True)
for sc in Z.SCEN:
    raw = pd.read_csv(f"/root/analise/datasets-limpos/{sc}/dataset-zenoh.csv",
                      usecols=["bidirectional_first_seen_ms", "bidirectional_last_seen_ms", "src_ip", "src_mac", "src_port",
                               "dst_ip", "dst_mac", "dst_port", "Attack_Type"])
    raw.to_parquet(f"{Z.CACHE}/{sc}_meta.parquet", index=False)
    df, meta = Z.load(sc)
    h = pd.util.hash_pandas_object(df[Z.COLS], index=False).to_numpy()
    np.save(f"{Z.CACHE}/{sc}_hashA.npy", h)
    Z.log(sc, len(df), "vetores A únicos", len(np.unique(h)))
Z.log("P0_FIM")
