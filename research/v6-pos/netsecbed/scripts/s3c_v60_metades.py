"""P3/P1: onde está o vetor de 1 pacote de 60 B sem resposta (V60) e o de 70 B agente->atacante:7400 (V70) em cada metade. Leve."""
import json

import pandas as pd

from nsb_lib import OUT, T, halves, log

cols = T.feature_sets("xrce")["A"]
def h(df):
    return pd.util.hash_pandas_object(df[cols].round(4), index=False).astype(str).to_numpy()
V60, V70 = "2945565931164879163", "8085812531349182195"
rep = {}
for mont in ("orig", "exec"):
    a, b = halves(mont, "xrce")
    for nome, x in (("par", a), ("impar", b)):
        hx = h(x)
        rep[f"{mont}|{nome}"] = {v: x[hx == k].Attack_Type.value_counts().to_dict() for v, k in (("V60", V60), ("V70", V70))}
        rep[f"{mont}|{nome}"]["fluxos_por_classe"] = x.Attack_Type.value_counts().to_dict()
        log(mont, nome, rep[f"{mont}|{nome}"]["V60"], rep[f"{mont}|{nome}"]["V70"])
(OUT / "s3c_v60_metades.json").write_text(json.dumps(rep, ensure_ascii=False, indent=1))
log("S3C_FIM")
