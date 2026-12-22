# Tabela compacta a partir de shap_variantes.csv: média das classes por semente, depois média (dp) entre sementes.
import sys, pandas as pd
d = pd.read_csv(sys.argv[1]); d["semente"] = d.semente.astype(str); d = d[d.semente != "chk"]
F = {"V0": lambda x: x, "Va_sem_vetor_unico": lambda x: x[~x.vetor_unico], "Vb_sem_classe_sem_teste": lambda x: x[x.n_amostra > 0],
     "Va+Vb": lambda x: x[(x.n_amostra > 0) & ~x.vetor_unico]}
M = ["jaccard", "jaccard_pos", "jaccard_grupo_amostra", "jaccard_mapeado", "base", "base_grupo"]
out = []
for fn, f in F.items():
    x = f(d)
    g = x.groupby(["arquivo", "amostra", "agregacao", "par", "semente"])[M].mean().reset_index()
    for k, h in g.groupby(["arquivo", "amostra", "agregacao", "par"]):
        r = dict(zip(["arquivo", "amostra", "agregacao", "par"], k), filtro=fn, n_sementes=len(h))
        for m in M:
            r[m] = f"{h[m].mean():.3f}" + (f" ({h[m].std():.3f})" if len(h) > 1 else "")
        out.append(r)
o = pd.DataFrame(out); o.to_csv(sys.argv[2], index=False)
pd.set_option("display.width", 300); pd.set_option("display.max_rows", 1000); pd.set_option("display.max_colwidth", 20)
print(o.to_string(index=False))
# 1ª semente, para conferir com a abertura e com pos/shap_ctx.py
s1 = d[d.semente == "20261123"].groupby(["arquivo", "amostra", "agregacao", "par"])[["jaccard"]].mean().round(3)
print(s1.to_string())
