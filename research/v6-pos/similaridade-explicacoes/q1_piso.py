# Pergunta 1: porcentagem de pares feature x classe "dentro do piso" por regra e por denominador.
# Uso: python3 q1_piso.py <pasta com sim-d2 sim-d3 sim-netsecbed> <saida>
import sys, numpy as np, pandas as pd
base, out = sys.argv[1], sys.argv[2]
rows, cls_rows = [], []
for cen in ["sim-d2", "sim-d3", "sim-netsecbed"]:
    d = pd.read_csv(f"{base}/{cen}/distribuicoes.csv")
    # conferência: a regra do código reproduz a coluna gravada
    cod = (d.ks <= 0.10) | (d.ks <= d.ks_piso.fillna(0) + 0.05)
    dif = d[cod != d.dentro_do_piso]                        # só arredondamento do CSV (5 casas) na fronteira
    print(cen, "pares em que o recálculo difere da coluna gravada:", len(dif), dif[["classe", "feature", "ks", "ks_piso"]].to_dict("records"))
    assert len(dif) <= 2 and ((dif.ks - dif.ks_piso.fillna(0) - 0.05).abs() < 1e-4).all(), cen
    d["r_codigo"] = d.dentro_do_piso                        # a coluna gravada é o valor do código
    d["r_escrita"] = d.ks <= d.ks_piso                     # NaN -> False
    crit = 1.36 * np.sqrt((d.n_a + d.n_b) / (d.n_a * d.n_b))
    d["r_crit95"] = d.ks <= d.ks_piso + crit
    d["zero2"] = (d.ks == 0) & (d.ks_piso == 0)
    d["nan"] = d.ks_piso.isna()
    grupos = [((p, "TODAS"), d[d.protocolo == p]) for p in sorted(d.protocolo.unique())]
    grupos += [((p, c), g) for (p, c), g in d.groupby(["protocolo", "classe"])]
    for (p, c), g in grupos:
        r = dict(cenario=cen, protocolo=p, classe=c, pares=len(g), ks0_2lados=int(g.zero2.sum()), piso_nan=int(g.nan.sum()))
        for var, m in [("todos", np.ones(len(g), bool)), ("sem_ks0", ~g.zero2.to_numpy()),
                       ("sem_nan", ~g.nan.to_numpy()), ("sem_ks0_sem_nan", ~(g.zero2 | g.nan).to_numpy())]:
            h = g[m]
            r[f"n_{var}"] = len(h)
            for regra in ["r_codigo", "r_escrita", "r_crit95"]:
                r[f"{regra}_{var}"] = round(100 * h[regra].mean(), 1) if len(h) else np.nan
        r["dentro_codigo_fora_escrita"] = int((g.r_codigo & ~g.r_escrita & ~g.nan).sum())
        x = g[g.r_codigo & ~g.r_escrita & ~g.nan]
        r["excesso_mediano"] = round(float((x.ks - x.ks_piso).median()), 3) if len(x) else np.nan
        r["ks_mediano"] = round(float(g.ks.median()), 3)
        r["ks_piso_mediano"] = round(float(g.ks_piso.median()), 3) if g.ks_piso.notna().any() else np.nan
        rows.append(r)
o = pd.DataFrame(rows)
o.to_csv(f"{out}/q1_piso.csv", index=False)
pd.set_option("display.width", 250); pd.set_option("display.max_columns", 40)
t = o[o.classe == "TODAS"]
print(t[["cenario", "protocolo", "pares", "ks0_2lados", "piso_nan", "r_codigo_todos", "r_escrita_todos", "r_codigo_sem_ks0", "r_escrita_sem_ks0",
         "r_codigo_sem_nan", "r_escrita_sem_nan", "r_codigo_sem_ks0_sem_nan", "r_escrita_sem_ks0_sem_nan", "r_crit95_sem_ks0_sem_nan",
         "dentro_codigo_fora_escrita", "excesso_mediano"]].to_string(index=False))
print()
print(o[o.classe != "TODAS"][["cenario", "protocolo", "classe", "pares", "ks0_2lados", "piso_nan", "r_codigo_todos", "r_escrita_todos",
                              "r_escrita_sem_ks0_sem_nan", "r_codigo_sem_ks0_sem_nan", "ks_mediano", "ks_piso_mediano"]].to_string(index=False))
# classes com piso NaN no NetSecBed
d = pd.read_csv(f"{base}/sim-netsecbed/distribuicoes.csv")
print(d[d.ks_piso.isna()].groupby(["protocolo", "classe"]).size().to_string())
print("Q1_FIM")
