"""P3, volta 3 (sensibilidade): XRCE sem vetores ambíguos, em treino e teste, 7 classes (sem DiscoveryPoison).
semV60 = sem o vetor de 1 pacote de 60 B sem resposta; semAmbiguos = sem todo vetor de 33 features que aparece em mais de uma
classe em qualquer dos dois cenários (V60, V70 e os dois de 2 pacotes/116 B; ver s3d_identicos.json).
Só a 1ª semente: no XRCE as 5 sementes deram o mesmo número em todas as células (dp 0,0000)."""
import pandas as pd

from nsb_lib import T, halves, load, log, run_cells, save

proto = "xrce"
cols = T.feature_sets(proto)["A"]
V60 = "2945565931164879163"
P, E = "D1-proto", "NetSecBed-wifi-v6f"
hh = lambda x: pd.util.hash_pandas_object(x[cols].round(4), index=False).astype(str).to_numpy()
full = {s: load(s, proto) for s in (P, E)}
amb = set()
for s, x in full.items():
    g = pd.Series(x.Attack_Type.to_numpy(), index=hh(x)).groupby(level=0).nunique()
    amb |= set(g[g > 1].index)
log("vetores ambíguos:", len(amb))
rows, cms = [], {}
for tag, tirar in (("semV60", {V60}), ("semAmbiguos", amb)):
    def sem(x):
        return x[(~pd.Series(hh(x)).isin(tirar)).to_numpy() & (x.Attack_Type != "XRCE-DiscoveryPoison").to_numpy()].copy()
    d = {s: sem(x) for s, x in full.items()}
    tr = {s: x[x.split == "train"] for s, x in d.items()}
    te = {s: x[x.split == "test"] for s, x in d.items()}
    classes = sorted(d[P].Attack_Type.unique())
    cells = [(f"{P}->{E}", tr[P], te[E]), (f"{E}->{P}", tr[E], te[P]), (f"{P}->{P}", tr[P], te[P]), (f"{E}->{E}", tr[E], te[E])]
    a, b = halves("exec", proto)
    a, b = sem(a), sem(b)
    cells += [("piso-exec:par->impar", a, b), ("piso-exec:impar->par", b, a)]
    r, c = run_cells(cells, proto, classes, ["xgb", "rf"], [20261123], tag)
    rows += r; cms.update(c)
    save(rows, cms, "s7_semV60_xrce")
log("S7_FIM")
