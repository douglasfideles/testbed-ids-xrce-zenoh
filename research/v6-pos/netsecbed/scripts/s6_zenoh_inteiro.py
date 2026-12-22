"""Sensibilidade (P2/P4/P5, Zenoh): par físico/emulado com treino e teste INTEIROS (como o piso), 7 classes e 6 sem Benign."""
from nsb_lib import SEEDS, load, log, run_cells, save

proto = "zenoh"
P, E = "D1-proto", "NetSecBed-wifi-v6f"
d = {s: load(s, proto) for s in (P, E)}
rows, cms = [], {}
for tag, f in (("inteiro7", lambda x: x), ("inteiro6", lambda x: x[x.Attack_Type != "Benign"].copy())):
    a, b = f(d[P]), f(d[E])
    classes = sorted(a.Attack_Type.unique())
    r, c = run_cells([(f"{P}(inteiro)->{E}(inteiro)", a, b), (f"{E}(inteiro)->{P}(inteiro)", b, a)], proto, classes,
                     ["xgb", "rf"], SEEDS, tag)
    rows += r; cms.update(c)
save(rows, cms, "s6_zenoh_inteiro")
log("S6_FIM")
