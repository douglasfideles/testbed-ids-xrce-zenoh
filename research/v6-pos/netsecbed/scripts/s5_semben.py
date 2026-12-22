"""P5: Zenoh sem Benign (6 classes de ataque) no par, nos próprios e nos dois pisos."""
from nsb_lib import SEEDS, halves, load, log, run_cells, save

proto = "zenoh"
P, E = "D1-proto", "NetSecBed-wifi-v6f"
nb = lambda x: x[x.Attack_Type != "Benign"].copy()
d = {s: nb(load(s, proto)) for s in (P, E)}
tr = {s: x[x.split == "train"] for s, x in d.items()}
te = {s: x[x.split == "test"] for s, x in d.items()}
classes = sorted(d[P].Attack_Type.unique())
assert len(classes) == 6
cells = [(f"{P}->{E}", tr[P], te[E]), (f"{E}->{P}", tr[E], te[P]), (f"{P}->{P}", tr[P], te[P]), (f"{E}->{E}", tr[E], te[E])]
for mont in ("orig", "exec"):
    a, b = halves(mont, proto)
    cells += [(f"piso-{mont}:par->impar", nb(a), nb(b)), (f"piso-{mont}:impar->par", nb(b), nb(a))]
rows, cms = run_cells(cells, proto, classes, ["xgb", "rf"], SEEDS, "semben")
save(rows, cms, "s5_semben_zenoh")
log("S5_FIM")
