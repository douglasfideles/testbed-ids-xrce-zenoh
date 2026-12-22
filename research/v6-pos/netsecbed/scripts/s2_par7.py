"""P2: par XRCE físico/emulado com 7 classes (DiscoveryPoison fora do treino e do teste).
split = protocolo do §19 (treino do split -> teste do split); inteiro = sensibilidade (tudo -> tudo)."""
from nsb_lib import SEEDS, load, log, run_cells, save

proto = "xrce"
P, E = "D1-proto", "NetSecBed-wifi-v6f"
d = {s: load(s, proto) for s in (P, E)}
d = {s: x[x.Attack_Type != "XRCE-DiscoveryPoison"] for s, x in d.items()}
tr = {s: x[x.split == "train"] for s, x in d.items()}
te = {s: x[x.split == "test"] for s, x in d.items()}
classes = sorted(d[P].Attack_Type.unique())
assert classes == sorted(d[E].Attack_Type.unique()) and len(classes) == 7
cells = [(f"{P}->{E}", tr[P], te[E]), (f"{E}->{P}", tr[E], te[P]), (f"{P}->{P}", tr[P], te[P]), (f"{E}->{E}", tr[E], te[E]),
         (f"{P}(inteiro)->{E}(inteiro)", d[P], d[E]), (f"{E}(inteiro)->{P}(inteiro)", d[E], d[P])]
rows, cms = run_cells(cells, proto, classes, ["xgb", "rf"], SEEDS, "par7")
save(rows, cms, "s2_par7_xrce")
log("S2_FIM")
