"""P1/P4: piso metade inteira -> metade inteira. uso: s1_piso.py <orig|exec> [protos...]"""
import sys

from nsb_lib import SEEDS, halves, log, run_cells, save

mont = sys.argv[1]
protos = sys.argv[2:] or ["zenoh", "xrce"]
for proto in protos:
    a, b = halves(mont, proto)
    classes = sorted(a.Attack_Type.unique())
    assert classes == sorted(b.Attack_Type.unique())
    log(mont, proto, "par", len(a), a.janela.nunique(), "impar", len(b), b.janela.nunique())
    cells = [("par->impar", a, b), ("impar->par", b, a)]
    rows, cms = run_cells(cells, proto, classes, ["xgb", "rf"], SEEDS, f"piso-{mont}", extra=dict(montagem=mont))
    save(rows, cms, f"s1_piso_{mont}_{proto}")
log("S1_FIM", mont)
