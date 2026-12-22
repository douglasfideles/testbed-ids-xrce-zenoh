# Converte os npz do SHAP da abertura (transfer_xai.py shap, 1a semente) para o formato de shap_tx5.py (só amostra tx).
import numpy as np, sys
from pathlib import Path
O = Path(sys.argv[1]); O.mkdir(exist_ok=True)
for proto, d in [("zenoh", "zenoh-dos1"), ("xrce", "xrce-fluxo")]:
    z = np.load(f"/root/analise/v6-abertura/{d}/seed-20261123/shap_{proto}.npz", allow_pickle=True)
    y = np.array([str(v) for v in z["y"]]); classes = [str(c) for c in z["classes"]]; R = {}
    for k in z.files:
        if k.startswith("sv_"):
            sv = z[k]; sc = k[3:]
            R[f"all|tx|20261123|{sc}"] = np.abs(sv).mean(0)
            R[f"own|tx|20261123|{sc}"] = np.stack([np.abs(sv[y == c, :, j]).mean(0) for j, c in enumerate(classes)], 1)
    np.savez_compressed(O / f"shap_{proto}.npz", Xtx=z["X"], ytx=y, feats=z["feats"], classes=z["classes"], **R)
    print(proto, sorted(R))
