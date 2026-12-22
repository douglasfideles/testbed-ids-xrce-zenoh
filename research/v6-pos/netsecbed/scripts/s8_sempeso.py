"""P3, volta 4 (teste do mecanismo): os mesmos modelos SEM peso por classe (XGBoost sem sample_weight; RF class_weight=None),
1ª semente, 8 classes do §19 no par e 7 no piso por execução. Previsão (escrita antes de rodar no PLANO): sem o peso, o vetor V60 vai para
UdpDos (981 e 368 fluxos de treino contra 1 FragmentAbuse e 20 EntityFlood) e o V70 continua em DiscoveryPoison no modelo físico
(só existe nessa classe) e vai para UdpDos no emulado (359 contra 50)."""
import json

import numpy as np
import pandas as pd

from nsb_lib import OUT, NJ, T, halves, load, log, xy

proto = "xrce"
cols = T.feature_sets(proto)["A"]
S = 20261123


def fit(mod, X, y, n):
    from sklearn.ensemble import RandomForestClassifier
    from xgboost import XGBClassifier
    if mod == "xgb":
        m = XGBClassifier(num_class=n, **dict(T.XGB_PARAMS, random_state=S, n_jobs=NJ)); m.fit(X, y)
    else:
        m = RandomForestClassifier(**dict(T.RF_PARAMS, random_state=S, n_jobs=NJ, class_weight=None)); m.fit(X, y)
    return m


def vec_mask(x):
    p, b, r = x.bidirectional_packets, x.bidirectional_bytes, x.dst2src_packets
    return {"V60": ((p == 1) & (b == 60) & (r == 0)).to_numpy(), "V70": ((p == 1) & (b == 70)).to_numpy()}


P, E = "D1-proto", "NetSecBed-wifi-v6f"
d = {s: load(s, proto) for s in (P, E)}
rep = {}
from sklearn.metrics import confusion_matrix, f1_score
for grupo, cells, classes in (
        ("par8", [(f"{a}->{b}", d[a][d[a].split == "train"], d[b][d[b].split == "test"]) for a in (P, E) for b in (P, E)],
         sorted(d[P].Attack_Type.unique())),
        ("piso-exec7", (lambda h: [("par->impar", h[0], h[1]), ("impar->par", h[1], h[0])])(halves("exec", proto)), None)):
    for name, dtr, dte in cells:
        cl = classes or sorted(dtr.Attack_Type.unique())
        idx = {c: i for i, c in enumerate(cl)}
        Xtr, ytr, _ = xy(dtr, cols, idx)
        Xte, yte, _ = xy(dte, cols, idx)
        vm = vec_mask(dte)
        for mod in ("xgb", "rf"):
            m = fit(mod, Xtr, ytr, len(cl))
            p = np.argmax(m.predict_proba(Xte), axis=1)
            f1 = f1_score(yte, p, labels=list(range(len(cl))), average=None, zero_division=0)
            pres = [i for i in range(len(cl)) if (yte == i).any()]
            r = dict(macro_classes_com_teste=float(f1[pres].mean()), f1={cl[i]: float(f1[i]) for i in range(len(cl))},
                     cm=confusion_matrix(yte, p, labels=list(range(len(cl)))).tolist(), classes=cl)
            for v, msk in vm.items():
                if msk.any():
                    r[f"{v}_previsto"] = pd.Series([cl[i] for i in p[msk]]).value_counts().to_dict()
                    r[f"{v}_verdadeiro"] = pd.Series(dte.Attack_Type.to_numpy()[msk]).value_counts().to_dict()
            rep[f"{grupo}|{name}|{mod}"] = r
            log(grupo, name, mod, f"macro(classes com teste)={r['macro_classes_com_teste']:.4f}", r.get("V60_previsto"), r.get("V70_previsto"))
            (OUT / "s8_sempeso.json").write_text(json.dumps(rep, ensure_ascii=False, indent=1))
log("S8_FIM")
