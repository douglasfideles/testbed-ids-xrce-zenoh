"""P5(i): macro-F1 só das classes de ataque, a partir das matrizes dos modelos de 7 classes (sem retreino).
Linhas = fluxos de ataque; fluxo de ataque previsto como Benign conta como erro (FN); linha Benign descartada."""
import glob
import json
import sys
from pathlib import Path

import numpy as np
import pandas as pd

AB = Path(sys.argv[1])   # docs/v6/abertura
SA = Path(sys.argv[2])   # saidas da trilha


def f1_ataques(cl, cm):
    cm = np.array(cm, float)
    a = [i for i, c in enumerate(cl) if c != "Benign"]
    sub = cm[np.ix_(a, range(len(cl)))]          # linhas de ataque, todas as colunas
    tp = np.array([cm[i, i] for i in a])
    fp = np.array([sub[:, i].sum() - cm[i, i] for i in a])
    fn = sub.sum(1) - tp
    den = 2 * tp + fp + fn
    f = np.divide(2 * tp, den, out=np.zeros_like(tp), where=den > 0)
    tpb = cm[0, 0]; f7 = []
    for i in range(len(cl)):
        t = cm[i, i]; d = 2 * t + (cm[:, i].sum() - t) + (cm[i].sum() - t)
        f7.append(2 * t / d if d else 0)
    return f.mean(), np.mean(f7), dict(zip([cl[i] for i in a], f)), int(sub[:, 0].sum())


rows = []
for sd in sorted(glob.glob(str(AB / "netsecbed-zenoh" / "seed-*"))):
    s = sd.rsplit("-", 1)[1]
    cms = json.loads((Path(sd) / "matrizes_confusao.json").read_text())
    for k, v in cms.items():
        proto, mod, cel, fs = k.split("|")
        if fs != "A" or "-par" in cel or "-impar" in cel:
            continue
        m6, m7, pc, ab = f1_ataques(v["classes"], v["cm"])
        rows.append(dict(fonte="abertura-§19", celula=cel, modelo=mod, semente=s, macro7=m7, macro6_ataques=m6, ataque_para_benign=ab))
for f in sorted(glob.glob(str(SA / "s1_piso_*_zenoh_matrizes.json"))):
    cms = json.loads(Path(f).read_text())
    for k, v in cms.items():
        tag, proto, cel, mod, s = k.split("|")
        m6, m7, pc, ab = f1_ataques(v["classes"], v["cm"])
        rows.append(dict(fonte=tag, celula=cel, modelo=mod, semente=s, macro7=m7, macro6_ataques=m6, ataque_para_benign=ab))
r = pd.DataFrame(rows)
r.to_csv(SA / "p5_pos_matrizes.csv", index=False)
g = r.groupby(["fonte", "celula", "modelo"]).agg(macro7=("macro7", "mean"), macro6=("macro6_ataques", "mean"),
                                                 sd6=("macro6_ataques", "std"), ataque_para_benign=("ataque_para_benign", "max"), n=("semente", "size"))
g["previsto_(7m-1)/6"] = (7 * g.macro7 - 1) / 6
print(g.round(4).to_string())
