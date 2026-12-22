#!/usr/bin/env python3
"""Antes x depois: compara duas rodadas de transferência (transfer_xai.py) cenário a cenário.

Uso: compare_rounds.py --old <dir da rodada anterior> --new <dir da rodada nova> --out <ANTES-DEPOIS.md>
       [--ref D1] [--scen D2-wifi] [--floor D1-r2] [--old-name "..."] [--new-name "..."]
Lê metricas.csv e matrizes_confusao.json de cada rodada (conjunto A). O macro-F1 com DoS unido é
calculado da matriz de confusão (DoS-Heavy e DoS-Light somados), igual nas duas rodadas.
"""
import argparse
import json
from pathlib import Path

import numpy as np
import pandas as pd

from report_transfer_xai import f1_dos_merged

n = lambda v, d=2: "—" if v is None or not np.isfinite(v) else f"{v:.{d}f}".replace(".", ",")
s = lambda v: "—" if not np.isfinite(v) else f"{v:+.2f}".replace(".", ",")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--old", type=Path, required=True)
    ap.add_argument("--new", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--ref", default="D1")
    ap.add_argument("--scen", default="D2-wifi")
    ap.add_argument("--floor", default="D1-r2")
    ap.add_argument("--old-name", default="antes")
    ap.add_argument("--new-name", default="depois")
    a = ap.parse_args()
    R = {}
    for k, d in (("old", a.old), ("new", a.new)):
        R[k] = (pd.read_csv(d / "metricas.csv"), json.loads((d / "matrizes_confusao.json").read_text()))

    def f1(k, proto, modelo, tr, te, classe="macro"):
        m = R[k][0]
        r = m[(m.protocolo == proto) & (m.modelo == modelo) & (m.treino == tr) & (m.teste == te) & (m.conjunto == "A") & (m.classe == classe)]
        return float(r.f1.iloc[0]) if len(r) else np.nan

    def f1m(k, proto, modelo, tr, te):
        return f1_dos_merged(R[k][1], proto, modelo, tr, te, "A")

    pares = [(a.ref, a.ref), (a.floor, a.ref), (a.scen, a.ref), (a.ref, a.floor), (a.ref, a.scen), (a.scen, a.scen)]
    L = [f"# {a.scen}: {a.old_name} × {a.new_name}", "",
         f"Gerado por `processing/compare_rounds.py`. Conjunto A (todas as features), mesmo split e mesmos modelos nas duas rodadas. "
         f"Só o {a.scen} mudou entre elas; as linhas sem {a.scen} servem de controle (devem ficar iguais). "
         f"`{a.floor}→{a.ref}` e `{a.ref}→{a.floor}` são o piso: réplica física contra o físico.", ""]
    rows = []
    for titulo, fn in (("DoS-Heavy e DoS-Light como uma classe (7 classes)", f1m), ("8 classes", f1)):
        L += [f"## Macro-F1, {titulo}", "", f"| Protocolo | Modelo | Avaliação | {a.old_name} | {a.new_name} | Diferença |", "|---|---|---|---|---|---|"]
        for proto, pn in (("xrce", "XRCE-DDS"), ("zenoh", "Zenoh")):
            for modelo in ("XGBoost", "RandomForest"):
                for tr, te in pares:
                    o, w = fn("old", proto, modelo, tr, te), fn("new", proto, modelo, tr, te)
                    L.append(f"| {pn} | {modelo} | {tr}→{te} | {n(o)} | {n(w)} | {s(w - o)} |")
                    rows.append(dict(classes=7 if fn is f1m else 8, protocolo=proto, modelo=modelo, treino=tr, teste=te, antes=o, depois=w))
        L.append("")
    L += [f"## Distância até o piso (DoS unido): quanto falta para o {a.scen} se comportar como a réplica física", "",
          f"| Protocolo | Modelo | Sentido | Piso | {a.scen} {a.old_name} | {a.scen} {a.new_name} | Falta {a.old_name} | Falta {a.new_name} |", "|---|---|---|---|---|---|---|---|"]
    for proto, pn in (("xrce", "XRCE-DDS"), ("zenoh", "Zenoh")):
        for modelo in ("XGBoost", "RandomForest"):
            for nome, pf, px in ((f"X→{a.ref}", (a.floor, a.ref), (a.scen, a.ref)), (f"{a.ref}→X", (a.ref, a.floor), (a.ref, a.scen))):
                piso = f1m("new", proto, modelo, *pf)
                o, w = f1m("old", proto, modelo, *px), f1m("new", proto, modelo, *px)
                L.append(f"| {pn} | {modelo} | {nome} | {n(piso)} | {n(o)} | {n(w)} | {n(piso - o)} | {n(piso - w)} |")
    L.append("")
    cl = [c for c in R["new"][0].classe.unique() if c != "macro"]
    L += ["## F1 por classe (XGBoost, 8 classes)", ""]
    for proto, pn in (("xrce", "XRCE-DDS"), ("zenoh", "Zenoh")):
        L += [f"**{pn}**", "", f"| Classe | {a.floor}→{a.ref} | {a.scen}→{a.ref} {a.old_name} | {a.scen}→{a.ref} {a.new_name} | {a.ref}→{a.floor} | {a.ref}→{a.scen} {a.old_name} | {a.ref}→{a.scen} {a.new_name} |",
              "|---|---|---|---|---|---|---|"]
        for c in cl:
            v = [f1("new", proto, "XGBoost", a.floor, a.ref, c), f1("old", proto, "XGBoost", a.scen, a.ref, c), f1("new", proto, "XGBoost", a.scen, a.ref, c),
                 f1("new", proto, "XGBoost", a.ref, a.floor, c), f1("old", proto, "XGBoost", a.ref, a.scen, c), f1("new", proto, "XGBoost", a.ref, a.scen, c)]
            if all(not np.isfinite(x) for x in v):
                continue
            L.append(f"| {c} | " + " | ".join(n(x) for x in v) + " |")
        L.append("")
    a.out.write_text("\n".join(L) + "\n", encoding="utf-8")
    pd.DataFrame(rows).to_csv(a.out.with_suffix(".csv"), index=False)
    print("\n".join(L))


if __name__ == "__main__":
    main()
