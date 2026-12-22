#!/usr/bin/env python3
"""Lê um diagnóstico (runs/<ideia>/diag-<proto>.json, gerado por `remote.py run <arquivo> diag`) e mostra, lado a
lado, a mediana [p10; p90] de cada feature por classe em cada metade de desenvolvimento.

    python3 diag.py <ideia> <xrce|zenoh> [--classes Zenoh-Keepalive Zenoh-Sequence] [--features bytes n_src]
                    [--campanha netsecbed|classico]

--features filtra por pedaço do nome. Sem filtros a saída é grande: filtre.
"""
import argparse
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
ap = argparse.ArgumentParser()
ap.add_argument("ideia")
ap.add_argument("proto")
ap.add_argument("--classes", nargs="+")
ap.add_argument("--features", nargs="+")
ap.add_argument("--campanha", choices=["netsecbed", "classico"])
a = ap.parse_args()
d = json.loads((HERE / "runs" / a.ideia / f"diag-{a.proto}.json").read_text())["resultado"]["diag"]
specs = [s for s in d if not a.campanha or (("proto" in s or "NetSecBed" in s) == (a.campanha == "netsecbed"))]
fmt = lambda v: f"{v[1]:.4g} [{v[0]:.4g}; {v[2]:.4g}]"
for spec in specs:
    classes = [c for c in d[spec] if not a.classes or c in a.classes]
    feats = [f for f in next(iter(d[spec].values()))["features"] if not a.features or any(x in f for x in a.features)]
    print(f"\n## {spec}   (mediana [p10; p90])")
    print("| feature | " + " | ".join(f"{c} (n={d[spec][c]['n']})" for c in classes) + " |")
    print("|---|" + "---|" * len(classes))
    for f in feats:
        print(f"| {f} | " + " | ".join(fmt(d[spec][c]["features"][f]) for c in classes) + " |")
