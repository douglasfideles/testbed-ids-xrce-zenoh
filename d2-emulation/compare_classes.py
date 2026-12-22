#!/usr/bin/env python3
"""Compara datasets rotulados (saída do process_emu.sh / pipeline do D1) por classe.

Para cada classe (Attack_Type): nº de fluxos, pacotes, bytes, pacotes/fluxo (média e
mediana), duração do fluxo (mediana, ms) e IAT médio dentro do fluxo (mediana, ms).
A última coluna de cada rodada extra é a razão (rodada / primeira rodada) de pacotes.

Uso: compare_classes.py <rotulo>=<dataset.csv> [<rotulo>=<dataset.csv> ...]
"""
import csv, sys, statistics, collections

def load(path):
    agg = collections.defaultdict(lambda: {"n": 0, "pk": 0, "by": 0, "ppf": [], "dur": [], "iat": []})
    for r in csv.DictReader(open(path)):
        a = agg[r["Attack_Type"]]
        pk = int(r["bidirectional_packets"]); a["n"] += 1; a["pk"] += pk
        a["by"] += int(r["bidirectional_bytes"]); a["ppf"].append(pk)
        a["dur"].append(float(r["bidirectional_duration_ms"]))
        a["iat"].append(float(r["bidirectional_mean_piat_ms"]))
    return agg

runs = [(a.split("=", 1)[0], load(a.split("=", 1)[1])) for a in sys.argv[1:]]
classes = sorted(set().union(*[set(g) for _, g in runs]))
med = lambda v: statistics.median(v) if v else float("nan")
print("%-16s %-8s %9s %11s %13s %8s %8s %11s %10s %8s" %
      ("classe", "rodada", "fluxos", "pacotes", "bytes", "pkt/fl", "pkt/fl~", "dur~ ms", "iat~ ms", "pk/ref"))
for c in classes:
    ref = runs[0][1].get(c, {}).get("pk", 0)
    for label, g in runs:
        a = g.get(c)
        if not a:
            print("%-16s %-8s %9s" % (c, label, "—")); continue
        print("%-16s %-8s %9d %11d %13d %8.1f %8.0f %11.1f %10.2f %8s" %
              (c, label, a["n"], a["pk"], a["by"], a["pk"] / a["n"], med(a["ppf"]),
               med(a["dur"]), med(a["iat"]), ("%.2f" % (a["pk"] / ref)) if ref else "—"))
    print()
