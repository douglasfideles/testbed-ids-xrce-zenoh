#!/usr/bin/env python3
"""Junta os datasets de fatias rodadas em bases diferentes (ex.: D3 completo, uma fatia por vez)
num CSV só, do mesmo jeito que o merge do d2_sliced.sh: os IPs da fatia k (10.<oct>.<k>.x) voltam
para os da stack única (10.0.0.x XRCE / 10.0.1.x Zenoh) e entra a coluna "fatia".

    merge_slices.py <xrce|zenoh> <saida.csv> <k>=<dataset-<proto>-emu.csv da fatia k> ...

Escreve em <saida>.tmp e só renomeia no fim. Imprime fluxos por fatia e por Attack_Type.
"""
import collections
import csv
import os
import sys

proto, out = sys.argv[1], sys.argv[2]
oct_, norm = ("1", "10.0.0") if proto == "xrce" else ("2", "10.0.1")
tmp = out + ".tmp"
per, classes, header = [], collections.Counter(), None
with open(tmp, "w", newline="") as fo:
    w = None
    for arg in sys.argv[3:]:
        k, path = arg.split("=", 1)
        k = int(k)
        pre = "10.%s.%d." % (oct_, k)
        n = 0
        with open(path, newline="") as fi:
            rd = csv.DictReader(fi)
            cols = [c for c in rd.fieldnames if c != "fatia"]
            if header is None:
                header = cols
                w = csv.DictWriter(fo, fieldnames=header + ["fatia"])
                w.writeheader()
            elif cols != header:
                sys.exit("ERRO: colunas da fatia %d diferem das da primeira (%s)" % (k, path))
            for r in rd:
                for c in ("src_ip", "dst_ip"):
                    if r[c].startswith(pre):
                        r[c] = norm + "." + r[c][len(pre):]
                r["fatia"] = k
                classes[r.get("Attack_Type", "?")] += 1
                w.writerow(r)
                n += 1
        per.append((k, n))
os.replace(tmp, out)
print("*** %s: %d fluxos em %d fatias -> %s" % (proto, sum(n for _, n in per), len(per), out))
print("    por fatia: " + " ".join("%d:%d" % kn for kn in per))
print("    por classe: " + " ".join("%s=%d" % kv for kv in sorted(classes.items())))
