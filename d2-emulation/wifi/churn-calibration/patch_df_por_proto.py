#!/usr/bin/env python3
"""DF_DOWNLINK por protocolo: DF_DOWNLINK_XRCE / DF_DOWNLINK_ZENOH têm precedência sobre DF_DOWNLINK. Idempotente."""
import sys
p = sys.argv[1]; s = open(p, encoding="utf-8").read()
a = 'DF_DOWNLINK = env("DF_DOWNLINK", "")\n'
if a not in s: print("já aplicado"); sys.exit(0)
s = s.replace(a, 'DF_DOWNLINK = env("DF_DOWNLINK_%s" % PROTO.upper(), env("DF_DOWNLINK", ""))   # por protocolo, se definido\n')
open(p, "w", encoding="utf-8", newline="\n").write(s); print("aplicado em", p)
