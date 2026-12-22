#!/usr/bin/env python3
"""Confere que st2_ctx.py --ctx whole reproduz a 1ª semente do xrce-contexto.json da abertura (sai com 1 se não)."""
import json, sys
a = json.load(open("/root/analise/v6-abertura/xrce-contexto.json"))
b = json.load(open(sys.argv[1]))
ref = {(r["celula"], r["modelo"]): r for r in a["avaliacoes"] if r["semente"] == 20261123}
mx, n = 0.0, 0
for r in b["avaliacoes"]:
    o = ref[(r["celula"], r["modelo"])]
    d = max([abs(r["macro"] - o["macro"])] + [abs(r["f1_classe"][c] - o["f1_classe"][c]) for c in o["f1_classe"]])
    mx, n = max(mx, d), n + 1
    if r["n_treino"] != o["n_treino"]:
        print("n_treino difere", r["celula"], r["modelo"], r["n_treino"], o["n_treino"]); mx = 1
print(f"REPRO celulas={n} max_dif={mx:.2e}")
sys.exit(0 if mx < 1e-4 and n == 32 else 1)
