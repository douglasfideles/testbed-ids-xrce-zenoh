#!/usr/bin/env python3
"""Aceite do cenário com as janelas de Scan recapturadas (D2-wifi-scan) contra o D2-wifi original.

Critérios fixados ANTES de ver o resultado (02/12/2026):
  1. captura      as duas recapturas com FATIA OK, 0 pacotes perdidos e 9 janelas rotuladas;
  2. volume       fluxos de Scan entre 0,85x e 1,15x do D1, por protocolo;
  3. intactos     DoS-Heavy, DoS-Light, Fuzzing, DiscoveryFlood, RoguePublisher e MitM com a
                  MESMA contagem do D2-wifi original (o splice só pode mexer em Scan e Benign);
  4. benigno      fluxos benignos a menos de 5 % do original;
  5. regressão    checagens que não são de Scan iguais às do original (2 % ou 0,5 unidade) e
                  ρ do ranking de cada ataque sem cair mais que 0,05.

Uso: quality_scanfix.py --root /root/analise [--orig D2-wifi] [--new D2-wifi-scan]
Saída: <root>/docs/analise-<new>/QUALIDADE.md e código de saída 0 (aprovado) ou 1 (reprovado).
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

import pandas as pd

INTACT = ["DoS-Heavy", "DoS-Light", "Fuzzing", "DiscoveryFlood", "RoguePublisher", "MitM"]
PROTOS = [("xrce", "XRCE-DDS"), ("zenoh", "Zenoh")]


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", type=Path, default=Path("/root/analise"))
    ap.add_argument("--orig", default="D2-wifi")
    ap.add_argument("--new", default="D2-wifi-scan")
    ap.add_argument("--ref", default="D1")
    a = ap.parse_args()
    R = a.root
    out_dir = R / "docs" / f"analise-{a.new.lower()}"
    rows = []                                   # (critério, protocolo, medida, valor, limite, ok)

    def add(crit, proto, medida, valor, limite, ok):
        rows.append((crit, proto, medida, str(valor), limite, bool(ok)))

    # 1) captura
    log = (R / "recapture.log").read_text(encoding="utf-8", errors="replace")
    for p, pn in PROTOS:
        m = re.search(rf"rc=(\d+) tag=scanfix-{p}.*?RECAPTURA_FIM scanfix-{p}", log, re.S)
        blk = m.group(0) if m else ""
        drops = re.findall(r"(\d+) packets dropped by kernel", blk)
        jan = re.search(r"rótulos: (\d+) janelas", blk)
        syn = re.search(r"SYN por sonda=([\d.]+)", blk)
        add("1 captura", pn, "run_wifi rc / FATIA OK", f"{m.group(1) if m else '?'} / {'sim' if 'FATIA OK' in blk else 'não'}",
            "0 / sim", bool(m) and m.group(1) == "0" and "FATIA OK" in blk)
        add("1 captura", pn, "pacotes perdidos na captura", ",".join(drops) or "?", "0", bool(drops) and all(d == "0" for d in drops))
        add("1 captura", pn, "janelas rotuladas", jan.group(1) if jan else "?", "9", bool(jan) and jan.group(1) == "9")
        add("1 captura", pn, "SYN por sonda", syn.group(1) if syn else "?", "≤ 1,05", bool(syn) and float(syn.group(1)) <= 1.05)

    # 2-4) contagens (relatório da limpeza sem-ruído = classes na entrada)
    chk = pd.read_csv(out_dir / "checagens.csv")
    for p, pn in PROTOS:
        ro = json.loads((R / f"datasets-sem-ruido/{a.orig}/dataset-{p}.report.json").read_text())["classes_entrada"]
        rn = json.loads((R / f"datasets-sem-ruido/{a.new}/dataset-{p}.report.json").read_text())["classes_entrada"]
        sp = json.loads((R / f"datasets-sem-ruido/{a.new}/splice-{p}.json").read_text())
        d1 = float(chk[(chk.protocolo == p) & (chk.metrica == "Scan: fluxos")][a.ref].iloc[0])
        ratio_new, ratio_old = rn.get("Scan", 0) / d1, ro.get("Scan", 0) / d1
        add("2 volume", pn, f"Scan: fluxos / {a.ref} (original {ratio_old:.2f}x)", f"{ratio_new:.2f}x", "0,85x a 1,15x",
            0.85 <= ratio_new <= 1.15)
        add("2 volume", pn, "janelas trocadas (removidos → inseridos)",
            f"{sp['janelas']} ({sum(sp['removidos'].values())} → {sum(sp['inseridos'].values())})", "9", sp["janelas"] == 9)
        dif = {c: (ro.get(c, 0), rn.get(c, 0)) for c in INTACT if ro.get(c, 0) != rn.get(c, 0)}
        add("3 intactos", pn, "classes com contagem diferente do original", dif or "nenhuma", "nenhuma", not dif)
        b0, b1 = ro.get("Benign", 0), rn.get("Benign", 0)
        add("4 benigno", pn, f"Benign: fluxos ({b0} → {b1})", f"{100 * (b1 - b0) / max(b0, 1):+.1f} %", "±5 %",
            abs(b1 - b0) <= 0.05 * max(b0, 1))

    # 5) regressão das checagens e do ranking
    for r in chk.to_dict("records"):
        if r["metrica"].startswith("Scan"):
            continue
        o, n = r.get(a.orig), r.get(a.new)
        if pd.isna(o) or pd.isna(n):
            continue
        tol = max(0.5, 0.02 * abs(o))
        if abs(n - o) > tol:
            add("5 regressão", dict(PROTOS)[r["protocolo"]], r["metrica"], f"{o:g} → {n:g}", "igual ao original", False)
    if not any(x[0] == "5 regressão" for x in rows):
        add("5 regressão", "ambos", "checagens fora de Scan", "todas iguais ao original", "igual ao original", True)
    agr = pd.read_csv(out_dir / "rank_agreement.csv")
    agr = agr[agr.variante == "bruto"]
    piv = agr.pivot_table(index=["protocolo", "ataque"], columns="cenario", values="spearman")
    if a.orig in piv and a.new in piv:
        piv["queda"] = piv[a.orig] - piv[a.new]
        worst = piv["queda"].idxmax()
        add("5 regressão", "ambos", f"maior queda de ρ (em {worst[1]}, {dict(PROTOS)[worst[0]]})",
            f"{piv.loc[worst, a.orig]:.2f} → {piv.loc[worst, a.new]:.2f}", "queda ≤ 0,05", piv["queda"].max() <= 0.05)
        sc = piv.xs("Scan", level="ataque")
        add("5 regressão", "ambos", "ρ do Scan (XRCE / Zenoh), original → novo",
            " / ".join(f"{sc.loc[p, a.orig]:.2f} → {sc.loc[p, a.new]:.2f}" for p, _ in PROTOS), "informativo", True)

    ok = all(r[5] for r in rows)
    md = [f"# Aceite do {a.new} contra o {a.orig}", "",
          f"**Resultado: {'APROVADO' if ok else 'REPROVADO'}** ({sum(r[5] for r in rows)} de {len(rows)} verificações passaram).", "",
          "Critérios fixados antes de olhar o resultado; ver o cabeçalho de `processing/quality_scanfix.py`.", "",
          "| Critério | Protocolo | Medida | Valor | Limite | Passou |", "|---|---|---|---|---|---|"]
    md += [f"| {c} | {p} | {m} | {v} | {l} | {'sim' if o else '**NÃO**'} |" for c, p, m, v, l, o in rows]
    (out_dir / "QUALIDADE.md").write_text("\n".join(md) + "\n", encoding="utf-8")
    print("\n".join(md))
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
