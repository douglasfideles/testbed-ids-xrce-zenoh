#!/usr/bin/env python3
# Junta os *.report.json do clean_dataset.py numa tabela markdown (antes -> depois por classe,
# e o que saiu por motivo). Uso: summarize_clean.py datasets-limpos > datasets-limpos/RESUMO.md
import glob, json, os, sys

CLASSES = ["Benign", "DoS-Heavy", "DoS-Light", "Fuzzing", "Scan", "DiscoveryFlood",
           "RoguePublisher", "Recon", "MitM"]
base = sys.argv[1] if len(sys.argv) > 1 else "datasets-limpos"
reps = []
for p in sorted(glob.glob(os.path.join(base, "D*", "*.report.json"))):
    r = json.load(open(p))
    proto = "XRCE" if "xrce" in os.path.basename(p) else "Zenoh"
    reps.append((r["cenario"], proto, r))
reps.sort(key=lambda x: (x[1], x[0]))
f = lambda n: f"{n:,}".replace(",", ".")

print("## Fluxos por classe: original → limpo\n")
print("| Classe | " + " | ".join(f"{c} {p}" for c, p, _ in reps) + " |")
print("|---|" + "---:|" * len(reps))
for cl in CLASSES:
    cells = []
    for _, _, r in reps:
        a = r["classes_entrada"].get(cl, 0); b = r["classes_limpo"].get(cl, 0)
        cells.append("—" if a == 0 and b == 0 else f"{f(a)} → **{f(b)}**")
    print(f"| {cl} | " + " | ".join(cells) + " |")
print("| **Total** | " + " | ".join(
    f"{f(r['fluxos_entrada'])} → **{f(r['fluxos_limpo'])}** ({100*r['fluxos_limpo']/r['fluxos_entrada']:.0f}%)"
    for _, _, r in reps) + " |")

print("\n## O que saiu (fluxos, por motivo)\n")
motivos = []
for _, _, r in reps:
    for m in r["removidos_por_motivo"]:
        if m not in motivos:
            motivos.append(m)
print("| Motivo | " + " | ".join(f"{c} {p}" for c, p, _ in reps) + " |")
print("|---|" + "---:|" * len(reps))
for m in motivos:
    cells = []
    for _, _, r in reps:
        d = r["removidos_por_motivo"].get(m, {})
        n = sum(d.values())
        ben = d.get("Benign", 0)
        cells.append("—" if n == 0 else (f(n) + (f" ({f(ben)} Benign)" if ben and ben != n else "")))
    print(f"| {m} | " + " | ".join(cells) + " |")

print("\n## Por que ficou (regra do filtro)\n")
regras = []
for _, _, r in reps:
    for m in r["mantidos_por_regra"]:
        if m not in regras:
            regras.append(m)
print("| Regra | " + " | ".join(f"{c} {p}" for c, p, _ in reps) + " |")
print("|---|" + "---:|" * len(reps))
for m in regras:
    print(f"| {m} | " + " | ".join(
        (f(sum(r["mantidos_por_regra"].get(m, {}).values())) or "—") if sum(r["mantidos_por_regra"].get(m, {}).values()) else "—"
        for _, _, r in reps) + " |")

print("\n## Controles\n")
print("| | " + " | ".join(f"{c} {p}" for c, p, _ in reps) + " |")
print("|---|" + "---:|" * len(reps))
print("| Linhas NaN/Inf removidas | " + " | ".join(f(sum(r["linhas_invalidas_NaN_Inf"].values())) for _, _, r in reps) + " |")
print("| Valores nas colunas removidas | " + " | ".join(f(sum(r["colunas_removidas_com_valor"].values())) for _, _, r in reps) + " |")
print("| Duplicatas de features (mantidas) | " + " | ".join(
    f"{f(sum(r['duplicatas_de_features_no_limpo'].values()))} ({100*sum(r['duplicatas_de_features_no_limpo'].values())/max(r['fluxos_limpo'],1):.0f}%)"
    for _, _, r in reps) + " |")
