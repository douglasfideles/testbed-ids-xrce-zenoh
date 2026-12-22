#!/usr/bin/env python3
# Benigno nó <-> broker por classe de ataque presente no bloco de 10 min (D1 e D2).
# Lê a saída de stat_compare.py (<dir>/benigno10min-<p>.csv) e os rótulos do D1; para cada
# classe, compara os blocos que contêm uma janela da classe com os que não contêm.
# Os blocos com DiscoveryFlood ficam fora da base das demais classes (efeito físico no Wi-Fi).
# Uso: stat_benign_by_class.py [dir]   -> escreve <dir>/benigno-por-classe.md
import datetime as dt, os, sys
import pandas as pd

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
D = sys.argv[1] if len(sys.argv) > 1 else "docs/estatistica-36h-v2"
TZ = dt.timezone(dt.timedelta(hours=-3)); BIN = 600
LABELS = {"xrce": "labels/run4/labels-xrce-3d.csv", "zenoh": "labels/run5/labels-zenoh-3d.validas.csv"}
os.chdir(ROOT)
out = ["# Benigno nó ↔ broker por classe de ataque no bloco de 10 min", "",
       "Gerado por `processing/stat_benign_by_class.py`. Razões de medianas de pacotes por bloco.",
       "Para as classes que não são DiscoveryFlood, a base são os blocos sem DiscoveryFlood.", ""]
for p, nome in (("xrce", "XRCE-DDS"), ("zenoh", "Zenoh")):
    w = pd.read_csv(LABELS[p])
    w["ini"] = [dt.datetime.fromisoformat(x).replace(tzinfo=TZ).timestamp() for x in w.inicio]
    w["fim"] = [max(dt.datetime.fromisoformat(x).replace(tzinfo=TZ).timestamp(), i + 120) for x, i in zip(w.fim, w.ini)]
    w["classe"] = w.rotulo.str.replace("ATTACK-", "")
    b = pd.read_csv(os.path.join(D, f"benigno10min-{p}.csv")); b = b[b.valido].copy()
    s = b.bloco.to_numpy() * BIN
    for c in sorted(w.classe.unique()):
        ww = w[w.classe == c]
        b["tem_" + c] = [bool(((ww.ini < x + BIN) & (ww.fim > x)).any()) for x in s]
    base = b[~b.tem_DiscoveryFlood]
    out += [f"## {nome} ({len(b)} blocos válidos)", "",
            "| Classe no bloco | Blocos | D2/D1 (mediana) | D1: com / sem a classe | D2: com / sem a classe |",
            "|---|---:|---:|---:|---:|"]
    for c in sorted(w.classe.unique()):
        g, o = (b[b.tem_DiscoveryFlood], base) if c == "DiscoveryFlood" else (base[base["tem_" + c]], base[~base["tem_" + c]])
        if len(g) == 0 or len(o) == 0:
            continue
        out.append(f"| {c} | {len(g)} | {g.razao.median():.3f} | {g.pacotes_D1.median() / o.pacotes_D1.median():.3f} "
                   f"| {g.pacotes_D2.median() / o.pacotes_D2.median():.3f} |")
    out.append("")
out += ["MitM: a queda de ~3–7 % é de rotulagem (na release v2 o fluxo desviado da vítima sai de Benign e vira MitM),",
        "não de perda de tráfego."]
open(os.path.join(D, "benigno-por-classe.md"), "w", encoding="utf-8").write("\n".join(out) + "\n")
print("ok ->", os.path.join(D, "benigno-por-classe.md"))
