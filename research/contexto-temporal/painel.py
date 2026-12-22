#!/usr/bin/env python3
"""Painel de tudo o que já foi avaliado (runs/*/<modo>-<proto>.json) em Markdown.

    python3 painel.py [--modo subset|full|heldout] [--classes] [--out PAINEL.md]

Uma linha por (ideia, protocolo): score, macro-F1 de 8 classes por célula e, com --classes, o F1 das classes
que não estão em ~1,00 (as demais ficam fora para a tabela caber).
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
num = lambda x: f"{x:.3f}".replace(".", ",")


def rows(mode: str) -> list[dict]:
    out = []
    for f in sorted((HERE / "runs").glob(f"*/{mode}-*.json")):
        r = json.loads(f.read_text())
        if "resumo" not in r.get("resultado", {}) or "macro_por_celula" not in r["resultado"]["resumo"]:
            continue                                   # formato antigo (rodada preliminar local)
        out.append(r)
    return out


def table(mode: str, classes: bool) -> str:
    rs = rows(mode)
    if not rs:
        return f"(sem resultados no modo {mode})\n"
    cells = list(rs[0]["resultado"]["resumo"]["macro_por_celula"])
    lines = [f"### Modo `{mode}`: macro-F1 por célula (treino→teste)\n",
             "| Ideia | Protocolo | nº feat. novas | score | " + " | ".join(c.replace("->", "→") for c in cells) + " | regras |",
             "|---|---|---|---|" + "---|" * len(cells) + "---|"]
    for r in sorted(rs, key=lambda r: (r["proto"], -r["resultado"]["resumo"]["score"])):
        s = r["resultado"]["resumo"]
        lines.append(f"| {r['ideia']} | {r['proto']} | {len(r['resultado']['features_novas'])} | **{num(s['score'])}** | "
                     + " | ".join(num(s["macro_por_celula"][c]) for c in cells) + f" | {'ok' if s['regras_ok'] else 'FALHOU'} |")
    if classes:
        lines.append(f"\n### Modo `{mode}`: F1 por classe (só classes abaixo de 0,98 em alguma linha)\n")
        for c in cells:
            keep = sorted({k for r in rs for k, v in r["resultado"]["resumo"]["f1_classe_por_celula"][c].items() if v < 0.98})
            if not keep:
                lines.append(f"**{c}**: todas as classes ≥ 0,98 em todas as ideias.\n")
                continue
            lines += [f"**{c}**\n", "| Ideia | Protocolo | " + " | ".join(keep) + " |", "|---|---|" + "---|" * len(keep)]
            for r in sorted(rs, key=lambda r: (r["proto"], r["ideia"])):
                f1 = r["resultado"]["resumo"]["f1_classe_por_celula"][c]
                lines.append(f"| {r['ideia']} | {r['proto']} | " + " | ".join(num(f1[k]) if k in f1 else "—" for k in keep) + " |")
            lines.append("")
    return "\n".join(lines) + "\n"


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--modo", nargs="+", default=["subset", "ablate", "full", "heldout"])
    ap.add_argument("--classes", action="store_true")
    ap.add_argument("--out")
    a = ap.parse_args()
    txt = "\n".join(table(m, a.classes) for m in a.modo)
    if a.out:
        (HERE / a.out).write_text(txt)
    print(txt)


if __name__ == "__main__":
    main()
