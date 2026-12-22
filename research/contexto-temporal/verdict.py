#!/usr/bin/env python3
"""Crítico determinístico: compara uma ideia com a melhor referência no mesmo modo. Não usa LLM.

    python3 verdict.py <ideia> <subset|ablate|full|heldout> [--proto xrce|zenoh] [--ref <ideia de referência>]

Com --proto (CRITÉRIO DA 2ª VOLTA, uma representação por protocolo):
  referência padrão = a linha de base (runs/b<dígito>*) com o maior score NESTE protocolo naquele modo;
  BOA         regras ok, ganho >= +0,010 no protocolo e nenhuma das duas campanhas (classico, netsecbed) perde
              mais de 0,005
  RUIM        ganho <= -0,010
  ENGENHARIA  o resto (inclui regra violada: conserte e rode de novo)
Sem --proto (critério da 1ª volta, mantido para comparação): média dos dois protocolos; BOA se o ganho médio for
>= +0,010 e nenhum protocolo perder mais de 0,005.
Ganho = score da ideia - score da referência; score = média das campanhas do macro-F1 médio das células.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
PROTOS = ["xrce", "zenoh"]
GOOD, BAD, LOSS = 0.010, -0.010, -0.005


def load(name: str, mode: str, protos) -> dict | None:
    out = {}
    for p in protos:
        f = HERE / "runs" / name / f"{mode}-{p}.json"
        if not f.exists():
            return None
        out[p] = json.loads(f.read_text())["resultado"]
    return out


def mean_score(r: dict) -> float:
    return sum(v["resumo"]["score"] for v in r.values()) / len(r)


def best_baseline(mode: str, protos) -> tuple[str, dict]:
    cands = [(d.name, load(d.name, mode, protos)) for d in sorted((HERE / "runs").iterdir())
             if d.is_dir() and d.name.startswith("b") and d.name[1:2].isdigit()]
    cands = [(n, r) for n, r in cands if r]
    if not cands:
        raise SystemExit(f"nenhuma linha de base com modo {mode} para {protos} em runs/")
    return max(cands, key=lambda x: mean_score(x[1]))


def changes(p, a, b) -> list:
    out = []
    for c, fa in a["f1_classe_por_celula"].items():
        if c not in b["f1_classe_por_celula"]:
            continue
        for k, v in fa.items():
            d = v - b["f1_classe_por_celula"][c].get(k, 0.0)
            if abs(d) >= 0.03:
                out.append((round(d, 3), f"{p} {c} {k}: {b['f1_classe_por_celula'][c].get(k, 0):.2f} -> {v:.2f}"))
    return out


def verdict(name: str, mode: str, ref_name: str | None = None, proto: str | None = None) -> dict:
    protos = [proto] if proto else PROTOS
    idea = load(name, mode, protos)
    if idea is None:
        raise SystemExit(f"faltam resultados de {name} no modo {mode} ({', '.join(protos)})")
    ref_name, ref = (ref_name, load(ref_name, mode, protos)) if ref_name else best_baseline(mode, protos)
    if ref is None:
        raise SystemExit(f"faltam resultados da referência {ref_name} no modo {mode}")
    out = dict(ideia=name, modo=mode, criterio="por protocolo" if proto else "média dos protocolos",
               referencia=ref_name, por_protocolo={}, maiores_mudancas=[])
    regras_ok = True
    for p in protos:
        a, b = idea[p]["resumo"], ref[p]["resumo"]
        regras_ok &= bool(a["regras_ok"])
        cel = {c: round(a["macro_por_celula"][c] - b["macro_por_celula"][c], 4) for c in a["macro_por_celula"]
               if c in b["macro_por_celula"]}
        camp = {c: round(a["score_por_campanha"][c] - b["score_por_campanha"][c], 4) for c in a["score_por_campanha"]}
        out["por_protocolo"][p] = dict(score=round(a["score"], 4), score_ref=round(b["score"], 4),
                                       ganho=round(a["score"] - b["score"], 4), ganho_por_campanha=camp,
                                       ganho_por_celula=cel, n_features=len(idea[p]["features_novas"] or []))
        out["maiores_mudancas"] += changes(p, a, b)
        if not a["regras_ok"]:
            out.setdefault("regras_violadas", {})[p] = {s: r["detalhes"][:4] for s, r in idea[p]["regras"].items()
                                                        if r["detalhes"]}
    out["maiores_mudancas"] = [m for _, m in sorted(out["maiores_mudancas"], key=lambda x: -abs(x[0]))[:12]]
    if proto:
        pp = out["por_protocolo"][proto]
        g, worst = pp["ganho"], min(pp["ganho_por_campanha"].values())
        out["ganho"] = g
        if not regras_ok:
            out["decisao"], out["motivo"] = "ENGENHARIA", "regra do avaliador violada"
        elif g >= GOOD and worst >= LOSS:
            out["decisao"], out["motivo"] = "BOA", f"ganho {g:+.4f} em {proto} sem perda numa campanha"
        elif g <= BAD:
            out["decisao"], out["motivo"] = "RUIM", f"ganho {g:+.4f} em {proto}"
        else:
            out["decisao"], out["motivo"] = "ENGENHARIA", f"ganho {g:+.4f}, pior campanha {worst:+.4f}"
        return out
    g = [out["por_protocolo"][p]["ganho"] for p in PROTOS]
    out["ganho_medio"] = round(sum(g) / len(g), 4)
    if not regras_ok:
        out["decisao"], out["motivo"] = "ENGENHARIA", "regra do avaliador violada"
    elif out["ganho_medio"] >= GOOD and min(g) >= LOSS:
        out["decisao"], out["motivo"] = "BOA", f"ganho médio {out['ganho_medio']:+.4f} sem perda num protocolo"
    elif out["ganho_medio"] <= BAD:
        out["decisao"], out["motivo"] = "RUIM", f"ganho médio {out['ganho_medio']:+.4f}"
    else:
        out["decisao"], out["motivo"] = "ENGENHARIA", (f"ganho médio {out['ganho_medio']:+.4f}, mínimo por "
                                                       f"protocolo {min(g):+.4f}")
    return out


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("ideia")
    ap.add_argument("modo", choices=["subset", "ablate", "full", "heldout"])
    ap.add_argument("--proto", choices=PROTOS)
    ap.add_argument("--ref")
    a = ap.parse_args()
    print(json.dumps(verdict(a.ideia, a.modo, a.ref, a.proto), ensure_ascii=False, indent=1))


if __name__ == "__main__":
    main()
