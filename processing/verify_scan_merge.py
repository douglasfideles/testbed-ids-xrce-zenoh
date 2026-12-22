#!/usr/bin/env python3
"""Conferência do D2-wifi final (janelas de Scan recapturadas já incorporadas).

O aceite da recaptura foi feito antes, num cenário à parte (quality_scanfix.py, D2-wifi-scan).
Depois dele o splice ganhou três ajustes (MAC da fatia original, fluxos inseridos na posição da
janela, fim da janela = início + duração da recaptura). Este script confere que o dataset final
é o cenário aceito mais esses ajustes, e nada além:

  a. contagens   classes fora de Scan/Benign idênticas às da captura original; Scan a 0,5 % e
                 Benign a 1 % do cenário aceito; Scan entre 0,85x e 1,15x do D1;
  b. MAC         cada fatia com um único octeto de fatia nos MACs emulados (00:02:00:<fatia>:..);
  c. ordem       blocos de `fatia` contíguos no arquivo, como na captura original;
  d. rótulos     fluxos de Scan dentro das janelas dos rótulos ajustados (+60 s de cauda);
  e. ranking     score de cada feature a menos de 0,02 do cenário aceito; ρ a menos de 0,03 nos
                 rankings não saturados (revisto depois de ver o resultado; ver QUALIDADE.md).

Uso: verify_scan_merge.py --root /root/analise
Saída: <root>/docs/analise-d2-wifi/QUALIDADE.md (aceite + esta conferência); código 0 ou 1.
"""
from __future__ import annotations

import argparse
import csv
import datetime as dt
import glob
import json
import sys
from pathlib import Path

import pandas as pd

INTACT = ["DoS-Heavy", "DoS-Light", "Fuzzing", "DiscoveryFlood", "RoguePublisher", "MitM"]
PROTOS = [("xrce", "XRCE-DDS"), ("zenoh", "Zenoh")]
T = "bidirectional_first_seen_ms"
MAC = r"^00:02:00:([0-9a-f]{2}):[0-9a-f]{2}:[0-9a-f]{2}$"


def runs(s: pd.Series) -> int:
    return int((s != s.shift()).sum())


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", type=Path, default=Path("/root/analise"))
    ap.add_argument("--final", default="D2-wifi")
    ap.add_argument("--accepted", default="D2-wifi-scan")
    ap.add_argument("--pre", default="pre-scan", help="pasta com a captura original e o cenário aceito")
    ap.add_argument("--labels", default="d2-emulation/runs/d2-wifi-final")
    ap.add_argument("--ref", default="D1")
    a = ap.parse_args()
    R = a.root
    out_dir = R / "docs" / f"analise-{a.final.lower()}"
    acc_dir = R / "docs" / f"analise-{a.accepted.lower()}"
    rows = []

    def add(crit, proto, medida, valor, limite, ok):
        rows.append((crit, proto, medida, str(valor), limite, bool(ok)))

    chk = pd.read_csv(out_dir / "checagens.csv")
    for p, pn in PROTOS:
        rep = lambda d: json.loads((d / f"dataset-{p}.report.json").read_text())["classes_entrada"]
        rf = rep(R / f"datasets-sem-ruido/{a.final}")
        ro = rep(R / a.pre / f"datasets-sem-ruido/{a.final}")
        ra = rep(R / a.pre / f"datasets-sem-ruido/{a.accepted}")
        dif = {c: (ro.get(c, 0), rf.get(c, 0)) for c in INTACT if ro.get(c, 0) != rf.get(c, 0)}
        add("a contagens", pn, "classes diferentes da captura original", dif or "nenhuma", "nenhuma", not dif)
        for c, tol in (("Scan", 0.005), ("Benign", 0.01)):
            add("a contagens", pn, f"{c}: aceito → final", f"{ra.get(c, 0)} → {rf.get(c, 0)}", f"±{100 * tol:g} %",
                abs(rf.get(c, 0) - ra.get(c, 0)) <= tol * max(ra.get(c, 0), 1))
        d1 = float(chk[(chk.protocolo == p) & (chk.metrica == "Scan: fluxos")][a.ref].iloc[0])
        add("a contagens", pn, f"Scan: fluxos / {a.ref}", f"{rf.get('Scan', 0) / d1:.2f}x", "0,85x a 1,15x",
            0.85 <= rf.get("Scan", 0) / d1 <= 1.15)

        cols = [T, "Attack_Type", "fatia", "src_mac", "dst_mac"]
        for fam in ("sem-ruido", "limpos"):
            f = pd.read_csv(R / f"datasets-{fam}/{a.final}/dataset-{p}.csv", usecols=cols, dtype={"fatia": str})
            o = pd.read_csv(R / a.pre / f"datasets-{fam}/{a.final}/dataset-{p}.csv", usecols=["fatia"], dtype={"fatia": str})
            oct_ = pd.concat([f[["fatia"]].assign(o=f[c].str.extract(MAC, expand=False)) for c in ("src_mac", "dst_mac")])
            per = oct_.dropna().groupby("fatia").o.nunique()
            add("b MAC", pn, f"{fam}: fatias com mais de um octeto de fatia", int((per > 1).sum()), "0", (per <= 1).all())
            add("c ordem", pn, f"{fam}: blocos de fatia (original → final)", f"{runs(o.fatia)} → {runs(f.fatia)}",
                "iguais", runs(o.fatia) == runs(f.fatia))
            if fam == "sem-ruido":
                tz = dt.timezone(dt.timedelta(hours=-3))
                ms = lambda s: int(dt.datetime.fromisoformat(s).replace(tzinfo=tz).timestamp() * 1000)
                wins = []
                for lf in sorted(glob.glob(str(R / a.labels / p / "slice*" / "labels" / f"labels-{p}-emu.v.csv"))):
                    wins += [(ms(r["inicio"]), ms(r["fim"])) for r in csv.DictReader(open(lf, encoding="utf-8"))
                             if r["tipo"] == "port_scan"]
                s = f[f.Attack_Type == "Scan"]
                inside = pd.Series(False, index=s.index)
                for ini, fim in wins:
                    inside |= s[T].between(ini, fim + 60000)
                add("d rótulos", pn, f"janelas de Scan nos rótulos ajustados / Scan fora delas",
                    f"{len(wins)} / {int((~inside).sum())} de {len(s)}", "9 / ≤ 0,1 %",
                    len(wins) == 9 and (~inside).sum() <= 0.001 * len(s))

    # e) ranking. A medida direta é o score de cada feature; o ρ só é exigido onde o ranking não está
    #    saturado (com muitas features empatadas em ~1,0, uma troca de 0,0002 no score muda o ρ em 0,05).
    sk = ["protocol", "attack", "feature", "variante"]
    sf = pd.read_csv(out_dir / "scores.csv")
    sa = pd.read_csv(acc_dir / "scores.csv")
    sm = sf[sf.scenario == a.final].merge(sa[sa.scenario == a.accepted], on=sk, suffixes=("_final", "_aceito"))
    sm["dif"] = (sm.score_final - sm.score_aceito).abs()
    ws = sm.loc[sm.dif.idxmax()]
    add("e ranking", "ambos", f"maior diferença de score de uma feature ({ws.feature}, {ws.attack}, {ws.protocol})",
        f"{ws.score_aceito:.3f} → {ws.score_final:.3f}", "≤ 0,02", len(sm) > 0 and sm.dif.max() <= 0.02)
    key = ["protocolo", "ataque", "variante"]
    fa = pd.read_csv(out_dir / "rank_agreement.csv")
    ac = pd.read_csv(acc_dir / "rank_agreement.csv")
    m = fa[fa.cenario == a.final].merge(ac[ac.cenario == a.accepted], on=key, suffixes=("_final", "_aceito"))
    m["dif"] = (m.spearman_final - m.spearman_aceito).abs()
    m["sat"] = m.saturadas_ref_final >= m.features_final / 3
    for sat, nome in ((False, "rankings não saturados"), (True, "rankings saturados (1/3 ou mais das features em ~1,0)")):
        g = m[m.sat == sat]
        if g.empty:
            continue
        w = g.loc[g.dif.idxmax()]
        add("e ranking", "ambos", f"{nome}: maior diferença de ρ ({w.ataque}, {w.protocolo}, {w.variante})",
            f"{w.spearman_aceito:.2f} → {w.spearman_final:.2f}", "informativo" if sat else "≤ 0,03",
            sat or g.dif.max() <= 0.03)

    ok = all(r[5] for r in rows)
    md = ["# Qualidade do D2-wifi com as janelas de Scan recapturadas", "",
          f"**Conferência do dataset final: {'APROVADO' if ok else 'REPROVADO'}** "
          f"({sum(r[5] for r in rows)} de {len(rows)} verificações passaram).", "",
          "## 1. Dataset final contra o cenário aceito", "",
          "O aceite (seção 2) foi feito num cenário à parte. Depois dele o splice passou a gravar o MAC da fatia "
          "original, a inserir os fluxos na posição da janela e a usar início + duração da recaptura como fim da "
          "janela. Esta tabela confere que o dataset final é o cenário aceito mais esses três ajustes.", "",
          "A verificação (e) foi revista DEPOIS de ver o resultado. A primeira versão exigia ρ a menos de 0,03 do "
          "cenário aceito em todos os ataques e reprovou DoS-Heavy, DoS-Light e Scan do XRCE-DDS na variante payload "
          "(1,00 → 0,95). Nesses três ataques 16 das 33 features têm score entre 0,9995 e 1,0000; a amostra de "
          "benignos sorteada mudou (a ordem das linhas mudou) e scores de 0,99983 viraram 1,00000, o que desfaz o "
          "empate e move o ρ. A maior diferença de score de uma feature em toda a análise está na tabela. Por isso "
          "o ρ passou a ser exigido só nos rankings não saturados, e o score por feature virou a medida direta.", "",
          "| Verificação | Protocolo | Medida | Valor | Limite | Passou |", "|---|---|---|---|---|---|"]
    md += [f"| {c} | {p} | {m_} | {v} | {l} | {'sim' if o else '**NÃO**'} |" for c, p, m_, v, l, o in rows]
    q = acc_dir / "QUALIDADE.md"
    if q.exists():
        md += ["", "## 2. Aceite da recaptura (critérios fixados antes de ver o resultado)", "",
               f"Nesta seção, `{a.final}` é a captura original e `{a.accepted}` é a versão com as janelas "
               "recapturadas, que virou o dataset final.", ""]
        md += [ln.replace("# Aceite", "### Aceite") for ln in q.read_text(encoding="utf-8").splitlines()]
    (out_dir / "QUALIDADE.md").write_text("\n".join(md) + "\n", encoding="utf-8")
    print("\n".join(md[:len(rows) + 10]))
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
