#!/usr/bin/env python3
"""Tabela pequena dos controles (i)-(v) a partir de dos-scan/diag/out/<modulo>.json (saída de benign_episodio_perm.py).

Uso: python3 dos-scan/diag/resumo.py [out/b1_kdd.json ...]   (sem argumentos: todos os out/*.json)
Só lê JSON pequenos; não treina nada.
"""
import json
import sys
from pathlib import Path

OUT = Path(__file__).resolve().parent / "out"
CELLS = ["D1->D1", "D1->D2-wifi", "D2-wifi->D1", "D2-wifi->D2-wifi"]


def fmt(x, d=3):
    return "—" if x is None else (f"{x:.{d}f}" if isinstance(x, float) else str(x))


def crit_i(ib):
    """(i): recall dentro (60 s, todos os destinos) >= 0,99 e >= recall fora - 0,01, em todas as células."""
    ok, low_n = True, False
    for cell, parts in ib.items():
        for part, d in parts.items():
            for pad in ("2s", "60s"):
                dn = d[f"dentro_trio_{pad}"]
                fo = d["fora_de_ataque_60s"]
                if dn["n"] == 0:
                    low_n = True
                    continue
                if dn["n"] < 50:
                    low_n = True
                if dn["recall"] < 0.99 or (fo["recall"] is not None and dn["recall"] < fo["recall"] - 0.01):
                    ok = False
    return ok, low_n


def main():
    files = [Path(x) for x in sys.argv[1:]] or sorted(p for p in OUT.glob("*.json") if not p.name.startswith("smoke"))
    for p in files:
        r = json.loads(p.read_text())
        print(f"\n=== {r['modulo']}  ({r['n_features_novas']} features novas; {r.get('segundos', '?')} s)")
        jp = r["janelas_por_classe"]
        print("janelas treino/teste do trio: " + "; ".join(
            f"{s}: " + ", ".join(f"{c} {v[c]['treino']}/{v[c]['teste']}" for c in ("DoS-Heavy", "DoS-Light", "Scan"))
            for s, v in jp.items()))
        print("referência (XGB, cap 2000, 3 sementes, teste inteiro): F1 Benign / DoS-H / DoS-L / Scan | trio cap ± sd")
        for c in CELLS:
            f = r["referencia"][c]["f1_media"]
            ref = r["referencia"][c]
            print(f"  {c:18s} {f['Benign']:.3f} / {f['DoS-Heavy']:.3f} / {f['DoS-Light']:.3f} / {f['Scan']:.3f}"
                  f" | {ref['trio_cap_media']:.3f} ± {ref['trio_cap_desvio']:.3f}")
        print("(i) recall do Benign [n]: dentro trio 2 s | 60 s | 60 s mesmo destino | 60 s outro destino | fora 60 s;"
              " F1 Benign no intervalo 60 s; erros dentro 60 s")
        for c in CELLS:
            for part, d in r["i_benign"][c].items():
                cols = [d[k] for k in ("dentro_trio_2s", "dentro_trio_60s", "dentro_trio_60s_mesmo_destino",
                                       "dentro_trio_60s_outro_destino", "fora_de_ataque_60s")]
                print(f"  {c:18s} {part:9s} " + " | ".join(f"{fmt(x['recall'])} [{x['n']}]" for x in cols)
                      + f"; F1 {d['f1_benign_dentro_trio_60s']['f1']:.3f}; {d['dentro_trio_60s']['erros_para_soma_3_sementes']}")
        ok_i, low = crit_i(r["i_benign"])
        print(f"  critério (i): {'PASSA' if ok_i else 'FALHA'}" + ("  (alguma célula com n < 50: sem poder)" if low else ""))
        if r["ii_perm_trio"]:
            print("(ii) permutação do rótulo entre as 18 janelas de treino do trio: obs | média perm | p95 | máx | p")
            for c in CELLS:
                d = r["ii_perm_trio"][c]
                print(f"  {c:18s} {d['obs']:.3f} | {d['perm_media']:.3f} | {d['perm_p95']:.3f} | {d['perm_max']:.3f}"
                      f" | {d['p']:.4f}  (n={d['n_perm']}, janelas que mantêm rótulo {d['fracao_media_janelas_que_mantem_rotulo']})")
            m = sum(r["ii_perm_trio"][c]["perm_media"] for c in CELLS) / 4
            pmax = max(r["ii_perm_trio"][c]["p"] for c in CELLS)
            print(f"  critério (ii): média {m:.3f} <= 0,45 e p <= 0,01 -> {'PASSA' if m <= 0.45 and pmax <= 0.01 else 'FALHA'}")
        if r["iii_perm_contexto"]:
            print("(iii) contexto permutado dentro da classe: trio obs (s0) | ref 3 sementes ± sd | perm média (mín) | Δ")
            okc = True
            for c in CELLS:
                d = r["iii_perm_contexto"][c]
                print(f"  {c:18s} {d['trio_obs_semente0']:.3f} | {d['trio_ref_media_3_sementes']:.3f} ± "
                      f"{d['trio_ref_desvio_sementes']:.3f} | {d['trio_perm_media']:.3f} ({d['trio_perm_min']:.3f}) | "
                      f"{d['variacao_trio']:+.4f}  Benign {d['benign_perm_media']:.3f} macro {d['macro_perm_media']:.3f}")
                okc &= abs(d["variacao_trio"]) <= max(0.01, d["trio_ref_desvio_sementes"])
            print(f"  critério (iii): {'PASSA' if okc else 'FALHA'}")
        if r["iv_loeo"]:
            print("(iv) recall por episódio do trio: no próprio cenário (18 LOEO + 9 teste) | transferência (27 do outro)")
            oki = True
            for s, d in r["iv_loeo"].items():
                a, t = d["no_proprio"], d["transferencia"]
                pc = ", ".join(f"{c} {v['min']:.3f}" for c, v in a["por_classe"].items())
                pt = ", ".join(f"{c} {v['min']:.3f}" for c, v in t["por_classe"].items())
                print(f"  {s:8s} mín {a['recall_min']:.3f}, <0,9: {a['n_abaixo_0_9']}, <0,95: {a['n_abaixo_0_95']} ({pc})"
                      f" | {t['celula']} mín {t['recall_min']:.3f}, <0,9: {t['n_abaixo_0_9']} ({pt})")
                oki &= a["recall_min"] >= 0.95 and t["recall_min"] >= 0.9
            print(f"  critério (iv) (mín >= 0,95 no próprio; nenhum < 0,9 nos dois): {'PASSA' if oki else 'FALHA'}")
        print("(v) contaminação (fração dos fluxos do trio com OUTRA classe de ataque na janela) e corte na fronteira")
        okv = True
        for s, d in r["v_contaminacao"].items():
            for key in ("src_ip_2s", "src_ip_60s", "dst_ip_60s"):
                v = d[key]
                print(f"  {s:8s} {key:11s} " + ", ".join(
                    f"{c} {v[c]['frac_com_outro_ataque']:.4f} (Benign {v[c]['frac_com_benign']:.4f})" for c in v))
                if key.startswith("src"):
                    okv &= all(v[c]["frac_com_outro_ataque"] < 0.01 for c in v)
            for c, b in r["v_corte_fronteira"].get(s, {}).items():
                print(f"  {s:8s} corte {c:9s} células >1%: {b['frac_celulas_gt1pct']:.4f}, fluxos com alguma >1%: "
                      f"{b['frac_fluxos_algum_gt1pct']:.4f}, mudança média {b['media_rel']:.4f} (pior ep. "
                      f"{b['pior_episodio_media_rel']:.4f}); sem vinc_*: >1% {b.get('sem_vinc_frac_celulas_gt1pct', 0):.4f}, "
                      f"média {b.get('sem_vinc_media_rel', 0):.4f}; {b['colunas_que_mais_mudam']}")
                okv &= b.get("sem_vinc_media_rel", b["media_rel"]) < 0.01
        print(f"  critério (v): {'PASSA' if okv else 'FALHA'}")


if __name__ == "__main__":
    main()
