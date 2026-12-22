#!/usr/bin/env python3
"""Conferência do D2-wifi depois do padding de 60 B e da recaptura do DoS-Heavy do Zenoh.

Critérios fixados ANTES de olhar o resultado (02/12/2026):
  a) contagem de fluxos por classe igual à da versão anterior, exceto DoS-Heavy e Benign do Zenoh
     (as janelas de DoS-Heavy foram trocadas pela recaptura);
  b) fluxos que chegam ao broker com menor pacote de ida abaixo de 60 B: no máximo 0,5 %
     (no D1 é ~0 %); antes do padding era quase 100 %;
  c) DoS-Heavy do Zenoh: no máximo 1 % dos fluxos com mais de um pacote de volta (SYN-ACK
     retransmitido; no D1 é ~0 %) e contagem entre 0,93x e 1,07x da do D1.

Uso: verify_pad_dos.py --root /root/analise --pre pre-pad [--new D2-wifi] [--ref D1] --out <QUALIDADE.md>
Sai com código 0 se tudo passou, 2 se algum critério reprovou.
"""
import argparse
import json
import sys
from pathlib import Path

import pandas as pd

COLS = ["Attack_Type", "dst_ip", "src2dst_min_ps", "src2dst_packets", "dst2src_packets", "bidirectional_duration_ms"]
BROKER = {"xrce": {"D1": "192.168.0.101", "emu": "10.0.0.101"}, "zenoh": {"D1": "192.168.0.101", "emu": "10.0.1.101"}}


def load(path: Path) -> pd.DataFrame:
    return pd.read_csv(path, usecols=COLS, dtype={"Attack_Type": "category", "dst_ip": "category"})


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", required=True)
    ap.add_argument("--pre", required=True)
    ap.add_argument("--new", default="D2-wifi")
    ap.add_argument("--ref", default="D1")
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    root = Path(a.root)
    n = lambda v, d=3: f"{v:.{d}f}".replace(".", ",")
    L = ["# Conferência: padding de 60 B e recaptura do DoS-Heavy", "",
         "Gerado por `processing/verify_pad_dos.py`. Critérios fixados antes de olhar o resultado; família sem-ruído "
         "(a que mantém todos os fluxos).", ""]
    checks = []
    for p in ("xrce", "zenoh"):
        new = load(root / "datasets-sem-ruido" / a.new / f"dataset-{p}.csv")
        pre = load(root / a.pre / "datasets-sem-ruido" / a.new / f"dataset-{p}.csv")
        ref = load(root / "datasets-sem-ruido" / a.ref / f"dataset-{p}.csv")
        cn, cp, cr = (d.Attack_Type.value_counts() for d in (new, pre, ref))
        L += [f"## {p}", "", "| Classe | Antes | Agora | Diferença | " + a.ref + " | Agora/" + a.ref + " |", "|---|---|---|---|---|---|"]
        for k in sorted(set(cn.index) | set(cp.index)):
            x, y, z = int(cp.get(k, 0)), int(cn.get(k, 0)), int(cr.get(k, 0))
            L.append(f"| {k} | {x} | {y} | {y - x:+d} | {z} | {n(y / z, 2) if z else '—'} |")
            livre = p == "zenoh" and k in ("DoS-Heavy", "Benign")
            if not livre:
                checks.append((f"{p}: contagem de {k} igual à anterior", x == y, f"{x} → {y}"))
        L.append("")

        def lt60(d, ip):
            q = d[(d.dst_ip == ip) & (d.src2dst_packets > 0)]
            return float((q.src2dst_min_ps < 60).mean()) if len(q) else float("nan")
        f_new, f_pre, f_ref = lt60(new, BROKER[p]["emu"]), lt60(pre, BROKER[p]["emu"]), lt60(ref, BROKER[p]["D1"])
        L += [f"Fluxos para o broker com menor pacote de ida < 60 B: antes {n(100 * f_pre, 2)} %, agora {n(100 * f_new, 2)} %, "
              f"{a.ref} {n(100 * f_ref, 2)} %.", ""]
        checks.append((f"{p}: fluxos para o broker com pacote de ida < 60 B ≤ 0,5 %", f_new <= 0.005, f"{n(100 * f_new, 2)} %"))
        # informativo (não é critério): fluxos que o nfstream decodifica como túnel. Com o quadro completado
        # até 60 B, o pacote UDP vazio do hping3 com uma certa porta de origem passa a ter "conteúdo" e vira
        # um fluxo à parte (1 por volta do contador de portas). Acontece no físico; sem padding, não.
        def tun(base):
            f = base / f"dataset-{p}.report.json"
            return json.loads(f.read_text()).get("colunas_removidas_com_valor", {}).get("tunnel_id", 0) if f.exists() else None
        t_new, t_pre, t_ref = (tun(root / "datasets-sem-ruido" / a.new), tun(root / a.pre / "datasets-sem-ruido" / a.new),
                               tun(root / "datasets-sem-ruido" / a.ref))
        L += [f"Fluxos com `tunnel_id` (informativo, explica diferença de contagem no DoS): antes {t_pre}, agora {t_new}, "
              f"{a.ref} {t_ref if t_ref is not None else 'sem relatório aqui (39 no pacote v2)'}.", ""]
        if p == "zenoh":
            def heavy(d):
                h = d[d.Attack_Type == "DoS-Heavy"]
                return len(h), float((h.dst2src_packets > 1).mean()), float(h.bidirectional_duration_ms.median())
            (hn, rn, dn), (hp, rp, dp), (hr, rr, dr) = heavy(new), heavy(pre), heavy(ref)
            L += ["DoS-Heavy:", "", "| | Fluxos | Com SYN-ACK retransmitido | Duração mediana (ms) |", "|---|---|---|---|",
                  f"| Antes | {hp} | {n(100 * rp, 2)} % | {n(dp, 1)} |", f"| Agora | {hn} | {n(100 * rn, 2)} % | {n(dn, 1)} |",
                  f"| {a.ref} | {hr} | {n(100 * rr, 2)} % | {n(dr, 1)} |", ""]
            checks.append(("zenoh: DoS-Heavy com SYN-ACK retransmitido ≤ 1 %", rn <= 0.01, f"{n(100 * rn, 2)} %"))
            checks.append((f"zenoh: DoS-Heavy entre 0,93x e 1,07x do {a.ref}", 0.93 <= hn / hr <= 1.07, f"{n(hn / hr, 3)}x"))
        del new, pre, ref
    ok = sum(c[1] for c in checks)
    L += ["## Verificações", "", "| Verificação | Resultado | Valor |", "|---|---|---|"]
    L += [f"| {t} | {'passou' if r else '**REPROVOU**'} | {v} |" for t, r, v in checks]
    L += ["", f"**{ok} de {len(checks)} verificações passaram.**"]
    Path(a.out).write_text("\n".join(L) + "\n")
    print("\n".join(L[-len(checks) - 4:]))
    sys.exit(0 if ok == len(checks) else 2)


if __name__ == "__main__":
    main()
