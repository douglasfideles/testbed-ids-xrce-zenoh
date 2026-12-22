#!/usr/bin/env python3
"""Conferência do D2-wifi da rodada v3 (03-04/12/2026): captura nova com atraso de descida no DiscoveryFlood
e anúncio do broker como no D1, mais os mesmos ajustes da versão anterior (padding, Scan, DoS-Heavy do Zenoh).

Critérios fixados ANTES de olhar o resultado (03/12/2026), família sem-ruído (a que mantém todos os fluxos):
  a) classes de ataque: a razão para o D1 não se afasta de 1 mais do que a da versão anterior + 0,05
     (é uma captura nova do mesmo cronograma; Benign é informativo, porque as reconexões mudam a contagem);
  b) fluxos que chegam ao broker com menor pacote de ida abaixo de 60 B: no máximo 0,5 %;
  c) DoS-Heavy do Zenoh: no máximo 1 % dos fluxos com mais de um pacote de volta e contagem entre
     0,93x e 1,07x da do D1;
  d) XRCE-DDS, reconexões dos nós: fluxos benignos de anúncio (porta 7400) de participantes de vida curta
     (os que têm o quadro de encerramento, menor pacote < 200 B) entre 0,75x e 1,25x dos do D1
     (D1 3.897, D1-r2 3.742; a versão anterior tinha 65);
  e) XRCE-DDS, anúncio do broker: o maior pacote mais comum dos fluxos benignos da porta 7400 é o do D1 (634 B).

Uso: verify_v3.py --root /root/analise --pre pre-v3 [--new D2-wifi] [--ref D1] --out <QUALIDADE-v3.md>
Sai com código 0 se tudo passou, 2 se algum critério reprovou.
"""
import argparse
import sys
from pathlib import Path

import pandas as pd

COLS = ["Attack_Type", "dst_ip", "dst_port", "src2dst_min_ps", "src2dst_max_ps", "src2dst_packets", "dst2src_packets",
        "bidirectional_duration_ms"]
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
    L = ["# Conferência: rodada v3 do D2-wifi (atraso de descida no DiscoveryFlood, anúncio do broker)", "",
         "Gerado por `processing/verify_v3.py`. Critérios fixados antes de olhar o resultado; família sem-ruído "
         "(a que mantém todos os fluxos). \"Antes\" é a versão final de 03/12 (rodada de 02/12).", ""]
    checks = []
    for p in ("xrce", "zenoh"):
        new = load(root / "datasets-sem-ruido" / a.new / f"dataset-{p}.csv")
        pre = load(root / a.pre / "datasets-sem-ruido" / a.new / f"dataset-{p}.csv")
        ref = load(root / "datasets-sem-ruido" / a.ref / f"dataset-{p}.csv")
        cn, cp, cr = (d.Attack_Type.value_counts() for d in (new, pre, ref))
        L += [f"## {p}", "", f"| Classe | Antes | Agora | {a.ref} | Antes/{a.ref} | Agora/{a.ref} |", "|---|---|---|---|---|---|"]
        for k in sorted(set(cn.index) | set(cp.index) | set(cr.index)):
            x, y, z = int(cp.get(k, 0)), int(cn.get(k, 0)), int(cr.get(k, 0))
            rp, rn = (x / z if z else float("nan")), (y / z if z else float("nan"))
            L.append(f"| {k} | {x} | {y} | {z} | {n(rp, 2) if z else '—'} | {n(rn, 2) if z else '—'} |")
            if k != "Benign" and z:
                checks.append((f"{p}: {k} não se afasta do {a.ref} mais que antes (+0,05)", abs(rn - 1) <= abs(rp - 1) + 0.05,
                               f"{n(rp, 2)}x → {n(rn, 2)}x"))
        L.append("")

        def lt60(d, ip):
            q = d[(d.dst_ip == ip) & (d.src2dst_packets > 0)]
            return float((q.src2dst_min_ps < 60).mean()) if len(q) else float("nan")
        f_new, f_pre, f_ref = lt60(new, BROKER[p]["emu"]), lt60(pre, BROKER[p]["emu"]), lt60(ref, BROKER[p]["D1"])
        L += [f"Fluxos para o broker com menor pacote de ida < 60 B: antes {n(100 * f_pre, 2)} %, agora {n(100 * f_new, 2)} %, "
              f"{a.ref} {n(100 * f_ref, 2)} %.", ""]
        checks.append((f"{p}: fluxos para o broker com pacote de ida < 60 B ≤ 0,5 %", f_new <= 0.005, f"{n(100 * f_new, 2)} %"))

        if p == "xrce":
            def anuncios(d):
                q = d[(d.Attack_Type == "Benign") & (d.dst_port == 7400)]
                curtos = int((q.src2dst_min_ps < 200).sum())
                moda = int(q.src2dst_max_ps.mode().iloc[0]) if len(q) else -1
                return len(q), curtos, moda
            (an, sn, mn), (apre, sp, mp), (ar, sr, mr) = anuncios(new), anuncios(pre), anuncios(ref)
            L += ["Anúncios do broker (fluxos benignos para a porta 7400):", "",
                  "| | Fluxos | De participante de vida curta (reconexão) | Maior pacote mais comum (B) |", "|---|---|---|---|",
                  f"| Antes | {apre} | {sp} | {mp} |", f"| Agora | {an} | {sn} | {mn} |", f"| {a.ref} | {ar} | {sr} | {mr} |", ""]
            checks.append((f"xrce: anúncios de vida curta (reconexões) entre 0,75x e 1,25x do {a.ref}",
                           sr > 0 and 0.75 <= sn / sr <= 1.25, f"{sn} contra {sr} ({n(sn / sr, 2) if sr else '—'}x); antes {sp}"))
            checks.append((f"xrce: maior pacote mais comum do anúncio igual ao do {a.ref}", mn == mr, f"{mn} B contra {mr} B; antes {mp} B"))
        if p == "zenoh":
            def heavy(d):
                h = d[d.Attack_Type == "DoS-Heavy"]
                return len(h), float((h.dst2src_packets > 1).mean()), float(h.bidirectional_duration_ms.median())
            (hn, rn_, dn), (hp, rp_, dp), (hr, rr, dr) = heavy(new), heavy(pre), heavy(ref)
            L += ["DoS-Heavy:", "", "| | Fluxos | Com SYN-ACK retransmitido | Duração mediana (ms) |", "|---|---|---|---|",
                  f"| Antes | {hp} | {n(100 * rp_, 2)} % | {n(dp, 1)} |", f"| Agora | {hn} | {n(100 * rn_, 2)} % | {n(dn, 1)} |",
                  f"| {a.ref} | {hr} | {n(100 * rr, 2)} % | {n(dr, 1)} |", ""]
            checks.append(("zenoh: DoS-Heavy com SYN-ACK retransmitido ≤ 1 %", rn_ <= 0.01, f"{n(100 * rn_, 2)} %"))
            checks.append((f"zenoh: DoS-Heavy entre 0,93x e 1,07x do {a.ref}", hr > 0 and 0.93 <= hn / hr <= 1.07,
                           f"{n(hn / hr, 3)}x" if hr else "sem DoS-Heavy na referência"))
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
