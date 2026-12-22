#!/usr/bin/env python3
"""Troca, num dataset rotulado, as janelas de UM tipo de ataque pelas de uma recaptura.

Caso de uso (02/12/2026): no D2-wifi o nmap rodou a ~0,4x a taxa do D1. As 9 janelas de
port_scan de cada protocolo foram recapturadas com a taxa do nmap fixada (campo taxa_min da
campanha) numa fatia isolada, em sequência, e postas no lugar das originais:

  1. sai do dataset original todo fluxo que COMEÇA dentro de cada janela original do tipo
     (ataque e benigno) e os fluxos com o rótulo do ataque que começam até --tail s depois dela.
     A janela removida vai até o maior entre o fim original e início + duração da recaptura;
  2. entram, NA MESMA POSIÇÃO do arquivo, os fluxos da janela recapturada correspondente
     (i-ésima original <-> i-ésima recapturada, em ordem de tempo), com:
       - todos os *_first_seen_ms / *_last_seen_ms deslocados para o horário da janela original;
       - a coluna `fatia` da fatia original;
       - o 4º octeto dos MACs emulados (00:02:00:<fatia>:<nó>) trocado pelo da fatia original,
         porque a recaptura rodou toda numa fatia só e o MAC denunciaria a origem do fluxo.

O dataset original não é alterado; a saída é um CSV novo. --labels-out grava cópias dos rótulos
originais com o `fim` das janelas trocadas ajustado para início + duração da recaptura.

Uso:
  splice_windows.py --orig <dataset.csv> --orig-labels '<glob das fatias>' --orig-tz -3 \\
                    --new <dataset da recaptura.csv> --new-labels <labels.csv> --new-tz 0 \\
                    --tipo port_scan --rotulo Scan --out <saida.csv> [--report <json>] [--labels-out <dir>]
"""
from __future__ import annotations

import argparse
import collections
import csv
import datetime as dt
import glob
import json
import os
import re
import shutil
import sys

T = "bidirectional_first_seen_ms"
LAB = "Attack_Type"
MAC = re.compile(r"^(00:02:00:)([0-9a-f]{2})(:[0-9a-f]{2}:[0-9a-f]{2})$", re.I)


def to_ms(s: str, tz_h: float) -> int:
    d = dt.datetime.fromisoformat(s.strip().replace(" ", "T"))
    return int(d.replace(tzinfo=dt.timezone(dt.timedelta(hours=tz_h))).timestamp() * 1000)


def windows(paths: list[str], tipo: str, tz_h: float, rotulo_janela: str = "") -> list[dict]:
    out = []
    for p in paths:
        m = re.search(r"/slice(\d+)/", p)
        fatia = m.group(1) if m else ""
        with open(p, newline="", encoding="utf-8") as f:
            for r in csv.DictReader(f):
                if r["tipo"] == tipo and (not rotulo_janela or r.get("rotulo") == rotulo_janela):
                    out.append(dict(ini=to_ms(r["inicio"], tz_h), fim=to_ms(r["fim"], tz_h), fatia=fatia,
                                    arquivo=p, inicio_txt=r["inicio"]))
    return sorted(out, key=lambda w: w["ini"])


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--orig", required=True)
    ap.add_argument("--orig-labels", required=True, help="glob dos rótulos das fatias originais")
    ap.add_argument("--orig-tz", type=float, default=-3)
    ap.add_argument("--new", required=True)
    ap.add_argument("--new-labels", required=True)
    ap.add_argument("--new-tz", type=float, default=0)
    ap.add_argument("--tipo", default="port_scan")
    ap.add_argument("--rotulo", default="Scan")
    ap.add_argument("--rotulo-janela", default="", help="só as janelas com este rótulo de campanha (ex.: ATTACK-DoS-Heavy, "
                    "quando o mesmo tipo tem mais de um rótulo, como dos_flood)")
    ap.add_argument("--vizinho", default="", help="rótulo da janela separadora da recaptura (ex.: RoguePublisher). O rotulador "
                    "dá esse rótulo aos primeiros segundos da janela seguinte (tolerância de borda); dentro das janelas "
                    "trocadas, fluxo com esse rótulo e até --vizinho-max-pkts pacotes vira --rotulo, e os demais são descartados")
    ap.add_argument("--vizinho-max-pkts", type=int, default=4)
    ap.add_argument("--tail", type=float, default=60, help="s após a janela em que fluxos do ataque ainda contam")
    ap.add_argument("--out", required=True)
    ap.add_argument("--report", default=None)
    ap.add_argument("--labels-out", default=None, help="diretório para os rótulos com o fim das janelas ajustado")
    a = ap.parse_args()

    label_files = sorted(glob.glob(a.orig_labels))
    ow = windows(label_files, a.tipo, a.orig_tz, a.rotulo_janela)
    nw = windows([a.new_labels], a.tipo, a.new_tz, a.rotulo_janela)
    if not ow or len(ow) != len(nw):
        sys.exit(f"ERRO: {len(ow)} janelas originais e {len(nw)} recapturadas de {a.tipo}; precisam ser iguais e > 0")
    for w, n in zip(ow, nw):                       # fim efetivo: a janela passa a durar o que a recaptura durou
        w["fim_efetivo"] = w["ini"] + (n["fim"] - n["ini"])
        w["rem"] = max(w["fim"], w["fim_efetivo"])
    for n in nw:
        n["rem"] = n["fim"]
    tail = int(a.tail * 1000)

    def find(ws: list[dict], t: int, label: str, nxt_guard: bool) -> int:
        """Índice da janela a que o fluxo pertence, ou -1."""
        for i, w in enumerate(ws):
            if w["ini"] <= t <= w["rem"]:
                return i
        if label == a.rotulo:                      # retardatário do ataque, depois do fim da janela
            for i, w in enumerate(ws):
                lim = w["rem"] + tail
                if nxt_guard and i + 1 < len(ws):
                    lim = min(lim, ws[i + 1]["ini"] - 1)
                if w["rem"] < t <= lim:
                    return i
        return -1

    def scan(path: str, ws: list[dict], guard: bool):
        """Linhas do CSV como (índice da janela, linha); devolve também o cabeçalho."""
        f = open(path, newline="", encoding="utf-8")
        rd = csv.reader(f)
        header = next(rd)
        it, il = header.index(T), header.index(LAB)

        def rows():
            for r in rd:
                yield find(ws, int(r[it]), r[il], guard), r
            f.close()
        return header, rows()

    def octets(path: str, ws: list[dict], guard: bool) -> list[collections.Counter]:
        header, rows = scan(path, ws, guard)
        cols = [header.index(c) for c in ("src_mac", "dst_mac") if c in header]
        cnt = [collections.Counter() for _ in ws]
        for i, r in rows:
            if i >= 0:
                for c in cols:
                    m = MAC.match(r[c])
                    if m:
                        cnt[i][m.group(2).lower()] += 1
        return cnt

    # passo 1: octeto de fatia nos MACs de cada janela, no original e na recaptura
    oc, nc = octets(a.orig, ow, False), octets(a.new, nw, True)
    top = lambda c: c.most_common(1)[0][0] if c else None
    o_oct, n_oct = [top(c) for c in oc], [top(c) for c in nc]

    # passo 2: fluxos recapturados, já no formato final, um arquivo temporário por janela
    header, _rows = scan(a.orig, ow, False)
    _rows.close()
    nheader, nrows = scan(a.new, nw, True)
    miss = [c for c in header if c not in nheader and c != "fatia"]
    if miss:
        sys.exit(f"ERRO: a recaptura não tem as colunas {miss}")
    src = [nheader.index(c) if c in nheader else -1 for c in header]
    tcols = [k for k, c in enumerate(header) if c.endswith(("_first_seen_ms", "_last_seen_ms"))]
    mcols = [header.index(c) for c in ("src_mac", "dst_mac") if c in header]
    ipcols = [header.index(c) for c in ("src_ip", "dst_ip") if c in header]
    kf = header.index("fatia") if "fatia" in header else -1
    kl = header.index(LAB)
    kp = header.index("bidirectional_packets") if "bidirectional_packets" in header else -1
    viz = dict(rerrotulados=0, descartados=0)
    knt = nheader.index(T)
    rep = dict(tipo=a.tipo, rotulo=a.rotulo, janelas=len(ow), original=a.orig, recaptura=a.new,
               removidos={}, inseridos={}, mac_trocados=0, mac_mantidos=0, ipv6_inseridos=0, por_janela=[])
    per = [dict(removidos=0, inseridos=0) for _ in ow]
    tmp = [f"{a.out}.w{i}.tmp" for i in range(len(ow))]
    fh = [open(p, "w", newline="", encoding="utf-8") for p in tmp]
    wr = [csv.writer(f) for f in fh]
    for i, r in nrows:
        if i < 0:
            continue
        row = [r[k] if k >= 0 else "" for k in src]
        if a.vizinho and kp >= 0:
            curto = int(float(row[kp] or 0)) <= a.vizinho_max_pkts
            if row[kl] == a.vizinho:               # começo da janela rotulado como a separadora anterior
                if not curto:
                    viz["descartados"] += 1
                    continue
                row[kl] = a.rotulo
                viz["rerrotulados"] += 1
            elif row[kl] == a.rotulo and int(r[knt]) > nw[i]["rem"] and not curto:
                viz["descartados"] += 1            # sessão da separadora seguinte rotulada como o ataque
                continue
        delta = ow[i]["ini"] - nw[i]["ini"]
        for k in tcols:
            if row[k] not in ("", "0"):            # 0 = direção sem pacotes
                row[k] = str(int(float(row[k])) + delta)
        if kf >= 0:
            row[kf] = ow[i]["fatia"]
        for k in mcols:
            m = MAC.match(row[k])
            if m and o_oct[i] and m.group(2).lower() == n_oct[i]:
                row[k] = m.group(1) + o_oct[i] + m.group(3)
                rep["mac_trocados"] += 1
            else:
                rep["mac_mantidos"] += 1           # multicast, broadcast ou MAC fora do padrão emulado
        if any(":" in row[k] for k in ipcols):
            rep["ipv6_inseridos"] += 1
        wr[i].writerow(row)
        per[i]["inseridos"] += 1
        rep["inseridos"][row[kl]] = rep["inseridos"].get(row[kl], 0) + 1
    for f in fh:
        f.close()

    # passo 3: original sem as janelas, com a recaptura entrando onde a janela começava no arquivo
    kept = 0
    placed = [False] * len(ow)
    _h, orows = scan(a.orig, ow, False)
    with open(a.out + ".tmp", "w", newline="", encoding="utf-8") as out:
        w = csv.writer(out)
        w.writerow(header)

        def place(i: int) -> None:
            out.flush()
            with open(tmp[i], "r", newline="", encoding="utf-8") as f:
                shutil.copyfileobj(f, out, 1 << 22)
            placed[i] = True

        for i, r in orows:
            if i >= 0:
                if not placed[i]:
                    place(i)
                per[i]["removidos"] += 1
                rep["removidos"][r[kl]] = rep["removidos"].get(r[kl], 0) + 1
                continue
            w.writerow(r)
            kept += 1
        for i in range(len(ow)):                   # janela sem nenhum fluxo no original: vai para o fim
            if not placed[i]:
                place(i)
    os.replace(a.out + ".tmp", a.out)
    for p in tmp:
        os.remove(p)

    for i, (w_, n_, p) in enumerate(zip(ow, nw, per)):
        rep["por_janela"].append(dict(
            fatia=w_["fatia"], inicio_original_ms=w_["ini"], duracao_original_s=(w_["fim"] - w_["ini"]) / 1000,
            duracao_recaptura_s=(n_["fim"] - n_["ini"]) / 1000, fim_efetivo_ms=w_["fim_efetivo"],
            mac_octeto_original=o_oct[i], mac_octeto_recaptura=n_oct[i], **p))
    rep["mantidos"] = kept
    rep["total_saida"] = kept + sum(p["inseridos"] for p in per)
    if a.vizinho:
        rep["vizinho"] = dict(rotulo=a.vizinho, max_pkts=a.vizinho_max_pkts, **viz)
    if a.report:
        with open(a.report, "w", encoding="utf-8") as f:
            json.dump(rep, f, ensure_ascii=False, indent=1)

    if a.labels_out:                               # rótulos com o fim das janelas trocadas ajustado
        tz = dt.timezone(dt.timedelta(hours=a.orig_tz))
        fim = {(w_["arquivo"], w_["inicio_txt"]): dt.datetime.fromtimestamp(w_["fim_efetivo"] / 1000, tz)
               .strftime("%Y-%m-%dT%H:%M:%S") for w_ in ow}
        for p in label_files:
            m = re.search(r"(slice\d+/.*)$", p)
            dest = os.path.join(a.labels_out, m.group(1) if m else os.path.basename(p))
            os.makedirs(os.path.dirname(dest), exist_ok=True)
            with open(p, newline="", encoding="utf-8") as f, open(dest, "w", newline="", encoding="utf-8") as g:
                rd = csv.DictReader(f)
                wl = csv.DictWriter(g, fieldnames=rd.fieldnames, lineterminator="\n")
                wl.writeheader()
                for r in rd:
                    if r["tipo"] == a.tipo and (p, r["inicio"]) in fim and (not a.rotulo_janela or r.get("rotulo") == a.rotulo_janela):
                        r["fim"] = fim[(p, r["inicio"])]
                    wl.writerow(r)

    print(json.dumps({k: rep[k] for k in ("janelas", "removidos", "inseridos", "mantidos", "total_saida",
                                           "mac_trocados", "mac_mantidos", "ipv6_inseridos", "vizinho") if k in rep}, ensure_ascii=False))


if __name__ == "__main__":
    main()
