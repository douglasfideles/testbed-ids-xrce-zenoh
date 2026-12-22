#!/usr/bin/env python3
"""Silêncio total (>= 200 ms sem pacote) na captura do broker, sem depender de rótulos.
ataque = pacote IPv4 do atacante (ATK, padrão .102) ou ARP em [t-5 s, fim+5 s];
volta conjunta = >= 2 remetentes não-broker nos 10 ms seguintes;
fila = maior nº de pacotes de um mesmo remetente não-broker nos 30 ms seguintes (>= 2 = rajada acumulada).
uso: silence2.py <nome> <pcap1,pcap2,...>   (env ATK=último octeto do atacante, BRK=do broker)"""
import sys, json, socket, csv, os
import dpkt
nome, paths = sys.argv[1], sys.argv[2].split(",")
ATK = os.environ.get("ATK", "102"); BRK = os.environ.get("BRK", "101")
LIM = 0.2
sil = []; atk_s = set(); pend = None; npk = 0; t_first = t_last = None
for pth in paths:
    f = open(pth, "rb")
    try:
        rd = dpkt.pcap.Reader(f)
    except ValueError:
        f.seek(0); rd = dpkt.pcapng.Reader(f)
    lt = rd.datalink()
    for ts, buf in rd:
        npk += 1
        if t_first is None: t_first = ts
        if t_last is not None and ts - t_last >= LIM:
            sil.append(dict(t=round(t_last, 3), gap=round((ts - t_last) * 1000, 1), src10=set(), cnt30={}))
            pend = sil[-1]
        try:
            e = dpkt.ethernet.Ethernet(buf) if lt == 1 else None
            if e is not None and e.type == 0x0806:
                atk_s.add(int(ts)); src = None
            else:
                p = e.data if e is not None else dpkt.ip.IP(buf)
                src = socket.inet_ntoa(p.src) if isinstance(p, dpkt.ip.IP) else None
                if src and src.endswith("." + ATK): atk_s.add(int(ts))
        except Exception:
            src = None
        if pend is not None:
            dt_ = ts - (pend["t"] + pend["gap"] / 1000)
            if dt_ <= 0.030:
                if src and not src.endswith("." + BRK):
                    pend["cnt30"][src] = pend["cnt30"].get(src, 0) + 1
                    if dt_ <= 0.010: pend["src10"].add(src)
            else:
                pend = None
        t_last = ts
h = (t_last - t_first) / 3600
rows = []
for s in sil:
    a = int(s["t"] - 5); b = int(s["t"] + s["gap"] / 1000 + 5)
    ataque = any(x in atk_s for x in range(a, b + 1))
    rows.append(dict(t=s["t"], gap_ms=s["gap"], ataque=int(ataque), volta_conj=int(len(s["src10"]) >= 2),
                     fila=max(s["cnt30"].values()) if s["cnt30"] else 0))
# horas sem ataque (segundos sem atividade do atacante em ±5 s)
seg = range(int(t_first), int(t_last) + 1)
quieto = sum(1 for x in seg if not any(y in atk_s for y in range(x - 5, x + 6)))
hq = quieto / 3600
def resumo(sel, horas):
    n = len(sel)
    return dict(n=n, por_hora=round(n / horas, 1) if horas else None,
                p250_500_h=round(sum(1 for r in sel if 250 <= r["gap_ms"] < 500) / horas, 1) if horas else None,
                volta_conj=round(sum(r["volta_conj"] for r in sel) / n, 2) if n else None,
                com_fila=round(sum(1 for r in sel if r["fila"] >= 2) / n, 2) if n else None)
R = dict(nome=nome, horas=round(h, 2), horas_sem_ataque=round(hq, 2), pacotes=npk,
         sem_ataque=resumo([r for r in rows if not r["ataque"]], hq),
         com_ataque=resumo([r for r in rows if r["ataque"]], h - hq))
with open(f"{nome}_sil2.csv", "w", newline="") as fo:
    w = csv.DictWriter(fo, fieldnames=list(rows[0].keys()) if rows else ["t"]); w.writeheader(); w.writerows(rows)
print(json.dumps(R, ensure_ascii=False), flush=True)
