#!/usr/bin/env python3
"""Métricas de rede por janela, no pcap do broker (pilotos P1 e P3 do XRCE, v6). Mesmo método para o
D1 (pcaps do run4) e para o emulado, para a comparação ser justa.

  medir_xrce.py --janelas <csv: classe,janela,t0,t1 (epoch s)> --atk <ip> --brk <ip> --out <json> pcap [pcap ...]

Por janela (pacotes entre t0-2 s e t1+5 s; a duração é do 1º ao último pacote do atacante na janela):
  Fuzzing   : UDP atacante->broker:8888 agrupado por porta de origem (= uma rajada por socket);
              rajadas, fração com >= 50 pacotes, pacotes/rajada (mediana).
  DoS-*     : UDP atacante->broker:8888; pacotes, duração, pacotes/s, portas de origem distintas.
  Scan      : SYN (sem ACK) do atacante para o broker; sondas TCP distintas (porta origem, destino),
              SYN/s; sondas UDP distintas; sondas totais (TCP + UDP distintas) = fluxos de Scan.
  RTT (toda janela): SYN-ACK do broker -> 1º ACK puro do atacante na mesma conexão (ms), como no
              PLANO-V6 9.1. No XRCE só existe no Scan, nas portas TCP abertas do broker (22 e 8080 no Pi).
"""
import argparse, json, statistics, subprocess, sys

ap = argparse.ArgumentParser()
ap.add_argument("--janelas", required=True)
ap.add_argument("--atk", required=True)
ap.add_argument("--brk", required=True)
ap.add_argument("--out", required=True)
ap.add_argument("pcaps", nargs="+")
a = ap.parse_args()

wins = []
for ln in open(a.janelas):
    p = ln.strip().split(",")
    if len(p) < 4 or p[0] == "classe":
        continue
    wins.append(dict(classe=p[0], janela=p[1], t0=float(p[2]), t1=float(p[3])))
lo = min(w["t0"] for w in wins) - 2; hi = max(w["t1"] for w in wins) + 5

def which(t):
    for w in wins:
        if w["t0"] - 2 <= t <= w["t1"] + 5:
            return w
    return None

for w in wins:
    w.update(udp_sport={}, syn=0, syn_tup=set(), udp_probe=set(), synack={}, rtt=[], first=None, last=None, dos_pk=0)
A, B = a.atk, a.brk
flt = "host %s and host %s and (udp or tcp)" % (A, B)
for pc in a.pcaps:
    pr = subprocess.Popen(["tcpdump", "-tt", "-nn", "-r", pc, flt], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
    for ln in pr.stdout:
        f = ln.split()
        if len(f) < 5 or f[1] != "IP":
            continue
        try:
            t = float(f[0])
        except ValueError:
            continue
        if t < lo or t > hi:
            continue
        w = which(t)
        if w is None:
            continue
        src, dst = f[2], f[4].rstrip(":")
        sip, sp = src.rsplit(".", 1); dip, dp = dst.rsplit(".", 1)
        udp = " UDP" in ln and "Flags" not in ln
        if sip == A:
            w["first"] = t if w["first"] is None else w["first"]; w["last"] = t
        if udp:
            if sip == A and dip == B:
                if dp == "8888":
                    w["udp_sport"][sp] = w["udp_sport"].get(sp, 0) + 1; w["dos_pk"] += 1
                w["udp_probe"].add((sp, dp))
            continue
        i = ln.find("Flags [")
        if i < 0:
            continue
        fl = ln[i + 7:ln.find("]", i)]
        if sip == A and dip == B and fl == "S":
            w["syn"] += 1; w["syn_tup"].add((sp, dp))
        elif sip == B and dip == A and fl == "S.":
            w["synack"].setdefault((dp, sp), t)          # chave = (porta do atacante, porta do broker)
        elif sip == A and dip == B and fl == ".":
            k = (sp, dp)
            if k in w["synack"] and w["synack"][k] is not None:
                w["rtt"].append((t - w["synack"][k]) * 1000.0); w["synack"][k] = None
    pr.wait()

def q(v, p):
    if not v:
        return None
    v = sorted(v); k = (len(v) - 1) * p / 100.0; i = int(k)
    return round(v[i] + (v[min(i + 1, len(v) - 1)] - v[i]) * (k - i), 3)

res = []
for w in wins:
    dur = (w["last"] - w["first"]) if w["first"] is not None and w["last"] > w["first"] else None
    r = dict(classe=w["classe"], janela=w["janela"], t0=w["t0"], t1=w["t1"], dur_s=round(dur, 2) if dur else None)
    c = w["classe"]
    if c.startswith("Fuzzing"):
        sizes = list(w["udp_sport"].values())
        r.update(rajadas=len(sizes), frac_ge50=round(sum(1 for s in sizes if s >= 50) / len(sizes), 5) if sizes else None,
                 pk_rajada_med=statistics.median(sizes) if sizes else None)
    if c.startswith("DoS"):
        r.update(pacotes=w["dos_pk"], pps=round(w["dos_pk"] / dur, 1) if dur else None, portas=len(w["udp_sport"]))
    if c.startswith("Scan"):
        r.update(syn=w["syn"], sondas_tcp=len(w["syn_tup"]), syn_s=round(w["syn"] / dur, 1) if dur else None,
                 sondas_udp=len(w["udp_probe"]), sondas=len(w["syn_tup"]) + len(w["udp_probe"]))
    r.update(rtt_n=len(w["rtt"]), rtt_p10=q(w["rtt"], 10), rtt_p50=q(w["rtt"], 50), rtt_p90=q(w["rtt"], 90))
    r["_rtt"] = [round(x, 4) for x in w["rtt"]]
    res.append(r)
json.dump(res, open(a.out, "w"), indent=1)
for r in res:
    print(json.dumps({k: v for k, v in r.items() if k != "_rtt"}))
