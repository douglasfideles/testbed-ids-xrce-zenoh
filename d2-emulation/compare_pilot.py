#!/usr/bin/env python3
"""Compara pilotos benignos (tempo real × acelerado reescalado, ou D1 × D2) por nó.

Para cada pcap: tráfego nó<->broker no porto de serviço, nos nós (exclui o atacante .102).
Métricas por nó, no tempo DO PCAP (use o .v.pcap reescalado nas rodadas aceleradas):
  msgs/s (registros <IIQff> distintos por seq), pacotes por mensagem, pacotes de dados
  nó->broker, IAT dos pacotes de dados (média, p50, p5, p95, desvio, em ms),
  pacotes broker->nó por minuto, ACK TCP puro por minuto e pacotes de 3 B (keepalive
  Zenoh) por minuto em cada sentido.

Uso: compare_pilot.py <rotulo>=<pcap>:<broker_ip>:<udp|tcp>:<porta> [...]
"""
import socket, struct, sys, statistics, collections

def pct(v, q):
    if not v: return float("nan")
    v = sorted(v); i = min(len(v) - 1, max(0, int(round(q * (len(v) - 1)))))
    return v[i]

def analyze(path, broker, proto, port):
    P = 6 if proto == "tcp" else 17
    f = open(path, "rb", buffering=1 << 22); gh = f.read(24)
    res = 1e9 if gh[:4] == b"\x4d\x3c\xb2\xa1" else 1e6
    up_data = collections.defaultdict(list)     # ip -> [t] pacotes nó->broker com payload
    up_n = collections.Counter(); dn_n = collections.Counter()
    dn_ack = collections.Counter(); ka_up = collections.Counter(); ka_dn = collections.Counter()
    seqs = collections.defaultdict(set)
    t0 = t1 = None
    while True:
        h = f.read(16)
        if len(h) < 16: break
        s, fr, incl, _ = struct.unpack("<IIII", h); d = f.read(incl); t = s + fr / res
        if t0 is None: t0 = t
        t1 = t
        if len(d) < 34 or d[12:14] != b"\x08\x00" or d[23] != P: continue
        ihl = (d[14] & 15) * 4; l4 = 14 + ihl
        src = socket.inet_ntoa(d[26:30]); dst = socket.inet_ntoa(d[30:34])
        sp, dp = struct.unpack("!HH", d[l4:l4 + 4])
        if broker not in (src, dst) or port not in (sp, dp): continue
        node = dst if src == broker else src
        if node.endswith(".102"): continue
        poff = l4 + (8 if P == 17 else (d[l4 + 12] >> 4) * 4)
        plen = len(d) - poff
        if src == broker:
            dn_n[node] += 1
            if P == 6 and plen == 0: dn_ack[node] += 1
            if plen == 3: ka_dn[node] += 1
            continue
        up_n[node] += 1
        if plen == 3: ka_up[node] += 1
        if plen <= 0: continue
        p = d[poff:]
        found = False
        for j in range(0, len(p) - 23):
            nid = int.from_bytes(p[j:j + 4], "little")
            if not 1 <= nid <= 1024: continue   # D3: até 251 nós
            tmp, hum = struct.unpack_from("<ff", p, j + 16)
            if -10 < tmp < 80 and 1 < hum <= 100:
                seqs[node].add(int.from_bytes(p[j + 4:j + 8], "little")); found = True
        if found: up_data[node].append(t)
    dur = (t1 - t0) if t0 is not None else 0
    out = {}
    for node in sorted(set(up_n) | set(dn_n)):
        ts = up_data[node]; iat = [(b - a) * 1000 for a, b in zip(ts, ts[1:])]
        # janela ATIVA do nó (1º..último pacote de dados): os containers sobem em
        # sequência e, acelerado, segundos de arranque viram minutos virtuais.
        span = (ts[-1] - ts[0]) if len(ts) > 1 else dur
        m = len(seqs[node]); mins = span / 60 if span else 1
        out[node] = dict(msgs=m, msg_s=m / span if span else 0,
                         pkt_msg=(up_n[node] + dn_n[node]) / m if m else float("nan"),
                         iat_mean=statistics.fmean(iat) if iat else float("nan"),
                         iat_p5=pct(iat, .05), iat_p50=pct(iat, .5), iat_p95=pct(iat, .95),
                         iat_sd=statistics.pstdev(iat) if len(iat) > 1 else float("nan"),
                         dn_min=dn_n[node] / mins, ack_min=dn_ack[node] / mins,
                         ka_up_min=ka_up[node] / mins, ka_dn_min=ka_dn[node] / mins)
    return dur, out

cols = ["msgs", "msg_s", "pkt_msg", "iat_mean", "iat_p5", "iat_p50", "iat_p95", "iat_sd",
        "dn_min", "ack_min", "ka_up_min", "ka_dn_min"]
print("%-10s %-12s %6s " % ("rodada", "nó", "dur_s") + " ".join("%9s" % c for c in cols))
for arg in sys.argv[1:]:
    label, spec = arg.split("=", 1)
    path, broker, proto, port = spec.rsplit(":", 3)
    dur, res = analyze(path, broker, proto, int(port))
    for node, r in res.items():
        print("%-10s %-12s %6.0f " % (label, node, dur) +
              " ".join(("%9d" if c == "msgs" else "%9.2f") % r[c] for c in cols))
