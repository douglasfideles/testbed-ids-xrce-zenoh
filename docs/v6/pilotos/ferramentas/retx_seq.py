#!/usr/bin/env python3
"""Conferência da retransmissão de SYN-ACK no DoS (P2 da v6), por handshake.
Igual ao rtt_handshake.py, mas separa a retransmissão verdadeira (SYN-ACK repetido na mesma 4-tupla com o MESMO
número de sequência) da reutilização de porta (SYN-ACK novo, com outro ISN, sobre um pendente que nunca teve resposta).
uso: retx_seq.py pcap labels-emu.csv broker atacante"""
import sys, csv, socket, datetime, collections
import numpy as np, dpkt
pc, lab, b, a = sys.argv[1], sys.argv[2], socket.inet_aton(sys.argv[3]), socket.inet_aton(sys.argv[4])
f = lambda s: datetime.datetime.fromisoformat(s).replace(tzinfo=datetime.timezone.utc).timestamp()
win = sorted((f(r["inicio"]) - 2, f(r["fim"]) + 2, r["rotulo"].replace("ATTACK-", "")) for r in csv.DictReader(open(lab)))
def tipo(t):
    for s, e, c in win:
        if s <= t <= e: return c
    return None
pend = {}  # porta -> (t, seq, nretx)
hs = collections.Counter(); hs_retx = collections.Counter(); retx_tot = collections.Counter(); reuso = collections.Counter()
sem_resp = collections.Counter()
fh = open(pc, "rb")
try: rd = dpkt.pcap.Reader(fh)
except ValueError: fh.seek(0); rd = dpkt.pcapng.Reader(fh)
lt = rd.datalink()
for ts, buf in rd:
    try:
        ip = dpkt.ethernet.Ethernet(buf).data if lt == 1 else (dpkt.sll.SLL(buf).data if lt == 113 else None)
        if not isinstance(ip, dpkt.ip.IP) or ip.p != 6: continue
        t = ip.data; fl = t.flags
    except Exception: continue
    if ip.src == b and ip.dst == a and (fl & dpkt.tcp.TH_SYN) and (fl & dpkt.tcp.TH_ACK):
        k = (t.dport, t.sport); old = pend.get(k)
        if old is not None and old[1] == t.seq:
            pend[k] = (old[0], old[1], old[2] + 1)
        else:
            if old is not None:
                c = tipo(old[0])
                if c: reuso[c] += 1
            pend[k] = (ts, t.seq, 0)
    elif ip.src == a and ip.dst == b and not (fl & dpkt.tcp.TH_SYN) and (fl & (dpkt.tcp.TH_ACK | dpkt.tcp.TH_RST)):
        k = (t.sport, t.dport); old = pend.pop(k, None)
        if old is not None:
            c = tipo(old[0])
            if c:
                hs[c] += 1; retx_tot[c] += old[2]
                if old[2] > 0: hs_retx[c] += 1
for k, v in pend.items():
    c = tipo(v[0])
    if c: sem_resp[c] += 1
for c in sorted(hs):
    print("%-10s handshakes %7d | com >=1 retx (mesmo ISN) %6d = %.3f%% | retx total %6d = %.4f por handshake | "
          "reuso de porta sobre pendente %6d | SYN-ACK sem resposta no fim %d"
          % (c, hs[c], hs_retx[c], 100 * hs_retx[c] / hs[c], retx_tot[c], retx_tot[c] / hs[c], reuso[c], sem_resp[c]))
