#!/usr/bin/env python3
"""Conta, no pcap do broker, as respostas TCP do broker ao atacante por porta de origem:
SYN-ACK (porta aberta) e RST (porta fechada). Uso: portas_broker.py pcap broker atacante"""
import sys, socket, collections, dpkt
pc, b, a = sys.argv[1], socket.inet_aton(sys.argv[2]), socket.inet_aton(sys.argv[3])
sa = collections.Counter(); rst = collections.Counter()
fh = open(pc, "rb")
try: rd = dpkt.pcap.Reader(fh)
except ValueError: fh.seek(0); rd = dpkt.pcapng.Reader(fh)
lt = rd.datalink()
for ts, buf in rd:
    try:
        ip = dpkt.ethernet.Ethernet(buf).data if lt == 1 else (dpkt.sll.SLL(buf).data if lt == 113 else None)
        if not isinstance(ip, dpkt.ip.IP) or ip.p != 6 or ip.src != b or ip.dst != a: continue
        t = ip.data; f = t.flags
    except Exception: continue
    if (f & dpkt.tcp.TH_SYN) and (f & dpkt.tcp.TH_ACK): sa[t.sport] += 1
    elif f & dpkt.tcp.TH_RST: rst[t.sport] += 1
for p in (22, 7447, 8080):
    print("porta %5d SYN-ACK %6d RST %6d" % (p, sa[p], rst[p]))
print("portas com SYN-ACK:", sorted(sa)[:20])
print("RST: %d portas distintas" % len(rst))
