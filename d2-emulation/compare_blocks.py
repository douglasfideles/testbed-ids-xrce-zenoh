#!/usr/bin/env python3
"""Msgs distintas (node_id,seq) dos nós 1-3 por bloco de 10 min a partir de T0 (epoch UTC).
Uso: compare_blocks.py <pcap> <broker_ip> <t0_epoch>  (D1: pcap real; D2/D3: .v.pcap ou recorte do zoom)"""
import sys,struct,socket,collections
path,broker,t0=sys.argv[1],sys.argv[2],float(sys.argv[3])
f=open(path,'rb'); gh=f.read(24); res=1e9 if gh[:4]==b"\x4d\x3c\xb2\xa1" else 1e6
seqs=collections.defaultdict(set); tf=tl=None
while True:
    h=f.read(16)
    if len(h)<16: break
    s,fr,incl,_=struct.unpack("<IIII",h); d=f.read(incl); t=s+fr/res
    if tf is None: tf=t
    tl=t
    if len(d)<34 or d[12:14]!=b"\x08\x00": continue
    if socket.inet_ntoa(d[30:34])!=broker: continue
    P=d[23]; l4=14+(d[14]&15)*4
    if P==17: po=l4+8
    elif P==6: po=l4+(d[l4+12]>>4)*4
    else: continue
    p=d[po:]
    for j in range(0,len(p)-23):
        nid=int.from_bytes(p[j:j+4],'little')
        if not 1<=nid<=3: continue
        tmp,hum=struct.unpack_from("<ff",p,j+16)
        if -10<tmp<80 and 1<hum<=100:
            b=int((t-t0)//600)
            if 0<=b<18: seqs[b].add((nid,int.from_bytes(p[j+4:j+8],'little')))
import datetime as dt
fmt=lambda x: dt.datetime.fromtimestamp(x,dt.UTC).strftime('%m-%d %H:%M:%S')
print("pcap %s → %s UTC" % (fmt(tf),fmt(tl)))
print(" ".join("%d:%d"%(b*10,len(seqs[b])) for b in range(18)), "| total", sum(len(v) for v in seqs.values()))
