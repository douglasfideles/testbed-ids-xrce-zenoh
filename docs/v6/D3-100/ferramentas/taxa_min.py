import sys,dpkt,socket,collections
f=open(sys.argv[1],'rb'); rd=dpkt.pcap.Reader(f); B=int(sys.argv[2]) if len(sys.argv)>2 else 60
c=collections.defaultdict(lambda: collections.Counter()); srcs=collections.defaultdict(set); nbrk=collections.defaultdict(set)
def it():
    try:
        for x in rd: yield x
    except Exception: pass
for ts,buf in it():
    k=int(ts)//B*B
    try:
        e=dpkt.ethernet.Ethernet(buf)
        if e.type==0x0806: c[k]['arp']+=1; continue
        p=e.data
        if not isinstance(p,dpkt.ip.IP): c[k]['outro']+=1; continue
        s=socket.inet_ntoa(p.src); d=socket.inet_ntoa(p.dst); o=s.split('.')[-1]
        if o=='101': c[k]['brk']+=1
        elif o=='102': c[k]['atk']+=1
        else:
            c[k]['no']+=1; srcs[k].add(s)
            if d.split('.')[-1]=='101': nbrk[k].add(s)
            if isinstance(p.data,dpkt.udp.UDP) and p.data.dport==8888: c[k]['no8888']+=1
    except Exception: c[k]['err']+=1
import time
for k in sorted(c):
    x=c[k]; print(time.strftime('%Y-%m-%dT%H:%M:%S',time.gmtime(k)),'brk',x['brk'],'nos',x['no'],'no8888',x['no8888'],'nsrc',len(srcs[k]),'atk',x['atk'],'arp',x['arp'],'nbrk',len(nbrk[k]),sep='\t')
