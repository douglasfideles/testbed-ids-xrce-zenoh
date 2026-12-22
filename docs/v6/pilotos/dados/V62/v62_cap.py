# Piloto v6.2, §23.1: casa broker x atacante no braço ctl-cap, conexão a conexão do DoS-Heavy.
# Chave da conexão = (porta de origem do atacante, ISN do SYN): o hping3 reaproveita portas dentro da janela, o ISN não.
# SYN-ACK: ack = ISN+1. RST do atacante (kernel, sem soquete): seq = ack do SYN-ACK = ISN+1.
# Uso (d2/analysis): python3 v62_cap.py <pcap broker (Ethernet)> <pcap atacante (SLL2, -i any)> <labels csv> <saida prefixo>
import sys, struct, socket, collections, datetime as dt, csv
import dpkt
BRK, ATK, PORT = "10.0.1.101", "10.0.1.102", 7447
pb, pa, labf, outp = sys.argv[1:5]
def ip_of(buf, linktype):
    if linktype == 1:  # Ethernet
        if struct.unpack("!H", buf[12:14])[0] != 0x0800: return None, None
        return buf[14:], None
    if linktype == 276:  # LINUX_SLL2: proto(2) res(2) ifindex(4) hatype(2) pkttype(1) halen(1) addr(8)
        proto, _, ifx, _, pkttype = struct.unpack("!HHIHB", buf[:11])
        if proto != 0x0800: return None, None
        return buf[20:], (ifx, pkttype)
    raise SystemExit("linktype %d" % linktype)
def le(path):
    ev = []; info = collections.Counter(); f = open(path, "rb"); r = dpkt.pcap.Reader(f); lt = r.datalink()
    for ts, buf in r:
        ipb, meta = ip_of(buf, lt)
        if ipb is None or len(ipb) < 20 or ipb[9] != 6: continue
        ihl = (ipb[0] & 15) * 4; src = socket.inet_ntoa(ipb[12:16]); dst = socket.inet_ntoa(ipb[16:20]); t = ipb[ihl:]
        if len(t) < 14: continue
        sp, dp, seq, ack = struct.unpack("!HHII", t[:12]); fl = t[13]
        if meta: info[meta] += 1
        if src == ATK and dst == BRK and dp == PORT:
            if fl & 0x02 and not fl & 0x10: ev.append((ts, "syn", sp, seq))
            elif fl & 0x04: ev.append((ts, "rst", sp, (seq - 1) & 0xffffffff))
        elif src == BRK and dst == ATK and sp == PORT and (fl & 0x12) == 0x12:
            ev.append((ts, "sa", dp, (ack - 1) & 0xffffffff))
    return ev, info, lt
eb, _, ltb = le(pb); ea, infa, lta = le(pa)
print("broker linktype", ltb, "eventos", len(eb), "| atacante linktype", lta, "eventos", len(ea), "| (ifindex, pkttype) no atacante:", dict(infa))
def agrupa(ev):
    d = collections.defaultdict(lambda: {"syn": [], "sa": [], "rst": []})
    for ts, k, p, isn in ev: d[(p, isn)][k].append(ts)
    return d
B, A = agrupa(eb), agrupa(ea)
# alinhamento de relógio: SYN saindo do atacante x chegando ao broker, e SYN-ACK saindo do broker x chegando ao atacante
ds = sorted(B[k]["syn"][0] - A[k]["syn"][0] for k in B if B[k]["syn"] and k in A and A[k]["syn"])
dsa = sorted(A[k]["sa"][0] - B[k]["sa"][0] for k in B if B[k]["sa"] and k in A and A[k]["sa"])
q = lambda v, p: v[int(p * (len(v) - 1))] if v else float("nan")
print("atraso SYN atacante->broker (ms): p1 %.3f p50 %.3f p99 %.3f n=%d" % (q(ds, .01) * 1e3, q(ds, .5) * 1e3, q(ds, .99) * 1e3, len(ds)))
print("atraso SYN-ACK broker->atacante (ms): p1 %.3f p50 %.3f p99 %.3f n=%d" % (q(dsa, .01) * 1e3, q(dsa, .5) * 1e3, q(dsa, .99) * 1e3, len(dsa)))
lab = [l for l in csv.DictReader(open(labf)) if l["rotulo"] == "ATTACK-DoS-Heavy"]
jan = [(dt.datetime.fromisoformat(l["inicio"]).replace(tzinfo=dt.timezone.utc).timestamp(), dt.datetime.fromisoformat(l["fim"]).replace(tzinfo=dt.timezone.utc).timestamp()) for l in lab]
t0s = []
for ini, fim in jan:
    v = [B[k]["syn"][0] for k in B if B[k]["syn"] and ini - 5 <= B[k]["syn"][0] <= fim + 5]; t0s.append(min(v))
rows = []
for k, b in B.items():
    if not b["syn"]: continue
    t = b["syn"][0]; w = next((i for i, (ini, fim) in enumerate(jan) if ini - 5 <= t <= fim + 5), None)
    if w is None: continue
    a = A.get(k, {"syn": [], "sa": [], "rst": []})
    nsa_b = len(b["sa"]); nsa_a = len(a["sa"]); nrst_a = len(a["rst"]); nrst_b = len(b["rst"])
    atraso = (min(a["rst"]) - min(a["sa"])) * 1e3 if a["sa"] and a["rst"] else float("nan")
    rows.append((w + 1, "5s" if t - t0s[w] < 5 else "resto", nsa_b, nsa_a, nrst_a, nrst_b, atraso, len(a["syn"]) > 0))
with open(outp + "-conexoes.csv", "w") as f:
    f.write("janela,trecho,sa_broker_envia,sa_atacante_recebe,rst_atacante_envia,rst_broker_recebe,atraso_sa_rst_ms,syn_visto_atacante\n")
    for r in rows: f.write(",".join(str(x) for x in r) + "\n")
grp = lambda n: "1" if n == 1 else "2" if n == 2 else "3" if n == 3 else ("0" if n == 0 else ">=4")
agg = collections.defaultdict(lambda: [0, 0, 0, 0, 0, [], 0])
for w, tr, sb, sa, ra, rb, at, sv in rows:
    for key in ((tr, grp(sb)), (tr, "todos"), ("todos", grp(sb))):
        g = agg[key]; g[0] += 1; g[1] += sb; g[2] += sa; g[3] += ra; g[4] += rb; g[6] += sv
        if at == at: g[5].append(at)
lin = ["trecho,n_saks,conexoes,syn_visto_atacante,sa_broker_envia,sa_atacante_recebe,frac_sa_chega,rst_atacante_envia,rst_broker_recebe,frac_rst_chega,rst_por_conexao,atraso_p50_ms,atraso_p90_ms,atraso_max_ms"]
for key in sorted(agg):
    n, sb, sa, ra, rb, at, sv = agg[key]; at = sorted(at)
    lin.append("%s,%s,%d,%d,%d,%d,%.4f,%d,%d,%.4f,%.3f,%.3f,%.3f,%.3f" % (key[0], key[1], n, sv, sb, sa, sa / max(sb, 1), ra, rb, rb / max(ra, 1), ra / n, q(at, .5), q(at, .9), at[-1] if at else float("nan")))
open(outp + "-resumo.csv", "w").write("\n".join(lin) + "\n"); print("\n".join(lin))
