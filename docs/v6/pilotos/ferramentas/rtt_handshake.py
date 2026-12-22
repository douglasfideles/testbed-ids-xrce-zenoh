#!/usr/bin/env python3
"""RTT de handshake no pcap do broker, por tipo de janela (P1 da v6; PLANO-V6 2.6 e 9.1).

TCP: SYN-ACK do broker para o atacante -> 1º pacote do atacante na mesma 4-tupla com ACK ou RST e sem SYN
     (ACK puro do connect() no Fuzzing/Rogue do Zenoh; RST do nmap -sS no Scan). Usa o ÚLTIMO SYN-ACK antes da
     resposta (uma retransmissão do SYN-ACK não infla o RTT); conta as retransmissões à parte.
UDP (--udp-porta, XRCE): 1º datagrama do broker para (atacante, porta) -> próximo datagrama do atacante dessa
     porta para o broker (a 1ª troca da sessão XRCE do cliente).
Só o atacante (--atacante) entra: o netem do WIFI_RTT_MS é aplicado na saída dele.

uso: rtt_handshake.py --pcaps a.pcap,b.pcap --janelas J --cenario C --protocolo P --broker IP --atacante IP
                      [--udp-porta 8888] [--margem-ms 2000] --out resumo.csv [--detalhe detalhe.csv]
J = CSV com colunas classe,t_ini_ms,t_fim_ms (e, se houver, cenario/protocolo/split, filtrados por --cenario/--protocolo
    e split=train), OU o labels-<p>-emu.csv do orquestrador (inicio,fim,...,rotulo; horário UTC).
"""
import argparse, csv, datetime, socket, struct, sys
import numpy as np
import dpkt

ap = argparse.ArgumentParser()
ap.add_argument("--pcaps", required=True); ap.add_argument("--janelas", required=True)
ap.add_argument("--cenario", required=True); ap.add_argument("--protocolo", required=True)
ap.add_argument("--broker", required=True); ap.add_argument("--atacante", required=True)
ap.add_argument("--udp-porta", type=int, default=0); ap.add_argument("--margem-ms", type=int, default=2000)
ap.add_argument("--out", required=True); ap.add_argument("--detalhe", default="")
a = ap.parse_args()

# ---- janelas
win = []
rows = list(csv.DictReader(open(a.janelas)))
if rows and "rotulo" in rows[0]:
    for r in rows:
        f = lambda s: datetime.datetime.fromisoformat(s).replace(tzinfo=datetime.timezone.utc).timestamp() * 1000
        c = r["rotulo"].replace("ATTACK-", "")
        win.append((f(r["inicio"]), f(r["fim"]), c))
else:
    for r in rows:
        if "cenario" in r and r["cenario"] != a.cenario: continue
        if "protocolo" in r and r["protocolo"] != a.protocolo: continue
        if "split" in r and r["split"] != "train": continue
        win.append((float(r["t_ini_ms"]), float(r["t_fim_ms"]), r["classe"]))
win.sort()
st = np.array([w[0] - a.margem_ms for w in win]); en = np.array([w[1] + a.margem_ms for w in win])
def tipo(tms):
    k = np.searchsorted(st, tms, side="right") - 1
    while k >= 0:
        if tms <= en[k]: return win[k][2]
        k -= 1
        if k >= 0 and en[k] < tms - 600000: break
    return None

B = socket.inet_aton(a.broker); A = socket.inet_aton(a.atacante)
pend = {}; retx = {}; det = []; pend_u = {}; seen_u = set()
for p in a.pcaps.split(","):
    fh = open(p, "rb")
    try: rd = dpkt.pcap.Reader(fh)
    except ValueError: fh.seek(0); rd = dpkt.pcapng.Reader(fh)
    lt = rd.datalink()
    for ts, buf in rd:
        try:
            if lt == 1:
                e = dpkt.ethernet.Ethernet(buf); ip = e.data
            elif lt == 113:
                ip = dpkt.sll.SLL(buf).data
            else:
                continue
            if not isinstance(ip, dpkt.ip.IP): continue
        except Exception:
            continue
        if ip.p == 6:
            t = ip.data
            if not isinstance(t, dpkt.tcp.TCP): continue
            fl = t.flags
            if ip.src == B and ip.dst == A and (fl & dpkt.tcp.TH_SYN) and (fl & dpkt.tcp.TH_ACK):
                k = (t.dport, t.sport)
                if k in pend: retx[k] = retx.get(k, 0) + 1
                pend[k] = ts
            elif ip.src == A and ip.dst == B and not (fl & dpkt.tcp.TH_SYN) and (fl & (dpkt.tcp.TH_ACK | dpkt.tcp.TH_RST)):
                k = (t.sport, t.dport)
                t0 = pend.pop(k, None)
                if t0 is not None:
                    c = tipo(t0 * 1000)
                    if c: det.append((c, "tcp", t.dport, round((ts - t0) * 1000, 3), retx.pop(k, 0), round(t0, 6)))
        elif ip.p == 17 and a.udp_porta:
            u = ip.data
            if not isinstance(u, dpkt.udp.UDP): continue
            if ip.src == B and ip.dst == A and u.sport == a.udp_porta:
                k = u.dport
                if k not in seen_u and k not in pend_u: pend_u[k] = ts
            elif ip.src == A and ip.dst == B and u.dport == a.udp_porta:
                k = u.sport
                t0 = pend_u.pop(k, None)
                if t0 is not None:
                    seen_u.add(k)
                    c = tipo(t0 * 1000)
                    if c: det.append((c, "udp", a.udp_porta, round((ts - t0) * 1000, 3), 0, round(t0, 6)))
    fh.close()

out = csv.writer(open(a.out, "w", newline=""))
out.writerow(["cenario", "protocolo", "tipo_janela", "transporte", "n", "p10", "p50", "p90", "media", "synack_retx"])
grp = {}
for c, tr, port, ms, rx, t0 in det:
    grp.setdefault((c, tr), []).append((ms, rx))
for (c, tr), v in sorted(grp.items()):
    x = np.array([m for m, _ in v])
    out.writerow([a.cenario, a.protocolo, c, tr, len(x)] + [round(float(q), 3) for q in np.percentile(x, [10, 50, 90])]
                 + [round(float(x.mean()), 3), sum(r for _, r in v)])
    print("%s %s %-16s %-3s n=%5d p10=%.3f p50=%.3f p90=%.3f" % (a.cenario, a.protocolo, c, tr, len(x), *np.percentile(x, [10, 50, 90])))
if a.detalhe:
    w = csv.writer(open(a.detalhe, "w", newline="")); w.writerow(["tipo_janela", "transporte", "porta", "rtt_ms", "synack_retx", "t_synack"])
    w.writerows(det)
