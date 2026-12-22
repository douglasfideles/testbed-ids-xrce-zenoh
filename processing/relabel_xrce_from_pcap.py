#!/usr/bin/env python3
# =====================================================================
# Re-rotulagem da fase XRCE a partir do PCAP (relógio do Pi, correto).
#
# Por quê: na fase XRCE da campanha de 3 dias (run#3) o Wi-Fi do Orange
# (atacante .102) travou sob o flood; a placa reiniciou várias vezes e o
# relógio dela deu saltos não-constantes. Resultado: os timestamps do
# labels-xrce-3d.csv (hora do Orange) NÃO casam com o pcap (hora do Pi).
# A fase Zenoh não foi afetada (rótulos alinham) e NÃO passa por aqui.
#
# Como: todo ataque sai de 192.168.0.102 e os nós legítimos publicam de
# .103/.105/.106 — então rajadas de .102 no pcap são ATAQUE puro (sem
# tráfego benigno de fundo nesses fluxos). Detectamos cada janela por
# ASSINATURA e emitimos rótulos com o tempo do PCAP (Pi), já alinhados.
# A ordem de tipos do labels original serve de cross-check (não de tempo).
#
# Assinaturas (origem sempre .102; alvo broker .101):
#   host_discovery  -> ARP who-has em rajada densa (nmap -sn /24)
#   mitm_arp        -> ARP reply (is-at) sustentado ~1/s (arpspoof)
#   discovery_flood -> UDP p/ 239.255.0.1:7400 (multicast RTPS SPDP)
#   port_scan       -> TCP p/ .101 (ÚNICA fonte de TCP .102->.101; qualquer
#                      taxa — inclui o scan LENTO de 2.7h sob Wi-Fi ruim)
#   dos/fuzz/rogue  -> UDP .101:8888, separados por (taxa, tam. médio):
#                      rogue ~10pps payload fixo ~24B | dos hping3 payload
#                      pequeno/const (leve ~500pps, pesado ~2000pps) |
#                      fuzzing taxa alta + payload grande/variável (~270B)
#
# Entrada: CSV por-segundo (extract_sig.sh): <sig> <epoch_s> <count> [<sumlen>]
#   sig in {arpreq, arprep, mcast, tcp, u8888}
# Saída: labels-xrce-3d.csv (schema do orquestrador) + REBUILD-NOTES.md
# =====================================================================
import sys, csv, argparse, datetime
from collections import defaultdict, Counter

TZ = datetime.timezone(datetime.timedelta(hours=-3))  # America/Sao_Paulo (sem DST 2026)
PROTO = "XRCE-DDS"
BROKER = "192.168.0.101"
GUARD_S = 2  # banda de guarda igual ao gen_campaign_3d.py

# (thr pkt/s p/ "segundo ativo", gap de split, dur mínima, total mínimo)
SIGCFG = {
    "arpreq": dict(thr=1, gap=20, min_dur=30, min_total=50),   # Recon: sweep denso
    "arprep": dict(thr=1, gap=20, min_dur=30, min_total=30),   # MitM: reply sustentado
    "mcast":  dict(thr=1, gap=20, min_dur=20, min_total=100),  # DiscoveryFlood
    "tcp":    dict(thr=1, gap=60, min_dur=0,  min_total=50),   # Scan (única fonte TCP)
    "u8888":  dict(thr=1, gap=20, min_dur=20, min_total=50),   # DoS/Fuzz/Rogue
}
FIXED_KEY = {"arpreq": "host_discovery", "arprep": "mitm_arp",
             "mcast": "discovery_flood", "tcp": "port_scan"}

LABELS = {
    "host_discovery":  ("host_discovery",  "nmap",     "192.168.0.0/24", "", "ATTACK-Recon"),
    "port_scan":       ("port_scan",       "nmap",     BROKER,           "", "ATTACK-Scan"),
    "mitm_arp":        ("mitm_arp",        "arpspoof", "['192.168.0.103', '192.168.0.101']", "", "ATTACK-MitM"),
    "discovery_flood": ("discovery_flood", "socket",   "239.255.0.1",    "", "ATTACK-DiscoveryFlood"),
    "fuzzing":         ("fuzzing",         "socket",   BROKER,           "8888", "ATTACK-Fuzzing"),
    "dos_light":       ("dos_flood",       "hping3",   BROKER,           "8888", "ATTACK-DoS-Light"),
    "dos_heavy":       ("dos_flood",       "hping3",   BROKER,           "8888", "ATTACK-DoS-Heavy"),
    "rogue_publisher": ("rogue_publisher", "xrce-client", BROKER,        "8888", "ATTACK-RoguePublisher"),
}

def load(path):
    sig = defaultdict(dict)
    for line in open(path):
        p = line.split()
        if len(p) < 3:
            continue
        name, sec, cnt = p[0], int(p[1]), int(p[2])
        sl = int(p[3]) if len(p) > 3 and p[3].isdigit() else 0
        c0, s0 = sig[name].get(sec, (0, 0))
        sig[name][sec] = (c0 + cnt, s0 + sl)
    return sig

def windows(series, cfg):
    """-> lista de (s0, s1, total_pkts, total_len) qualificadas."""
    act = sorted(s for s, (c, _) in series.items() if c >= cfg["thr"])
    if not act:
        return []
    runs = [[act[0]]]
    for s in act[1:]:
        (runs[-1].append(s) if s - runs[-1][-1] <= cfg["gap"] else runs.append([s]))
    out = []
    for run in runs:
        s0, s1 = run[0], run[-1] + 1
        tot = sum(series[s][0] for s in run)
        tl = sum(series[s][1] for s in run)
        if (s1 - s0) >= cfg["min_dur"] and tot >= cfg["min_total"]:
            out.append((s0, s1, tot, tl))
    return out

def classify_8888(s0, s1, tot, tl):
    dur = max(1, s1 - s0)
    pps = tot / dur
    mean_len = (tl / tot) if tot else 0
    if pps < 50 and mean_len < 80:
        return "rogue_publisher"
    if mean_len > 120:                 # payload grande/variável -> fuzzing
        return "fuzzing"
    return "dos_heavy" if pps >= 1200 else "dos_light"  # hping3: payload pequeno

def iso(sec):
    return datetime.datetime.fromtimestamp(sec, TZ).strftime("%Y-%m-%dT%H:%M:%S")

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("sigcsv")
    ap.add_argument("-o", "--out", default="labels-xrce-3d.csv")
    ap.add_argument("--notes", default="REBUILD-NOTES.md")
    args = ap.parse_args()

    sig = load(args.sigcsv)
    wins = []  # (s0, s1, key, pps, mean_len)
    for name, cfg in SIGCFG.items():
        for (s0, s1, tot, tl) in windows(sig.get(name, {}), cfg):
            key = classify_8888(s0, s1, tot, tl) if name == "u8888" else FIXED_KEY[name]
            pps = tot / max(1, s1 - s0); ml = (tl / tot) if tot else 0
            wins.append((s0, s1, key, round(pps, 1), round(ml)))
    wins.sort()

    rows = []
    for (s0, s1, key, pps, ml) in wins:
        a, b = s0 + GUARD_S, s1 - GUARD_S
        if b - a < 1:
            a, b = s0, s1
        tipo, ferr, alvo, porta, rot = LABELS[key]
        rows.append([iso(a), iso(b), PROTO, tipo, ferr, alvo, porta, rot])

    with open(args.out, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["inicio", "fim", "protocolo", "tipo", "ferramenta", "alvo", "porta", "rotulo"])
        w.writerows(rows)

    c = Counter(r[7] for r in rows)
    s0 = min((w[0] for w in wins), default=0); s1 = max((w[1] for w in wins), default=0)
    dosh = [iso(w[0]) for w in wins if w[2] == "dos_heavy"]
    with open(args.notes, "w") as nf:
        nf.write("# Reconstrução dos rótulos XRCE a partir do pcap\n\n")
        nf.write("Gerado por `relabel_xrce_from_pcap.py` (relógio do Pi, correto).\n")
        nf.write("Original (hora do Orange, desalinhado) preservado em `labels-xrce-3d.orange-clock.bak`.\n\n")
        nf.write("- janelas detectadas: **%d**\n" % len(rows))
        nf.write("- cobertura: %s -> %s\n" % (iso(s0), iso(s1)))
        nf.write("- por classe: %s\n" % dict(c))
        nf.write("- DoS-Heavy detectados: %s\n\n" % dosh)
        nf.write("## Buraco (Wi-Fi do Orange travou)\n")
        nf.write("Zona morta ~26/10 02:09-07:47 (sem ataques). Entre ~08:26-11:10 só rodou um\n")
        nf.write("port_scan LENTO (nmap -sT rastejando a ~1/s sob Wi-Fi ruim, bloqueou o orquestrador).\n")
    print("OK: %d janelas -> %s" % (len(rows), args.out))
    print("por classe:", dict(c))
    print("cobertura:", iso(s0), "->", iso(s1))
    print("DoS-Heavy:", dosh)

if __name__ == "__main__":
    main()
