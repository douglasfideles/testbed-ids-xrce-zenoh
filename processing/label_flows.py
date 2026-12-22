#!/usr/bin/env python3
# =====================================================================
# Casa cada FLUXO (extract_features.py) com as classes de ataque -> dataset
# rotulado (CICIDS). ASSINATURA-PRIMEIRO + CIENTE DO PROTOCOLO: o 5-tuple do
# fluxo determina a classe na maioria dos casos; a janela de tempo desempata
# o grupo do porto de serviço (DoS/Fuzzing/Rogue) e o scan quando coincidem.
#
# Fato do testbed: 192.168.0.102 é atacante DEDICADO (só infra benigna:
# NTP 123, DHCP 67/68, mDNS/LLMNR 5353/5355, multicast de manutenção 224.0.0/24).
# Superfície por protocolo:
#   XRCE-DDS: serviço = UDP 8888 ; discovery flood = 239.255.0.1
#   Zenoh   : serviço = TCP 7447 ; discovery flood = 224.0.0.224
# DoS/Fuzzing/Rogue batem no PORTO DE SERVIÇO; port_scan (nmap) varre portas
# 1-10000 (TCP) + algumas UDP; recon = ICMP/ARP; MitM = ARP (fora do fluxo IP).
#
# Antes de tudo: fluxo com MAC do PC do pesquisador -> FORA do dataset (o BPF
# da captura só exclui o IPv4 dele; o IPv6 link-local vazava mDNS/LLMNR/SSDP).
#
# Regra, em ordem (p/ fluxo que envolve .102):
#   dst == discovery_addr                 -> DiscoveryFlood
#   infra do atacante (só UDP em porta de  -> Benign  (DHCP do roteador, NTP no Pi,
#      infra, sem tocar porta de ataque;      mDNS/LLMNR; antes valia p/ qualquer
#      ou multicast/broadcast)                transporte e deixava scan TCP/flood escapar)
#   ICMP .102->broker com <=2 pkt por lado -> Benign  (ping -c2 do wifi_watchdog.sh)
#   outro ICMP                             -> tipo da janela, senão Benign (redirect
#                                             do MitM, unreachable de fuzz/scan)
#   toca o PORTO DE SERVIÇO no transporte  -> tipo da JANELA no tempo (DoS-L/H/
#      do serviço                             Fuzzing/Rogue/Scan); senão default
#   TCP em porto != serviço                -> Scan
#   UDP em porto != serviço (nem discovery)-> tipo da janela, senão Scan (nmap -sU)
#
# MitM (17/11): fluxo SEM o IP do atacante em que um lado tem o MAC do atacante
# junto de um IP que pertence a outro host (o mesmo IP aparece com outro MAC
# unicast) -> MitM. É o tráfego da vítima desviado pelo arpspoof (IP da vítima,
# MAC do atacante no ponto de captura). Só o MAC não basta: o DHCP (0.0.0.0),
# o IPv6 link-local e o IGMP do próprio atacante têm o MAC dele sem ser desvio.
# MACs do atacante: --attacker-mac, ou deduzidos dos próprios fluxos.
# O nfstream grava o MAC do 1º pacote: só os fluxos ABERTOS sob desvio viram MitM.
# Para datasets já rotulados sem essa regra: processing/relabel_mitm.py.
#
# Limitação: Recon (nmap -sn) é L2/ARP -> nenhum fluxo IP próprio (nfstream é
# L3/L4). O sinal dessa classe está no pcap bruto.
#
# Colunas add: Protocol (XRCE-DDS/Zenoh), Attack_Type, Label (Normal/Attack).
# =====================================================================
import os, sys, csv, glob, bisect, argparse, datetime

TZ = datetime.timezone(datetime.timedelta(hours=-3))
ATTACKER = "192.168.0.102"; BROKER = "192.168.0.101"
NOMINAL_DUR = 120; EDGE_TOL = 3; NEAR_TOL = 240
INFRA_PORTS = {"67", "68", "123", "5353", "5355", "137", "138"}
ATTACK_PORTS = {"7446", "7447", "8888"}        # serviço/scouting: nunca é infra
EXCLUDE_MACS = {"98:83:89:c9:ae:34"}           # PC do pesquisador (D1, .100)
WATCHDOG_MAX_PKTS = 2                          # ping -c2 -> 2 echo + 2 reply

# config por protocolo: (porto_serviço, proto_IP_do_serviço, addr_discovery, default_serviço)
PROTO_CFG = {
    "XRCE-DDS": ("8888", "17", "239.255.0.1", "Fuzzing"),   # 17=UDP
    "Zenoh":    ("7447", "6",  "224.0.0.224", "DoS-Heavy"),  # 6=TCP
}

def to_epoch(iso):
    return datetime.datetime.strptime(iso, "%Y-%m-%dT%H:%M:%S").replace(tzinfo=TZ).timestamp()

def load_windows(labels_csv):
    wins = []; proto = None
    for r in csv.DictReader(open(labels_csv)):
        proto = r["protocolo"]; rot = r["rotulo"]
        atype = rot.split("ATTACK-", 1)[-1] if rot.startswith("ATTACK-") else rot
        ini = to_epoch(r["inicio"]); fim = max(to_epoch(r["fim"]), ini + NOMINAL_DUR)
        wins.append((ini, fim, atype))
    wins.sort()
    return wins, (proto or "?")

def win_type(wins, starts, t):
    """tipo da janela cujo [ini,fim]±tol contém t; senão a mais próxima (<=NEAR_TOL)."""
    i = bisect.bisect_right(starts, t + EDGE_TOL) - 1
    cands = []
    for j in (i - 1, i, i + 1):
        if 0 <= j < len(wins):
            ini, fim, at = wins[j]
            if ini - EDGE_TOL <= t <= fim + EDGE_TOL:
                return at
            cands.append((min(abs(t - ini), abs(t - fim)), at))
    cands = [c for c in cands if c[0] <= NEAR_TOL]
    return min(cands)[1] if cands else None

def is_infra(proto_l, sp, dp, dip):
    """Infra benigna do atacante: multicast de manutenção/broadcast, ou UDP numa porta
    de infra que não toca porta de ataque (o scan TCP e floods com porta de origem
    aleatória caindo em 67/123/... NÃO são infra)."""
    if dip.startswith("224.0.0.") or dip == "255.255.255.255":
        return True
    return (proto_l == "17" and (sp in INFRA_PORTS or dp in INFRA_PORTS)
            and sp not in ATTACK_PORTS and dp not in ATTACK_PORTS)

def mac_tables(files):
    """Pré-passada nos fluxos: (MACs unicast vistos com o IP do atacante,
    IP -> conjunto de MACs unicast vistos com esse IP)."""
    macs = set(); ipmacs = {}
    for path in files:
        rd = csv.reader(open(path)); hdr = next(rd)
        c = {n: k for k, n in enumerate(hdr)}
        si, di, sm, dm = c["src_ip"], c["dst_ip"], c["src_mac"], c["dst_mac"]
        for row in rd:
            for ip, mac in ((row[si], row[sm]), (row[di], row[dm])):
                if int(mac.split(":")[0], 16) & 1:
                    continue
                ipmacs.setdefault(ip, set()).add(mac)
                if ip == ATTACKER:
                    macs.add(mac)
    return macs, ipmacs

def label_file(path, wins, starts, proto, cfg, writer, header_done, amacs=frozenset(), ipmacs=None):
    svc_port, svc_proto, disc_addr, svc_default = cfg
    rd = csv.reader(open(path)); hdr = next(rd)
    c = {n: k for k, n in enumerate(hdr)}
    si, di, sp, dp, pr = c["src_ip"], c["dst_ip"], c["src_port"], c["dst_port"], c["protocol"]
    sm, dm = c["src_mac"], c["dst_mac"]
    s2d, d2s = c["src2dst_packets"], c["dst2src_packets"]
    ct = c.get("bidirectional_first_seen_ms", c.get("src2dst_first_seen_ms"))
    if not header_done[0]:
        writer.writerow(hdr + ["Protocol", "Attack_Type", "Label"]); header_done[0] = True
    n = na = nx = 0
    for row in rd:
        if row[sm] in EXCLUDE_MACS or row[dm] in EXCLUDE_MACS:   # PC do pesquisador
            nx += 1; continue
        n += 1
        s_ip, d_ip = row[si], row[di]
        if ATTACKER not in (s_ip, d_ip):
            if any(ip not in ("0.0.0.0", "::") and mac in amacs
                   and any(m not in amacs for m in ipmacs.get(ip, ()))
                   for ip, mac in ((s_ip, row[sm]), (d_ip, row[dm]))) if ipmacs else False:
                # vítima desviada pelo arpspoof (IP de outro host, MAC do atacante)
                writer.writerow(row + [proto, "MitM", "Attack"]); na += 1; continue
            writer.writerow(row + [proto, "Benign", "Normal"]); continue
        s_p, d_p, proto_l = row[sp], row[dp], row[pr]
        if d_ip == disc_addr:                       # discovery flood (antes de infra)
            at = "DiscoveryFlood"
        elif is_infra(proto_l, s_p, d_p, d_ip):
            writer.writerow(row + [proto, "Benign", "Normal"]); continue
        elif proto_l == "1":
            if (s_ip == ATTACKER and d_ip == BROKER and int(row[s2d]) <= WATCHDOG_MAX_PKTS
                    and int(row[d2s]) <= WATCHDOG_MAX_PKTS):   # ping do watchdog Wi-Fi
                # Attack_Type próprio (pedido do Arthur, 05/12): o ping de manutenção do watchdog
                # (ping -c2 .102->.101) não é tráfego Normal de aplicação. Fica Label=Normal, então
                # clean_dataset continua removendo-o do limpo e do sem-ruído; muda só o CSV bruto,
                # onde agora é identificável (Watchdog) em vez de escondido como Benign.
                writer.writerow(row + [proto, "Watchdog", "Normal"]); continue
            at = win_type(wins, starts, int(row[ct]) / 1000.0)
            if at is None:                          # ICMP fora de janela: não é ataque
                writer.writerow(row + [proto, "Benign", "Normal"]); continue
        elif proto_l == svc_proto and (s_p == svc_port or d_p == svc_port):
            t = int(row[ct]) / 1000.0
            at = win_type(wins, starts, t) or svc_default
        elif proto_l == "6":                        # TCP fora do serviço -> scan
            at = "Scan"
        else:                                        # UDP/outro fora do serviço
            t = int(row[ct]) / 1000.0
            at = win_type(wins, starts, t) or "Scan"
        writer.writerow(row + [proto, at, "Attack"]); na += 1
    return n, na, nx

def main():
    global ATTACKER, BROKER, TZ, EXCLUDE_MACS
    ap = argparse.ArgumentParser()
    ap.add_argument("--flows"); ap.add_argument("--flows-dir")
    ap.add_argument("--glob", default="*.flows.csv")
    ap.add_argument("--labels", required=True); ap.add_argument("--out", required=True)
    # IPs do atacante/broker. Default = D1 (físico). O D2 emulado passa os seus
    # (10.0.0.102/.101); a regra "atacante dedicado" é idêntica, só muda o endereço.
    ap.add_argument("--attacker", default=ATTACKER)
    ap.add_argument("--broker", default=BROKER)
    # Fuso em que os rótulos foram gravados (o pcap é sempre epoch/UTC). D1 = -3
    # (orquestrador grava hora America/Sao_Paulo); D2 emulado = 0 (container em UTC).
    ap.add_argument("--label-tz-hours", type=float, default=-3.0)
    # MACs cujo tráfego sai do dataset (default = PC do pesquisador no D1).
    ap.add_argument("--exclude-mac", action="append")
    # MAC(s) do atacante p/ a regra do MitM. Default = deduzir dos fluxos.
    ap.add_argument("--attacker-mac", action="append")
    a = ap.parse_args()
    ATTACKER = a.attacker; BROKER = a.broker
    if a.exclude_mac is not None:
        EXCLUDE_MACS = {m.lower() for m in a.exclude_mac}
    TZ = datetime.timezone(datetime.timedelta(hours=a.label_tz_hours))
    wins, proto = load_windows(a.labels); starts = [w[0] for w in wins]
    cfg = PROTO_CFG.get(proto)
    if not cfg:
        sys.exit("protocolo desconhecido nos labels: %s" % proto)
    files = [a.flows] if a.flows else sorted(glob.glob(os.path.join(a.flows_dir or "", a.glob)))
    if not files or files == [None]:
        sys.exit("nenhum arquivo de fluxos")
    os.makedirs(os.path.dirname(os.path.abspath(a.out)), exist_ok=True)
    amacs, ipmacs = mac_tables(files)
    if a.attacker_mac:
        amacs = {m.lower() for m in a.attacker_mac}
    hd = [False]; tot = tatk = texc = 0
    with open(a.out, "w", newline="") as fo:
        w = csv.writer(fo)
        for f in files:
            nn, nk, nx = label_file(f, wins, starts, proto, cfg, w, hd, amacs, ipmacs)
            tot += nn; tatk += nk; texc += nx
    print("TOTAL(%s) fluxos=%d attack=%d (%.2f%%) benign=%d excluidos(MAC)=%d -> %s"
          % (proto, tot, tatk, 100.0 * tatk / tot if tot else 0, tot - tatk, texc, a.out))

if __name__ == "__main__":
    main()
