#!/usr/bin/env python3
# =====================================================================
# D2-wifi — DHCP do roteador, como a captura do D1 o enxerga.
#
# No D1 o roteador (192.168.0.1, que é o próprio AP) renova o lease de 30 s de cada cliente a
# cada ~15 s e manda o ACK em BROADCAST de camada 2 (particularidade do roteador). Medido no
# pcap do Pi (run5, 1 h): só aparecem esses ACKs — 240 por cliente por hora, quadro de 310 B,
# IP 192.168.0.1:67 -> <IP do cliente>:68, opções 53/54/51/1/3. Os REQUEST dos clientes são
# unicast para o roteador e a captura do Pi não os vê.
#
# Este script reproduz exatamente esse quadro, saindo do AP emulado (porta local da bridge OVS
# do AP, no namespace raiz) para o ar, com o MAC do "roteador". Roda no HOST, um por BSS.
# Não configura IP no host (quadro cru por AF_PACKET), então várias BSSs com a mesma sub-rede
# não entram em conflito.
#
#   dhcp_router.py --iface <bridge do AP> --router-ip 10.0.0.1 --router-mac 00:02:00:00:00:01 \
#                  --lease 30 --client 10.0.0.103,00:02:00:00:02:01[,periodo_s] ...
# =====================================================================
import argparse, os, random, socket, struct, sys, time


def csum(data):
    if len(data) % 2:
        data += b"\0"
    s = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    while s >> 16:
        s = (s & 0xffff) + (s >> 16)
    return (~s) & 0xffff


def mac_b(m):
    return bytes(int(x, 16) for x in m.split(":"))


def ack_frame(router_ip, router_mac, cli_ip, cli_mac, lease, mask="255.255.255.0"):
    rip, cip = socket.inet_aton(router_ip), socket.inet_aton(cli_ip)
    # BOOTP: op=2 (reply), htype=1, hlen=6, hops=0, xid, secs=0, flags=0, ciaddr=yiaddr=cliente
    bootp = struct.pack("!BBBBIHH4s4s4s4s", 2, 1, 6, 0, random.getrandbits(32), 0, 0,
                        cip, cip, b"\0" * 4, b"\0" * 4)
    bootp += mac_b(cli_mac) + b"\0" * 10 + b"\0" * 64 + b"\0" * 128
    opts = b"\x63\x82\x53\x63"                     # magic cookie
    opts += b"\x35\x01\x05"                         # 53: ACK
    opts += b"\x36\x04" + rip                       # 54: server id
    opts += b"\x33\x04" + struct.pack("!I", lease)  # 51: lease
    opts += b"\x01\x04" + socket.inet_aton(mask)    # 1: máscara
    opts += b"\x03\x04" + rip                       # 3: roteador
    opts += b"\xff"
    payload = bootp + opts                          # 268 B, como no D1
    udp_len = 8 + len(payload)
    pseudo = rip + cip + struct.pack("!BBH", 0, 17, udp_len)
    udp = struct.pack("!HHHH", 67, 68, udp_len, 0) + payload
    uc = csum(pseudo + udp) or 0xffff
    udp = struct.pack("!HHHH", 67, 68, udp_len, uc) + payload
    iph = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + udp_len, 0, 0, 64, 17, 0, rip, cip)
    iph = iph[:10] + struct.pack("!H", csum(iph)) + iph[12:]
    return b"\xff" * 6 + mac_b(router_mac) + b"\x08\x00" + iph + udp   # 310 B


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--iface", required=True)
    ap.add_argument("--router-ip", required=True)
    ap.add_argument("--router-mac", required=True)
    ap.add_argument("--lease", type=int, default=30)
    ap.add_argument("--client", action="append", default=[], help="ip,mac[,periodo_s]")
    ap.add_argument("--seed", type=int, default=0)
    a = ap.parse_args()
    random.seed(a.seed or os.getpid())
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
    s.bind((a.iface, 0))
    now = time.time()
    cl = []
    for c in a.client:
        p = c.split(",")
        per = float(p[2]) if len(p) > 2 else a.lease / 2.0   # renova em T1 = lease/2
        cl.append({"ip": p[0], "mac": p[1], "per": per, "next": now + random.uniform(0, per)})
    if not cl:
        sys.exit("nenhum --client")
    sent = 0
    print("dhcp_router: %d clientes em %s (lease %ds)" % (len(cl), a.iface, a.lease), flush=True)
    while True:
        c = min(cl, key=lambda x: x["next"])
        d = c["next"] - time.time()
        if d > 0:
            time.sleep(d)
        try:
            s.send(ack_frame(a.router_ip, a.router_mac, c["ip"], c["mac"], a.lease))
            sent += 1
        except OSError as e:
            print("dhcp_router: envio falhou (%s)" % e, flush=True)
            time.sleep(1)
        c["next"] += c["per"]
        if c["next"] < time.time():          # atrasou (host suspenso): realinha sem rajada
            c["next"] = time.time() + c["per"]
        if sent % 1000 == 0:
            print("dhcp_router: %d ACKs" % sent, flush=True)


if __name__ == "__main__":
    main()
