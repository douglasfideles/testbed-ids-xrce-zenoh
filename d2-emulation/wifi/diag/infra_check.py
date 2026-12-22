#!/usr/bin/env python3
"""Infraestrutura da captura, lado a lado com o físico — DHCP, gateway, ARP, multicast, padding.

Por que existe: o emulado reproduz o DHCP do roteador, o gateway .1, o ARP e o multicast de
descoberta, e grava isso em log por fatia — mas nada disso era CONFERIDO no aceite. Este script
mede a infraestrutura direto do pcap e imprime os números; rodado também num pcap do D1, dá a
referência física para comparar.

uso:  infra_check.py <nome> <pcap1,pcap2,...> [--ref ref.json] [--json saida.json]
env:  BRK=101 (último octeto do broker)  RT=1 (roteador/AP)  ATK=102 (atacante)

Depende de dpkt (mesma dependência do silence2.py, mesmo contêiner).
"""
import sys, os, json, socket, argparse
from collections import Counter, defaultdict
import dpkt

MULTI_PORTS = {7446: "zenoh-scouting", 7447: "zenoh-dado", 7400: "rtps-spdp", 7401: "rtps-spdp",
               7410: "rtps-user", 7411: "rtps-user", 5353: "mdns", 1900: "ssdp", 67: "dhcp"}


def nome_porta(p):
    if p in MULTI_PORTS:
        return MULTI_PORTS[p]
    if 7400 <= p <= 7500:
        return "rtps-outro"
    return str(p)


def mede(paths, brk, rt, atk):
    d = dict(pacotes=0, t0=None, t1=None, bytes=0)
    dhcp_ack = []            # (ts, cliente, tamanho_quadro, dst_mac_broadcast)
    dhcp_cli = 0             # 68 -> 67 (REQUEST do cliente; no D1 a captura não vê)
    arp = Counter(); arp_who_gw = 0; arp_src = Counter()
    ipv6 = Counter()
    multi = Counter(); multi_bytes = defaultdict(list); multi_src = defaultdict(Counter)
    gw_fora_dhcp = Counter()
    quadros_60 = 0
    tam = Counter()
    anuncio_broker = []      # tamanhos de quadro broker -> multicast

    for pth in paths:
        f = open(pth, "rb")
        try:
            rd = dpkt.pcap.Reader(f)
        except ValueError:
            f.seek(0); rd = dpkt.pcapng.Reader(f)
        lt = rd.datalink()
        for ts, buf in rd:
            d["pacotes"] += 1; d["bytes"] += len(buf)
            if d["t0"] is None:
                d["t0"] = ts
            d["t1"] = ts
            n = len(buf)
            tam[n] += 1
            if n == 60:
                quadros_60 += 1
            if lt != 1:
                continue
            try:
                e = dpkt.ethernet.Ethernet(buf)
            except Exception:
                continue
            bcast = e.dst == b"\xff" * 6
            if isinstance(e.data, dpkt.arp.ARP):
                a = e.data
                arp["req" if a.op == 1 else ("rep" if a.op == 2 else str(a.op))] += 1
                arp_src[socket.inet_ntoa(a.spa)] += 1
                if a.op == 1 and socket.inet_ntoa(a.tpa).endswith("." + rt):
                    arp_who_gw += 1
                continue
            if isinstance(e.data, dpkt.ip6.IP6):
                ipv6[e.data.nxt] += 1
                continue
            if not isinstance(e.data, dpkt.ip.IP):
                continue
            ip = e.data
            src = socket.inet_ntoa(ip.src); dst = socket.inet_ntoa(ip.dst)
            prim = int(dst.split(".")[0])
            eh_multi = 224 <= prim <= 239
            if isinstance(ip.data, dpkt.udp.UDP):
                u = ip.data
                if u.sport == 67 and u.dport == 68:
                    dhcp_ack.append((ts, dst, n, bcast))
                elif u.sport == 68 and u.dport == 67:
                    dhcp_cli += 1
                if eh_multi:
                    k = (dst, nome_porta(u.dport))
                    multi[k] += 1; multi_bytes[k].append(n); multi_src[k][src] += 1
                    if src.endswith("." + brk):
                        anuncio_broker.append(n)
            elif eh_multi:
                multi[(dst, "nao-udp")] += 1
            # tráfego com o gateway que não é DHCP: o AP do D1 é passivo.
            # Atenção: endereço de multicast também pode acabar em ".1" (239.255.0.1) — fora.
            if (not eh_multi and 224 > int(src.split(".")[0])
                    and (src.endswith("." + rt) or dst.endswith("." + rt)) and not (
                        isinstance(ip.data, dpkt.udp.UDP) and 67 in (ip.data.sport, ip.data.dport))):
                proto = {1: "icmp", 6: "tcp", 17: "udp"}.get(ip.p, str(ip.p))
                gw_fora_dhcp[proto] += 1

    horas = max((d["t1"] - d["t0"]) / 3600, 1e-9) if d["t0"] else 0.0

    # DHCP por cliente: quantos ACKs e qual o intervalo típico
    por_cli = defaultdict(list)
    for ts, cli, _n, _b in dhcp_ack:
        por_cli[cli].append(ts)
    inter = []
    for cli, tss in por_cli.items():
        tss.sort()
        inter += [round(b - a, 2) for a, b in zip(tss, tss[1:])]
    inter.sort()
    med_inter = inter[len(inter) // 2] if inter else None
    tam_ack = Counter(n for _t, _c, n, _b in dhcp_ack)
    bcast_ack = sum(1 for _t, _c, _n, b in dhcp_ack if b)

    anuncio_broker.sort()
    return dict(
        nome=None, pcaps=len(paths), pacotes=d["pacotes"], horas=round(horas, 3),
        pacotes_por_hora=round(d["pacotes"] / horas, 1) if horas else None,
        dhcp=dict(acks=len(dhcp_ack), clientes=len(por_cli),
                  acks_por_cliente_hora=round(len(dhcp_ack) / max(len(por_cli), 1) / horas, 1) if horas else None,
                  tamanhos=dict(tam_ack.most_common(4)),
                  broadcast_pct=round(100 * bcast_ack / max(len(dhcp_ack), 1), 1),
                  intervalo_mediano_s=med_inter,
                  requests_do_cliente=dhcp_cli),
        arp=dict(total=sum(arp.values()), por_op=dict(arp), who_has_gateway=arp_who_gw,
                 por_hora=round(sum(arp.values()) / horas, 1) if horas else None,
                 top_origens=dict(arp_src.most_common(5))),
        ipv6=dict(total=sum(ipv6.values()), por_proximo=dict(ipv6)),
        multicast={f"{k[0]}:{k[1]}": dict(n=v, por_hora=round(v / horas, 1) if horas else None,
                                          tam_mediano=sorted(multi_bytes[k])[len(multi_bytes[k]) // 2]
                                          if multi_bytes.get(k) else None,
                                          remetentes=len(multi_src[k]),
                                          top=dict(multi_src[k].most_common(4)))
                   for k, v in multi.most_common(12)},
        anuncio_do_broker=dict(n=len(anuncio_broker),
                               tam_mediano=anuncio_broker[len(anuncio_broker) // 2] if anuncio_broker else None,
                               por_hora=round(len(anuncio_broker) / horas, 1) if horas else None),
        gateway_fora_do_dhcp=dict(gw_fora_dhcp),
        quadros_60B=dict(n=quadros_60, pct=round(100 * quadros_60 / max(d["pacotes"], 1), 2)),
        tamanhos_top=dict(tam.most_common(8)),
    )


def razao(a, b):
    if a in (None, 0) or b in (None, 0):
        return None
    return round(a / b, 3)


def imprime(m, ref, nome):
    print(f"\n=== infraestrutura: {nome} — {m['pacotes']} pacotes, {m['horas']} h "
          f"({m['pacotes_por_hora']}/h)")
    if ref:
        print(f"    referência: {ref.get('nome')} — {ref['pacotes']} pacotes, {ref['horas']} h "
              f"({ref['pacotes_por_hora']}/h)")

    def linha(rot, val, rval=None, raz=True):
        if ref is None:
            print(f"  {rot:<34} {val}")
        else:
            r = f"  ×{razao(val, rval)}" if (raz and isinstance(val, (int, float))
                                             and isinstance(rval, (int, float))) else ""
            print(f"  {rot:<34} {str(val):<22} físico: {str(rval):<18}{r}")

    rf = (ref or {}).get("dhcp", {})
    dh = m["dhcp"]
    print("-- DHCP (o roteador .1 renovando o lease; no D1 só o ACK em broadcast aparece)")
    linha("ACKs", dh["acks"], rf.get("acks"))
    linha("clientes", dh["clientes"], rf.get("clientes"))
    linha("ACKs por cliente por hora", dh["acks_por_cliente_hora"], rf.get("acks_por_cliente_hora"))
    linha("tamanho do quadro", dh["tamanhos"], rf.get("tamanhos"), raz=False)
    linha("em broadcast (%)", dh["broadcast_pct"], rf.get("broadcast_pct"), raz=False)
    linha("intervalo mediano (s)", dh["intervalo_mediano_s"], rf.get("intervalo_mediano_s"))
    linha("REQUEST do cliente (D1: 0)", dh["requests_do_cliente"], rf.get("requests_do_cliente"), raz=False)

    ra = (ref or {}).get("arp", {})
    print("-- ARP")
    linha("total por hora", m["arp"]["por_hora"], ra.get("por_hora"))
    linha("who-has do gateway", m["arp"]["who_has_gateway"], ra.get("who_has_gateway"))
    linha("por opcode", m["arp"]["por_op"], ra.get("por_op"), raz=False)

    print("-- IPv6 (no D1 vazava do PC; no emulado deve ser ~0)")
    linha("pacotes", m["ipv6"]["total"], (ref or {}).get("ipv6", {}).get("total"))

    print("-- multicast (descoberta)")
    for k, v in m["multicast"].items():
        rv = (ref or {}).get("multicast", {}).get(k, {})
        linha(k, f"{v['por_hora']}/h tam {v['tam_mediano']}",
              f"{rv.get('por_hora')}/h tam {rv.get('tam_mediano')}" if rv else None, raz=False)

    ab = (ref or {}).get("anuncio_do_broker", {})
    print("-- anúncio do broker para multicast")
    linha("por hora", m["anuncio_do_broker"]["por_hora"], ab.get("por_hora"))
    linha("tamanho mediano", m["anuncio_do_broker"]["tam_mediano"], ab.get("tam_mediano"))

    print("-- gateway fora do DHCP (o AP do D1 é passivo: deve ser ~0)")
    linha("por protocolo", m["gateway_fora_do_dhcp"],
          (ref or {}).get("gateway_fora_do_dhcp"), raz=False)

    q6 = (ref or {}).get("quadros_60B", {})
    print("-- padding (quadro de 60 B, artefato conhecido e ainda aberto)")
    linha("quadros de 60 B (%)", m["quadros_60B"]["pct"], q6.get("pct"))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("nome")
    ap.add_argument("pcaps")
    ap.add_argument("--ref", default=None, help="JSON desta mesma medição num pcap do D1")
    ap.add_argument("--json", default=None, help="onde gravar a medição")
    a = ap.parse_args()

    brk = os.environ.get("BRK", "101"); rt = os.environ.get("RT", "1")
    atk = os.environ.get("ATK", "102")
    m = mede(a.pcaps.split(","), brk, rt, atk)
    m["nome"] = a.nome
    ref = json.load(open(a.ref)) if a.ref else None
    imprime(m, ref, a.nome)
    if a.json:
        json.dump(m, open(a.json, "w"), indent=1, ensure_ascii=False)
        print(f"\n[infra_check] medição em {a.json}")


if __name__ == "__main__":
    main()
