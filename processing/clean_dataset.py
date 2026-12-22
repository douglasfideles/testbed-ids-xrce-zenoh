#!/usr/bin/env python3
# =====================================================================
# Dataset rotulado (label_flows.py) -> dataset LIMPO: só tráfego do protocolo.
#
# Pedido do orientador (áudio de 04/11): "na hora de extrair os dados, a primeira
# coisa é o filtro pelos protocolos. Só vai para o dataset mensagem DDS e mensagem
# Zenoh." É o critério dos datasets de protocolo IoT (ex.: MQTTset, Vaccari et al.
# 2020, filtrado só para MQTT): o tráfego de infraestrutura da rede (DHCP, DNS, mDNS,
# LLMNR, SSDP, NetBIOS, NTP, IGMP, ICMP/ICMPv6, IPv6 link-local, broadcast) e o que
# não fala o protocolo saem do dataset.
#
# Fica no dataset (o fluxo nfstream é um 5-tuple, então filtrar fluxo por porta e
# endereço = filtrar pacote antes da extração). Vale o transporte que o serviço usa
# de fato no testbed:
#   XRCE-DDS: UDP com porta 8888 (cliente <-> Agent) e o que vai para o multicast de
#             descoberta DDS/RTPS 239.255.0.1 (SPDP do Agent e alvo do DiscoveryFlood).
#   Zenoh   : TCP com porta 7447 (sessão), UDP 7446 e o multicast 224.0.0.224
#             (scouting e alvo do DiscoveryFlood).
#   Nos dois: RESPOSTA à descoberta. Ela sai de porta efêmera (ex.: o zenohd responde ao
#   scout com Hello de broker:41334 -> atacante:<porta do flood>). Fluxo UDP cujo DESTINO
#   é um socket (IP, porta) que enviou ao multicast de descoberta também é do protocolo.
#   Esses fluxos ficam pendentes durante a leitura e são decididos no fim.
# Ficam todos os ataques ao protocolo: DoS, Fuzzing, RoguePublisher, DiscoveryFlood e as
# sondas de scan na porta/transporte do serviço. Saem o Recon/MitM (são ARP, L2), as
# sondas de scan em outras portas e o ruído que esses ataques geram (ICMP). O relatório
# conta tudo.
#
# Limpeza de linhas e colunas (padrão de pré-processamento de IDS):
#   - linha com campo numérico inválido (NaN/Inf/vazio) sai (esperado: 0);
#   - colunas de metadado HTTP/TLS do nDPI e vlan/tunnel saem (vazias ou constantes nestes
#     protocolos); o relatório confirma que estavam vazias;
#   - NÃO deduplica nem tira IP/porta/tempo: o dataset é a base da comparação
#     D1 x D2 x D3 (volume e linha do tempo) e do zoom por nó. Tirar identificadores e
#     duplicatas é passo do treino de ML (ver datasets-limpos/README.md); o relatório
#     informa quantas duplicatas de features há por classe;
#   - coluna Scenario (D1/D2/D3) para juntar datasets.
#
# --modo sem-ruido (variante "só sem lixo de rede", datasets-sem-ruido/): fica também
# TODO fluxo rotulado como ataque, mesmo fora do protocolo (Scan em outras portas, ICMP
# do MitM/Fuzzing/Scan). Sai só o fluxo Benign fora do protocolo (DHCP, NTP, DNS, SSDP,
# LLMNR, IGMP, ICMPv6, ping do watchdog). O rótulo de ataque já só pega fluxo que envolve
# o atacante, menos a infra do próprio atacante (label_flows.py), então nada de infra
# entra como ataque. O relatório detalha os ataques fora do protocolo por transporte,
# par de IPs e porta UDP de destino.
#
# Uso: clean_dataset.py --in rotulado.csv --out limpo.csv --scenario D1 [--report r.json]
#                       [--modo protocolo|sem-ruido]
# =====================================================================
import argparse, collections, csv, hashlib, json, re, time

DROP_COLS = ["vlan_id", "tunnel_id", "requested_server_name", "client_fingerprint",
             "server_fingerprint", "user_agent", "content_type"]
# identificadores e tempos: fora da chave de duplicata (são únicos por construção)
ID_COLS = {"id", "expiration_id", "src_ip", "src_mac", "src_oui", "src_port", "dst_ip",
           "dst_mac", "dst_oui", "dst_port", "bidirectional_first_seen_ms",
           "bidirectional_last_seen_ms", "src2dst_first_seen_ms", "src2dst_last_seen_ms",
           "dst2src_first_seen_ms", "dst2src_last_seen_ms", "Protocol", "Attack_Type",
           "Label", "Scenario"}
TEXT_COLS = {"src_ip", "src_mac", "src_oui", "dst_ip", "dst_mac", "dst_oui",
             "application_name", "application_category_name", "requested_server_name",
             "client_fingerprint", "server_fingerprint", "user_agent", "content_type",
             "Protocol", "Attack_Type", "Label"}
BAD_NUM = re.compile(r"[^0-9.,eE+\-]")   # nan/inf/texto num campo numérico

DISCOVERY = {"XRCE-DDS": "239.255.0.1", "Zenoh": "224.0.0.224"}
# porta -> serviço de infraestrutura (qualquer lado do fluxo)
NOISE_PORTS = {
    "67": "DHCP", "68": "DHCP", "546": "DHCPv6", "547": "DHCPv6", "53": "DNS",
    "5353": "mDNS", "5355": "LLMNR", "137": "NetBIOS", "138": "NetBIOS", "139": "NetBIOS",
    "1900": "SSDP", "3702": "WS-Discovery", "123": "NTP", "22": "SSH",
}
REPLY = "resposta à descoberta"
L4_NAME = {"1": "ICMP", "2": "IGMP", "6": "TCP", "17": "UDP", "58": "ICMPv6"}


def proto_rule(proto, l4, sp, dp, dip):
    """Regra que põe o fluxo no dataset do protocolo, ou None."""
    if dip == DISCOVERY.get(proto):
        return "descoberta (multicast)"
    if proto == "XRCE-DDS":
        if l4 == "17" and "8888" in (sp, dp):
            return "XRCE (UDP 8888)"
        # DiscoveryPoison (NetSecBed xrce-dds-discovery-poison): discovery RTPS em UDP 7400
        # e agente rogue em 6666 = superfície REAL do ataque no físico (run6-xrce-dp). Só
        # UNICAST; o broadcast/multicast de descoberta (dst .255/224/239) segue ruído benigno
        # (no D2 os 31k fluxos 7400 são todos broadcast -> esta regra é inócua lá).
        if l4 == "17" and ("7400" in (sp, dp) or "6666" in (sp, dp)):
            if not (dip == "255.255.255.255" or dip.endswith(".255")
                    or dip.startswith(("224.", "239."))):
                return "XRCE proto discovery (UDP 7400/6666)"
        return None
    if proto == "Zenoh":
        if l4 == "6" and "7447" in (sp, dp):
            return "Zenoh (TCP 7447)"
        if l4 == "17" and "7446" in (sp, dp):
            return "scouting (UDP 7446)"
        # Ataques de protocolo do NetSecBed (zenoh-pico-*): datagramas UDP 7447. O zenohd
        # do run6 passou a escutar TCP+UDP 7447 (services/zenohd.service), então UDP 7447 é
        # superfície REAL do serviço, como o TCP 7447.
        # NÃO é inócua para os datasets com zenohd só-TCP (corrigido em 10/12/2026; o texto
        # antigo dizia o contrário): o nmap do Scan sonda UDP 7447 mesmo sem serviço
        # escutando, e esta regra mantém essas sondas como Scan. A regra entrou em 19/11;
        # o datasets-limpos/D1 é de 17/11 e perdeu as 276 sondas UDP 7447 do Scan Zenoh
        # (551 fluxos de Scan; relimpo daria ~827), enquanto D1-r2, D2-wifi e D3-wifi,
        # limpos depois, ficaram com elas (275 / 257 / 382). Ver docs/problemas-v5/
        # RELATORIO.md §5 e docs/v6/PLANO-V6.md §3.5 (relimpeza do D1 Zenoh = D1-v6).
        # A lógica da regra não mudou.
        if l4 == "17" and "7447" in (sp, dp):
            return "Zenoh proto (UDP 7447)"
        return None
    raise SystemExit("Protocol desconhecido: %s" % proto)


def noise_reason(l4, ipv, sp, dp, dip, attack):
    """Por que um fluxo que NÃO é do protocolo saiu (só para o relatório)."""
    if attack and l4 in ("6", "17"):
        return "ataque fora do protocolo (sondas TCP/UDP em outras portas)"
    if l4 == "2":
        return "IGMP"
    if l4 == "58":
        return "ICMPv6"
    if l4 == "1":
        return "ICMP"
    if l4 in ("6", "17"):
        for p in (dp, sp):
            if p in NOISE_PORTS:
                return NOISE_PORTS[p]
    if ipv == "6":
        return "IPv6 (outro)"
    if dip == "255.255.255.255" or dip.endswith(".255"):
        return "broadcast (outro)"
    if dip.startswith(("224.", "239.")):
        return "multicast (outro)"
    return "outro"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--in", dest="inp", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--scenario", required=True, help="D1 | D2 | D3")
    ap.add_argument("--report", help="JSON com as contagens (default: <out>.report.json)")
    ap.add_argument("--modo", choices=("protocolo", "sem-ruido"), default="protocolo",
                    help="protocolo = só o protocolo (datasets-limpos); sem-ruido = protocolo "
                         "+ todo fluxo de ataque (datasets-sem-ruido)")
    a = ap.parse_args()
    sem_ruido = a.modo == "sem-ruido"
    rep_path = a.report or a.out.rsplit(".csv", 1)[0] + ".report.json"

    t0 = time.time()
    rd = csv.reader(open(a.inp, newline=""))
    hdr = next(rd)
    c = {n: i for i, n in enumerate(hdr)}
    keep_idx = [i for i, n in enumerate(hdr) if n not in DROP_COLS]
    out_hdr = [hdr[i] for i in keep_idx] + ["Scenario"]
    num_idx = [i for i in keep_idx if hdr[i] not in TEXT_COLS]
    dup_idx = [i for i in keep_idx if hdr[i] not in ID_COLS]
    drop_idx = [c[n] for n in DROP_COLS if n in c]
    L4, IPV, SP, DP, SIP, DIP, PR, AT, LB = (c[k] for k in (
        "protocol", "ip_version", "src_port", "dst_port", "src_ip", "dst_ip",
        "Protocol", "Attack_Type", "Label"))

    n_in = 0
    before = collections.Counter()               # Attack_Type na entrada
    kept = collections.Counter()                 # Attack_Type no limpo
    by_rule = collections.defaultdict(collections.Counter)    # regra -> Attack_Type
    removed = collections.defaultdict(collections.Counter)    # motivo -> Attack_Type
    invalid = collections.Counter()
    nonempty_drop = collections.Counter()        # coluna removida com valor != vazio/0
    seen = set(); dups = collections.Counter()
    protos = collections.Counter()
    dsocks = set()                               # (ip, porta) que enviaram à descoberta
    pending = []                                 # UDP fora das regras: talvez resposta
    fora_pares = collections.Counter()           # sem-ruido: ataque fora do protocolo,
    fora_udp = collections.Counter()             #   por par de IPs e por porta UDP

    with open(a.out, "w", newline="") as fo:
        w = csv.writer(fo, lineterminator="\n")
        w.writerow(out_hdr)

        def emit(r, rule):
            at = r[AT]
            vals = [r[i] for i in num_idx]
            if "" in vals or BAD_NUM.search(",".join(vals)):
                invalid[at] += 1; return
            for i in drop_idx:
                if r[i] not in ("", "0"):
                    nonempty_drop[hdr[i]] += 1
            h = int.from_bytes(hashlib.blake2b("\x1f".join(r[i] for i in dup_idx).encode(),
                                               digest_size=8).digest(), "little")
            if h in seen:
                dups[at] += 1
            else:
                seen.add(h)
            kept[at] += 1; by_rule[rule][at] += 1
            w.writerow([r[i] for i in keep_idx] + [a.scenario])

        for r in rd:
            n_in += 1
            before[r[AT]] += 1
            proto = r[PR]; protos[proto] += 1
            l4, sp, dp, dip = r[L4], r[SP], r[DP], r[DIP]
            rule = proto_rule(proto, l4, sp, dp, dip)
            if rule == "descoberta (multicast)" and l4 == "17":
                dsocks.add((r[SIP], sp))
            if rule is None and sem_ruido and r[LB] == "Attack":
                ln = L4_NAME.get(l4, l4)
                rule = "ataque fora do protocolo (%s)" % ln
                fora_pares["%s %s %s->%s" % (r[AT], ln, r[SIP], dip)] += 1
                if l4 == "17":
                    fora_udp["%s dport %s" % (r[AT], dp)] += 1
            if rule is not None:
                emit(r, rule)
            elif l4 == "17":
                pending.append(r)                # decide no fim (resposta à descoberta?)
            else:
                removed[noise_reason(l4, r[IPV], sp, dp, dip, r[LB] == "Attack")][r[AT]] += 1

        for r in pending:                        # anexados ao fim do arquivo
            if (r[DIP], r[DP]) in dsocks:
                emit(r, REPLY)
            else:
                removed[noise_reason(r[L4], r[IPV], r[SP], r[DP], r[DIP],
                                     r[LB] == "Attack")][r[AT]] += 1

    n_out = sum(kept.values())
    rep = {
        "entrada": a.inp, "saida": a.out, "cenario": a.scenario, "modo": a.modo,
        "protocolo": dict(protos), "fluxos_entrada": n_in, "fluxos_limpo": n_out,
        "classes_entrada": dict(before), "classes_limpo": dict(kept),
        "mantidos_por_regra": {k: dict(v) for k, v in by_rule.items()},
        "sockets_de_descoberta": len(dsocks),
        "removidos_por_motivo": {k: dict(v) for k, v in sorted(removed.items(),
                                 key=lambda x: -sum(x[1].values()))},
        "linhas_invalidas_NaN_Inf": dict(invalid),
        "colunas_removidas": [hdr[i] for i in drop_idx],
        "colunas_removidas_com_valor": dict(nonempty_drop),
        "duplicatas_de_features_no_limpo": dict(dups),
        "segundos": round(time.time() - t0, 1),
    }
    if sem_ruido:
        rep["ataque_fora_do_protocolo_pares_top30"] = dict(fora_pares.most_common(30))
        rep["ataque_fora_do_protocolo_pares_distintos"] = len(fora_pares)
        rep["ataque_fora_do_protocolo_udp_dport_top30"] = dict(fora_udp.most_common(30))
    json.dump(rep, open(rep_path, "w"), indent=1, ensure_ascii=False)
    print("%s %s: %d -> %d fluxos (%.1f%%) em %.0fs | limpo: %s" % (
        a.scenario, ",".join(protos), n_in, n_out, 100.0 * n_out / max(n_in, 1),
        time.time() - t0, dict(kept)))


if __name__ == "__main__":
    main()
