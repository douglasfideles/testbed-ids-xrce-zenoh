#!/usr/bin/env python3
# =====================================================================
# Gerador do cronograma de campanha (1 dia por protocolo) — DETERMINÍSTICO.
#
# Repetições calibradas pelo PERFIL DE FLUXO medido no ensaio (2026-10-24):
#   - classes POBRES em fluxo (Recon/MitM/DiscoveryFlood: ~4-6 fluxos/janela, ARP/multicast)
#     -> MUITAS instâncias (acumulam amostra; duração não ajuda).
#   - classes RICAS (Scan/Fuzzing/DoS: 1k-130k fluxos/janela) -> POUCAS instâncias
#     (só p/ diversidade temporal; subamostrar depois no ML).
# Benigno = COMPLEMENTO (todo instante fora de janela de ataque). Não gera linha benign:
# a rotulagem trata o complemento como BENIGN (modelo CICIDS).
#
# Distribuição EVEN por classe (cada classe espalhada pelo dia) + semente fixa => o IoTZoo
# reproduz o MESMO cronograma 1:1. Janelas de ataque só; cada uma = 'duracao_min'.
#
# Uso:
#   python3 gen_campaign_3d.py xrce  "2026-11-03 08:00:00" > campanha-xrce-3d.yaml
#   python3 gen_campaign_3d.py zenoh "2026-11-04 08:00:00" > campanha-zenoh-3d.yaml
# =====================================================================
import sys, os, datetime, yaml, zlib

# ONLY_PROTO=1 => campanha SÓ com os 6 ataques de protocolo do NetSecBed (sem as 8
# clássicas). Decisão do usuário (17/11): reproduzir só os 6 do NetSecBed.
ONLY_PROTO = os.environ.get("ONLY_PROTO") == "1"

SEED = 20261024          # semente fixa (reprodutibilidade p/ o IoTZoo)
SPAN_H = 24              # janela ativa do dia (h)
DUR_MIN = 2             # duração de cada instância de ataque (min)
GUARDA_S = 2            # banda de guarda nas bordas (s) — rotula ATTACK só em
                        # [inicio+g, fim-g]; descarta [±g] das bordas (transição/skew)

# (count_por_dia) por classe — calibrado pelo perfil de fluxo
COUNTS = {
    "host_discovery": 40, "mitm_arp": 40, "discovery_flood": 40,   # POBRES -> muitas
    "rogue_publisher": 40,                                          # pub/sub: 1 fluxo/instância -> muitas
    "port_scan": 6, "fuzzing": 8, "dos_flood_light": 6, "dos_flood_heavy": 6,  # RICAS -> poucas
}

# Ataques de PROTOCOLO do NetSecBed (repo `ataques`), binários C reproduzidos SEM
# alteração (bin/*). SÓ na fase ZENOH nesta rodada (os 7 de XRCE ficam p/ fase 2).
# Alvo = broker:7447 UDP (zenohd passou a escutar UDP p/ receber estes ataques).
# Volume medido no piloto (pkts/5s): proto_fuzzer~1.5k e memory~0.7k (baixo -> mais
# instâncias); fragbomb~44k, keepalive~23k, sequence~62k, timestamp~34k (alto -> poucas).
# Contagens ABSOLUTAS (NÃO escalam com a duração — ver loop em main): assim uma rodada
# curta mantém o mesmo nº de amostras por classe. ~88 instâncias no total.
ZENOH_PROTO_COUNTS = {
    "zp_proto_fuzzer": 20, "zp_memory": 20,
    "zp_fragbomb": 12, "zp_keepalive": 12, "zp_sequence": 12, "zp_timestamp": 12,
}
# Fase 2: os 7 ataques xrce-dds-* do NetSecBed (contagem FIXA, não escala c/ duração).
XRCE_PROTO_COUNTS = {
    "xp_entity_flood": 12, "xp_fragment_abuse": 12, "xp_malformed_inject": 12,
    "xp_session_hijack": 12, "xp_time_desync": 12, "xp_udp_dos": 12,
    "xp_discovery_poison": 12,
}

def proto_fields(proto, tipo):
    """campos específicos por classe, instanciados p/ a superfície do protocolo."""
    broker = "192.168.0.101"
    if proto == "xrce":
        porta, transp, mc = 8888, "udp", ("239.255.0.1", 7400)   # Agent UDP / RTPS SPDP
        n1 = "192.168.0.103"
    else:
        porta, transp, mc = 7447, "tcp", ("224.0.0.224", 7446)   # zenohd TCP / scouting
        n1 = "192.168.0.107"
    base = {
        "host_discovery": {"tipo": "host_discovery", "ferramenta": "nmap",
                            "rede": "192.168.0.0/24", "rotulo": "ATTACK-Recon"},
        "port_scan": {"tipo": "port_scan", "ferramenta": "nmap",
                      "alvo": broker, "rotulo": "ATTACK-Scan"},
        "mitm_arp": {"tipo": "mitm_arp", "ferramenta": "arpspoof",
                     "alvo_par": [n1, broker], "rotulo": "ATTACK-MitM"},
        "fuzzing": {"tipo": "fuzzing", "ferramenta": "socket", "alvo": broker,
                    "porta": porta, "transporte": transp, "rotulo": "ATTACK-Fuzzing"},
        "discovery_flood": {"tipo": "discovery_flood", "ferramenta": "socket",
                            "multicast_addr": mc[0], "multicast_porta": mc[1],
                            "rotulo": "ATTACK-DiscoveryFlood"},
        "dos_flood_light": {"tipo": "dos_flood", "ferramenta": "hping3", "alvo": broker,
                            "porta": porta, "transporte": transp, "taxa_pps": 500,
                            "rotulo": "ATTACK-DoS-Light"},
        "dos_flood_heavy": {"tipo": "dos_flood", "ferramenta": "hping3", "alvo": broker,
                            "porta": porta, "transporte": transp, "taxa_pps": 2000,
                            # 2000 (reduzido de 5000): a 5000 o Wi-Fi do Orange (sprdwl_ng
                            # Unisoc) travava sob a carga de TX. 2000 ainda ~66x o benigno.
                            "rotulo": "ATTACK-DoS-Heavy"},
        "rogue_publisher": ({"tipo": "rogue_publisher", "ferramenta": "xrce-client",
                             "protocolo_alvo": "xrce", "alvo": broker, "porta": 8888,
                             "taxa_pps": 10, "node_forjado": 255, "rotulo": "ATTACK-RoguePublisher"}
                            if proto == "xrce" else
                            {"tipo": "rogue_publisher", "ferramenta": "zenoh-py",
                             "protocolo_alvo": "zenoh", "router": "tcp/%s:7447" % broker,
                             "keyexpr": "testbed/telemetry", "taxa_pps": 10, "node_forjado": 99,
                             "rotulo": "ATTACK-RoguePublisher"}),
    }
    # ataques de protocolo (NetSecBed) — só Zenoh; binário C por argv <ip> <porta> <arg3>
    if proto == "zenoh":
        def zp(binn, arg3, rot):
            return {"tipo": "proto_attack", "ferramenta": "netsecbed", "bin": binn,
                    "alvo": broker, "porta": 7447, "arg3": arg3, "rotulo": rot}
        base.update({
            "zp_proto_fuzzer": zp("proto_fuzzer", 5000000, "ATTACK-Zenoh-ProtoFuzz"),
            "zp_fragbomb":     zp("attack_fragbomb", 4,    "ATTACK-Zenoh-FragBomb"),
            "zp_keepalive":    zp("attack_keepalive", 4,   "ATTACK-Zenoh-Keepalive"),
            "zp_memory":       zp("attack_memory", 4,      "ATTACK-Zenoh-Memory"),
            "zp_sequence":     zp("attack_sequence", 4,    "ATTACK-Zenoh-Sequence"),
            "zp_timestamp":    zp("attack_timestamp", 4,   "ATTACK-Zenoh-Timestamp"),
        })
    # ataques de protocolo XRCE-DDS (Fase 2) — binário C que linka Micro-XRCE-DDS-Client.
    # argv flexível via "args" (o orquestrador usa "args" se presente): os 6 padrão querem
    # <agent_ip> <agent_port> (argc 3); discovery_poison é socket puro e sobe um agente
    # malicioso -> <ip_do_agente_falso> (= o próprio atacante .102), sem porta (default).
    if proto == "xrce":
        agent = broker  # 192.168.0.101
        def xp(binn, rot, args=None):
            return {"tipo": "proto_attack", "ferramenta": "netsecbed", "bin": binn,
                    "alvo": agent, "porta": 8888,
                    "args": args if args is not None else [agent, 8888], "rotulo": rot}
        base.update({
            "xp_entity_flood":     xp("attack_entity_flood",     "ATTACK-XRCE-EntityFlood"),
            "xp_fragment_abuse":   xp("attack_fragment_abuse",   "ATTACK-XRCE-FragmentAbuse"),
            "xp_malformed_inject": xp("attack_malformed_inject", "ATTACK-XRCE-MalformedInject"),
            "xp_session_hijack":   xp("attack_session_hijack",   "ATTACK-XRCE-SessionHijack"),
            "xp_time_desync":      xp("attack_time_desync",      "ATTACK-XRCE-TimeDesync"),
            "xp_udp_dos":          xp("attack_udp_dos",          "ATTACK-XRCE-UdpDos"),
            "xp_discovery_poison": xp("attack_discovery_poison", "ATTACK-XRCE-DiscoveryPoison",
                                      args=["192.168.0.102"]),
        })
    return base[tipo]

def main():
    if len(sys.argv) < 3:
        print("uso: gen_campaign_3d.py <xrce|zenoh> 'AAAA-MM-DD HH:MM:SS'", file=sys.stderr); sys.exit(1)
    proto = sys.argv[1].lower()
    base = datetime.datetime.strptime(sys.argv[2], "%Y-%m-%d %H:%M:%S")
    span_h = float(sys.argv[3]) if len(sys.argv) > 3 else SPAN_H
    scale = span_h / 24.0   # repetições por classe escalam com a duração da fase

    # distribuição EVEN: cada classe nas frações (k+0.5)/count do dia; ordena por fração.
    counts = {} if ONLY_PROTO else dict(COUNTS)
    if proto == "zenoh":
        counts.update(ZENOH_PROTO_COUNTS)   # ataques de protocolo do NetSecBed
    elif proto == "xrce":
        counts.update(XRCE_PROTO_COUNTS)    # Fase 2: os 7 xrce-dds-*
    insts = []
    for cls, cnt0 in counts.items():
        # ataques de protocolo (zp_*) têm contagem FIXA; as clássicas escalam com a duração.
        s = 1.0 if cls.startswith(("zp_", "xp_")) else scale
        cnt = max(1, round(cnt0 * s))
        for k in range(cnt):
            frac = (k + 0.5) / cnt
            # desempate determinístico por classe. ANTES usava hash(cls), que o Python
            # randomiza por processo (PYTHONHASHSEED) -> a ordem mudava a cada execução
            # (D1 e D2 saíram com ordens diferentes). crc32 é estável entre execuções.
            # Os cronogramas que o D1 de fato rodou estão em configs/campanha-*-3d.yaml.
            tie = ((SEED ^ (zlib.crc32(cls.encode()) & 0xffff)) % 997) / 1e6
            insts.append((frac + tie, cls))
    insts.sort()
    n = len(insts)

    span_s = span_h * 3600
    attack_s = n * DUR_MIN * 60
    gap = max(0, (span_s - attack_s) / n)   # benigno médio entre instâncias

    ataques = []; t = base
    for _, cls in insts:
        w = {"inicio": t.strftime("%Y-%m-%d %H:%M:%S"), "duracao_min": DUR_MIN}
        w.update(proto_fields(proto, cls))
        # ordena chaves p/ leitura: tipo, ferramenta, inicio...
        ataques.append({"tipo": w.pop("tipo"), "ferramenta": w.pop("ferramenta"),
                        "inicio": w.pop("inicio"), "duracao_min": w.pop("duracao_min"),
                        **w})
        t += datetime.timedelta(seconds=DUR_MIN * 60 + gap)

    pl = "XRCE-DDS" if proto == "xrce" else "Zenoh"
    other = "192.168.0.107/108/109" if proto == "xrce" else "192.168.0.103/105/106"
    hdr = (
        "# Campanha 3 DIAS (1 dia/protocolo) — GERADO por gen_campaign_3d.py (determinístico).\n"
        "# Janelas de ATAQUE só; BENIGN = complemento (todo instante fora destas janelas).\n"
        "# Repetições calibradas pelo perfil de fluxo (ensaio 2026-10-24):\n"
        "#   POBRES (Recon/MitM/DiscoveryFlood)=40x ; RICAS (Scan=6,Fuzzing=8,DoS-L=6,DoS-H=6).\n"
        "# §1: rodar com SÓ o broker %s ativo; FILTRAR os nós do outro protocolo na captura:\n"
        "#   acrescentar ao BPF do tcpdump: 'and not host %s'\n"
        "# GUARDA de rótulo = %ds: na extração, ATTACK só em [inicio+g, fim-g];\n"
        "#   descartar as bandas [±g] das bordas (transição/skew); BENIGN = fora das bandas.\n"
        "# Semente=%d (o IoTZoo espelha com a MESMA ordem/tempos).\n"
        % (pl, other, GUARDA_S, SEED))
    doc = {"campanha": "%s-3D" % pl, "protocolo": proto, "gateway_ip": "192.168.0.101",
           "atacante_ip": "192.168.0.102", "guarda_s": GUARDA_S,
           "captura": {"interface": "wlan0", "destino": "/mnt/capture/pcaps",
                       "filtro_extra": "and not host %s" % other},
           "ataques": ataques}
    out = hdr + yaml.safe_dump(doc, sort_keys=False, allow_unicode=True, default_flow_style=False)
    sys.stdout.write(out)
    # resumo no stderr
    from collections import Counter
    c = Counter(a["rotulo"] for a in ataques)
    print("RESUMO %s: %d instâncias, ataque=%.1fh, gap benigno médio=%.1f min, fim=%s"
          % (pl, n, attack_s/3600, gap/60, t.strftime("%Y-%m-%d %H:%M")), file=sys.stderr)
    print("  por classe: %s" % dict(c), file=sys.stderr)

if __name__ == "__main__":
    main()
