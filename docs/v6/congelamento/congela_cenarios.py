#!/usr/bin/env python3
"""Congelamento da v6 (PREREG 8.3 passo 7): escreve nos 6 cenários os valores decididos (B2, B3, B4, B5, B7, B8,
B10 item 18) e tira todos os marcadores <Pn>. Guarda cada original como <arquivo>.orig-v6fase2 (se ainda não
existir) e imprime md5 de antes e de depois. Não toca em mais nada.

uso: congela_cenarios.py <dir scenarios/v6> <DF_DOWNLINK do XRCE, ex.: 3400,500,15> [--dry]
"""
import hashlib, re, shutil, sys
from pathlib import Path

D = Path(sys.argv[1]); DF_XRCE = sys.argv[2]; DRY = "--dry" in sys.argv
assert re.fullmatch(r"\d+,\d+,\d+", DF_XRCE), DF_XRCE
md5 = lambda p: hashlib.md5(p.read_bytes()).hexdigest()
RTT = {"xrce": "3.65", "zenoh": "0.95"}
P5B = ('PROTO_EGRESS_RATES=\'{"proto_fuzzer":"3163kbit","attack_memory":"1271kbit","attack_fragbomb":"76300kbit",'
       '"attack_keepalive":"4509kbit","attack_sequence":"3677kbit","attack_timestamp":"2299kbit"}\'')


def sub1(s, pat, rep, flags=re.M):
    s2, n = re.subn(pat, rep, s, flags=flags)
    assert n == 1, (n, pat)
    return s2


for name in ("d2v6-xrce", "d2v6-zenoh", "d3v6-xrce", "d3v6-zenoh", "nsv6-xrce", "nsv6-zenoh"):
    p = D / f"{name}.env"; s = p.read_text(encoding="utf-8"); antes = md5(p)
    proto = "xrce" if name.endswith("xrce") else "zenoh"; classico = not name.startswith("ns")
    # ---- comuns aos seis ----
    s = sub1(s, r"^# Marcadores <Pn>:.*\n(?:# .*\n){3}",
             "# CONGELADO em 11/12/2026 (docs/v6/PREREG.md, Fase 3): os marcadores de piloto foram trocados por\n"
             "# \"Pn congelado 11/12\" com a decisão do portão (B1-B13). A partir daqui nenhum parâmetro muda; qualquer\n"
             "# mudança vira v6.1, rotulada como pós-hoc.\n"
             "# Não ponha comentário na mesma linha de um valor: o manifest_v6.py lê a linha inteira como valor.\n")
    s = sub1(s, r"^# <P1> WIFI_RTT_MS = .*\nWIFI_RTT_MS=0\.33$",
             "# P1 congelado 11/12 (B2): WIFI_RTT_MS por protocolo, 0.95 no Zenoh e 3.65 no XRCE; os desvios do Scan e do\n"
             "# Rogue são os limites L1-L3 do PREREG\nWIFI_RTT_MS=" + RTT[proto])
    s = sub1(s, r"^# <P3> buffer netlink", "# P3 congelado 11/12: buffer netlink")
    s = sub1(s, r"^ACCEPT_SILENCE=1$",
             "ACCEPT_SILENCE=1\n# B10 item 18 (11/12): a volta conjunta só conta com pelo menos 3 silêncios\nSIL_VOLTA_MIN_N=3")
    if classico:
        s = sub1(s, r"^# <P6> o piloto do broker cabeado.*$",
                 "# P6 congelado 11/12 (B4): o broker fica no cabo; P6 e P7 em docs/v6/pilotos/")
        s = sub1(s, r"^BROKER_WIRED=1$",
                 "BROKER_WIRED=1\n# B7 (11/12): portas TCP 22 e 8080 abertas no broker, como no Pi do D1 (listener \"hold\", P7)\n"
                 "BROKER_LISTEN_TCP=1")
        s = sub1(s, r"^SCAN_MIN_RATE=2350,2900$",
                 "# B5 (11/12): ritmo fixo do nmap (taxa_min = taxa_max), <xrce>,<zenoh>\n"
                 "SCAN_MIN_RATE=2710,2790\nSCAN_MAX_RATE=2710,2790")
        if proto == "xrce":
            s = sub1(s, r"^DF_DOWNLINK=2700,500,15$",
                     "# B4 (a) (11/12): recalibrado para o broker no cabo (P7, Vultr e OVH); era 2700,500,15\n"
                     "DF_DOWNLINK=" + DF_XRCE)
            s = sub1(s, r"^# <P3> DoS-Heavy XRCE in-band \(vazio\) se passar.*\n# inundação.*\n#   FLOOD_ROTULOS=.*\n#   SPLICE_SPECS=.*\n",
                     "# P3 congelado 11/12: DoS-Heavy XRCE in-band (sem passagem de inundação), no D2 e no D3\n")
        else:
            s = sub1(s, r"^# <P2> modelo de atraso das janelas de DoS.*\n(?:#.*\n?)+\Z",
                     "# P2 congelado 11/12 (B3): opção C pura, só o meio. Sem jitter, sem curva de atraso e sem passagem de\n"
                     "# inundação no DoS; os desvios de forma são os limites L4-L6 do PREREG.\n")
    else:
        s = sub1(s, r"^# ---- topologia: broker como estação Wi-Fi.*\n# foi tomada.*$",
                 "# ---- topologia (B8, 11/12): broker cabeado ao AP também no NetSecBed, como o Pi do run6 ----\nBROKER_WIRED=1")
        s = s.replace("salvo os <P5>)", "salvo o P5)").replace("salvo os <P*>)", "salvo os pilotos)")
        if proto == "xrce":
            s = sub1(s, r"^# <P5> teto de egress por classe.*$",
                     "# P5 congelado 11/12 (B8): teto de egress da v5 mantido; o UdpDos reprova em todas as variantes (limite L8).")
            s = sub1(s, r"^# <P5> atraso da passagem de inundação.*\n# ferramenta.*\n# Candidatos.*\nFLOOD_RTT_MS=0\.33$",
                     "# P5 congelado 11/12: atraso da passagem de inundação. Das três variantes pilotadas (0.33, 0.95, 2.0), a de\n"
                     "# 0.95 foi a mais próxima do físico (fluxos 0,85x; 12,2 tentativas por socket contra 9,99); nenhuma passa (L8).\n"
                     "FLOOD_RTT_MS=0.95")
        else:
            s = sub1(s, r"^# <P4> o run6 Zenoh não anunciava.*\nBROKER_IP2_OCT=$",
                     "# P4 congelado 11/12 (B8): 2º IPv4 .110 no broker, como no D2 e no D3 (evidência indireta no Zenoh)\n"
                     "BROKER_IP2_OCT=110")
            s = sub1(s, r"^# <P5> teto de egress por classe.*\n# \(bytes.*\n# FragBomb.*\nPROTO_EGRESS_RATES=.*$",
                     "# P5 congelado 11/12 (B8): taxas da 2ª volta do P5 (pilotos/ferramentas/nsv6-zenoh-p5b.env), as que passam\n"
                     "# no total de pacotes por janela; FragBomb, Keepalive e Sequence passam por compensação (L11); Memory não\n"
                     "# chega (L10).\n" + P5B)
            s = sub1(s, r"^# <P1> atraso da passagem de inundação.*\nFLOOD_RTT_MS=0\.33$",
                     "# P1 congelado 11/12: atraso da passagem de inundação = WIFI_RTT_MS do Zenoh (0.95), o valor dos pilotos do P5\n"
                     "FLOOD_RTT_MS=0.95")
    assert not re.search(r"<P[0-9*]", s), (name, re.findall(r".*<P[0-9*].*", s))
    if DRY:
        print(f"--- {name}: OK (dry)"); continue
    bak = p.with_name(p.name + ".orig-v6fase2")
    if not bak.exists():
        shutil.copy2(p, bak)
    p.write_text(s, encoding="utf-8", newline="\n")
    print(f"{name}.env  antes {antes}  depois {md5(p)}")
