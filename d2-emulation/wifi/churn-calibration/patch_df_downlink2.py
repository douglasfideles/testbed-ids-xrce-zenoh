#!/usr/bin/env python3
"""Correção do DF_DOWNLINK em topo_wifi.py: filtro por MAC de destino (o AP reencaminha os quadros dentro da BSS
com skb->protocol = 802.3 e o cabeçalho de rede apontando para o Ethernet; 'protocol ip ... match ip dst' não casa).
Idempotente. uso: patch_df_downlink2.py <topo_wifi.py>"""
import sys
p = sys.argv[1]; s = open(p, encoding="utf-8").read()
if "protocol all prio 1 u32" in s:
    print("já aplicado"); sys.exit(0)
a = '''        cmds += ["tc filter add dev %s parent 1: protocol ip prio 1 u32 match ip dst %s/32 flowid 1:4" % (apif, ip) for ip in ips]'''
b = '''        # Quadro reencaminhado pelo AP (mac80211, ieee80211_deliver_skb): protocol 802.3 e offset 0 = MAC de destino.
        for mac in macs:
            h = mac.replace(":", "")
            cmds.append("tc filter add dev %s parent 1: protocol all prio 1 u32 match u32 0x%s 0xffffffff at 0 "
                        "match u16 0x%s 0xffff at 4 flowid 1:4" % (apif, h[:8], h[8:]))'''
assert s.count(a) == 1; s = s.replace(a, b)
a = "def df_downlink(orc_log, ips):"; assert s.count(a) == 1; s = s.replace(a, "def df_downlink(orc_log, macs):")
a = '''                                  args=(orc_log, ["%s.%d" % (IPB, o) for o in OCTS]))'''
b = '''                                  args=(orc_log, [M("02:%02x" % i) for i in range(1, len(OCTS) + 1)]))'''
assert s.count(a) == 1; s = s.replace(a, b)
a = "Aqui: netem na saída do AP só para pacotes IP destinados aos nós"
assert s.count(a) == 1; s = s.replace(a, "Aqui: netem na saída do AP só para quadros com MAC de destino dos nós")
open(p, "w", encoding="utf-8", newline="\n").write(s)
print("aplicado em", p)
