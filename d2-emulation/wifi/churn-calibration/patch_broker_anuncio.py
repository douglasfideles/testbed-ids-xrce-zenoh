#!/usr/bin/env python3
"""Anúncio RTPS do Agent igual ao do D1 (592 B de conteúdo): além do 2º IPv4 (BROKER_IP2_OCT), o broker do D1
anuncia o machine-id (parâmetro 0x8003, +44 B; e fastdds.physical_data.host passa a ser o machine-id, +8 B) e tem
PID de 4 dígitos em fastdds.physical_data.process (+4 B). No contêiner /etc/machine-id vem vazio e o Agent sobe com
PID de 2 dígitos. Variáveis novas: BROKER_MACHINE_ID (32 hex) e BROKER_MIN_PID. Idempotente.
uso: patch_broker_anuncio.py <topo_wifi.py>"""
import sys
p = sys.argv[1]; s = open(p, encoding="utf-8").read()
if "BROKER_MACHINE_ID" in s:
    print("já aplicado"); sys.exit(0)
a = 'PILOT_MIN = env("PILOT_MIN", "0.5")\n'
assert s.count(a) == 1
s = s.replace(a, a + '''# Anúncio RTPS do Agent como no D1 (ver patch_broker_anuncio.py): machine-id e PID mínimo do Agent. Vazio/0 = como antes.
BROKER_MACHINE_ID = env("BROKER_MACHINE_ID", "")
BROKER_MIN_PID = int(env("BROKER_MIN_PID", "0"))
''')
a = '''        broker.cmd("MicroXRCEAgent udp4 -p 8888 >/var/log/agent.log 2>&1 &")'''
assert s.count(a) == 1
s = s.replace(a, '''        if BROKER_MACHINE_ID:
            broker.cmd("echo %s > /etc/machine-id" % BROKER_MACHINE_ID)
        if BROKER_MIN_PID:
            broker.cmd("while [ $(sh -c 'echo $$') -lt %d ]; do :; done" % BROKER_MIN_PID)
        if BROKER_MACHINE_ID or BROKER_MIN_PID:
            log("*** broker: machine-id=%s, próximo PID >= %s" % (broker.cmd("cat /etc/machine-id").strip() or "(vazio)",
                                                                  broker.cmd("sh -c 'echo $$'").strip()))
''' + a)
open(p, "w", encoding="utf-8", newline="\n").write(s)
print("aplicado em", p)
