#!/usr/bin/env python3
"""Aplica em topo_wifi.py o atraso de descida AP->nós nas janelas de discovery_flood (DF_DOWNLINK).
Idempotente. uso: patch_df_downlink.py <topo_wifi.py>"""
import sys
p = sys.argv[1]
s = open(p, encoding="utf-8").read()
if "DF_DOWNLINK" in s:
    print("já aplicado"); sys.exit(0)

a = 'PILOT_MIN = env("PILOT_MIN", "0.5")\n'
assert s.count(a) == 1
s = s.replace(a, a + '''# Atraso na descida AP->nós SÓ nas janelas de discovery_flood: "atraso_ms,jitter_ms[,perda_%]".
# Vazio = desligado. Ver df_downlink().
DF_DOWNLINK = env("DF_DOWNLINK", "")
''')

a = "def iface_of(node):"
assert s.count(a) == 1
s = s.replace(a, '''_df_done = threading.Event()
def df_downlink(orc_log, ips):
    """Calibração por efeito do DiscoveryFlood físico (D1 run4): enquanto a inundação multicast dura,
    as respostas do Agent saem do Pi na hora mas chegam aos ESP32 com ~2-3 s de atraso. O nó falha o
    ping de 200 ms, apaga a sessão (DELETE repetido a cada 1 s), recria (CREATE_CLIENT ~3 tentativas),
    não recebe os 7 STATUS em 1 s e repete o ciclo ~11 s depois: ~31 reconexões por janela de 2 min.
    O meio emulado não tem esse efeito (65 reconexões na rodada inteira contra ~3.800 no físico).
    Aqui: netem na saída do AP só para pacotes IP destinados aos nós, ligado no '>> INÍCIO
    discovery_flood' do orquestrador e desligado no '<< FIM'. A captura (no broker) continua vendo
    as respostas saírem sem atraso, como no D1."""
    p = [x for x in DF_DOWNLINK.split(",") if x.strip() != ""]
    d = p[0]; j = p[1] if len(p) > 1 else "0"; loss = float(p[2]) if len(p) > 2 else 0.0
    apif = AP_NAME + "-wlan1"
    def sh(c): return subprocess.run(c, shell=True, capture_output=True, text=True)
    def on():
        log("*** DF_DOWNLINK ligado em %s (%s UTC): atraso %s±%s ms, perda %g %%; qdisc anterior: %s"
            % (apif, utcnow(), d, j, loss, sh("tc qdisc show dev %s" % apif).stdout.strip().replace("\\n", " | ")))
        cmds = ["tc qdisc replace dev %s root handle 1: prio bands 4 priomap 1 2 2 2 1 2 0 0 1 1 1 1 1 1 1 1" % apif,
                "tc qdisc replace dev %s parent 1:4 handle 40: netem limit 20000 delay %sms %sms%s%s"
                % (apif, d, j, " distribution normal" if float(j) > 0 else "", (" loss %g%%" % loss) if loss > 0 else "")]
        cmds += ["tc filter add dev %s parent 1: protocol ip prio 1 u32 match ip dst %s/32 flowid 1:4" % (apif, ip) for ip in ips]
        for c in cmds:
            r = sh(c)
            if r.returncode:
                log("!!! DF_DOWNLINK: falhou '%s': %s" % (c, r.stderr.strip()))
                mark("INVALID", "DF_DOWNLINK não aplicou (%s) em %s UTC" % (r.stderr.strip(), utcnow()))
    def off():
        st = sh("tc -s qdisc show dev %s" % apif).stdout
        st = " ".join(l.strip() for l in st.split("\\n") if "netem" in l or "Sent" in l)
        sh("tc qdisc del dev %s root" % apif)
        log("*** DF_DOWNLINK desligado (%s UTC): %s" % (utcnow(), st[:300]))
    active = False; pos = 0; buf = b""
    while True:
        fim = _df_done.wait(0.2) or _stop_evt.is_set()
        try:
            with open(orc_log, "rb") as f:
                f.seek(pos); chunk = f.read(); pos = f.tell()
        except OSError:
            chunk = b""
        buf += chunk
        *lines, buf = buf.split(b"\\n")
        for l in lines:
            if b"discovery_flood" not in l:
                continue
            if l.startswith(b">>") and not active:
                on(); active = True
            elif l.startswith(b"<<") and active:
                off(); active = False
        if fim:
            break
    if active:
        off()


def iface_of(node):''')

a = '''    last_health = 0
    while not os.path.exists(orc_rc):'''
assert s.count(a) == 1
s = s.replace(a, '''    df_thr = None
    if DF_DOWNLINK:
        df_thr = threading.Thread(target=df_downlink, daemon=True,
                                  args=(orc_log, ["%s.%d" % (IPB, o) for o in OCTS]))
        df_thr.start()
        log("*** DF_DOWNLINK=%s: atraso de descida AP->nós nas janelas de discovery_flood" % DF_DOWNLINK)
''' + a)

a = '''    log("*** orquestrador terminou (rc=%s)" % open(orc_rc).read().strip())'''
assert s.count(a) == 1
s = s.replace(a, '''    if df_thr:
        _df_done.set(); df_thr.join(10)
''' + a)
if "import threading" not in s and "threading" not in s.split("def log")[0]:
    sys.exit("topo_wifi.py não importa threading")
open(p, "w", encoding="utf-8", newline="\n").write(s)
print("aplicado em", p)
