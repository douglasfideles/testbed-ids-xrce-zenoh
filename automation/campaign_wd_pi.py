#!/usr/bin/env python3
# =====================================================================
# VIGIA da campanha — lado PI (.101). Roda como root por timer a cada 2 min
# (campaign-wd.timer). Não depende do PC. Lê o mesmo campaign_phases.json dos
# controladores e CORRIGE sozinho (não só alerta):
#   - controlador testbed-campaign parado antes do fim  -> enable --now (é reboot-safe)
#   - broker da fase parado / broker da outra fase ligado -> start / stop
#   - BPF da fase errado em /etc/testbed-capture.env      -> reescreve + restart captura
#   - captura parada, ou pcaps sem crescer em 2 voltas    -> restart testbed-capture
#   - TODOS os nós da fase mudos por 3 voltas (~6 min)    -> restart do broker da fase
#   - um nó mudo por 5 voltas (~10 min)                   -> ALERTA no log (não há reparo remoto)
#   - disco < 30 GB                                       -> ALERTA
# Depois do fim (stop + 10 min): volta o zenohd ao unit de antes (só TCP), religa o
# xrce-agent (estado normal do testbed) e desliga o próprio timer.
# Log: journal (campaign-wd) + /var/log/campaign-wd.log ; estado: /var/lib/campaign-wd/
# 20/12/2026 (NSB-fisico c2).
# =====================================================================
import json, os, subprocess, datetime, shutil, re

PHASES = "/usr/local/etc/campaign_phases.json"
ENVFILE = "/etc/testbed-capture.env"
PCAPS = "/mnt/capture/pcaps"
STATE_DIR = "/var/lib/campaign-wd"
STATE = STATE_DIR + "/state.json"
STATUS = STATE_DIR + "/status.json"
LOG = "/var/log/campaign-wd.log"
ZENOHD_UNIT = "/etc/systemd/system/zenohd.service"
ZENOHD_RESTORE = "/etc/systemd/system/zenohd.service.bak-20261220"   # só TCP (antes da c2)
NODES = {"xrce": ["192.168.0.103", "192.168.0.105"],
         "zenoh": ["192.168.0.107", "192.168.0.104", "192.168.0.109"]}
PORT_BPF = {"xrce": "udp dst port 8888", "zenoh": "tcp dst port 7447"}

def now(): return datetime.datetime.now()
def parse(ts): return datetime.datetime.strptime(ts, "%Y-%m-%d %H:%M:%S")

def log(msg):
    line = "[%s] PI-WD %s" % (now().strftime("%F %T"), msg)
    print(line, flush=True)
    with open(LOG, "a") as f:
        f.write(line + "\n")

def sh(*a, timeout=30):
    try:
        return subprocess.run(list(a), capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return None

def active(unit):
    r = sh("systemctl", "is-active", unit)
    return r is not None and r.stdout.strip() == "active"

def fix(action, unit, why):
    log("REPARO: %s %s (%s)" % (action, unit, why))
    if action == "enable":
        sh("systemctl", "enable", "--now", unit, timeout=60)
    else:
        sh("systemctl", action, unit, timeout=60)

def node_counts(phase_name):
    nodes = NODES[phase_name]
    bpf = "(%s) and %s" % (" or ".join("src host %s" % n for n in nodes), PORT_BPF[phase_name])
    r = sh("timeout", "10", "tcpdump", "-nn", "-l", "-i", "eth0", bpf, timeout=20)
    out = r.stdout if r else ""
    cnt = {}
    for n in nodes:
        cnt[n] = len(re.findall(r" IP %s\.\d+ >" % re.escape(n), out))
    return cnt

def pcap_bytes():
    tot = 0
    for f in os.listdir(PCAPS):
        try:
            tot += os.path.getsize(os.path.join(PCAPS, f))
        except OSError:
            pass
    return tot

def finalize(st):
    if st.get("finalized"):
        return
    log("CAMPANHA ENCERRADA — finalização automática")
    if active("testbed-capture"):
        fix("stop", "testbed-capture", "campanha acabou")
    if os.path.exists(ZENOHD_RESTORE):
        shutil.copy2(ZENOHD_RESTORE, ZENOHD_UNIT)
        sh("systemctl", "daemon-reload")
        fix("restart", "zenohd", "volta ao unit só-TCP de antes da c2")
    fix("start", "xrce-agent", "estado normal do testbed (os dois brokers ligados)")
    st["finalized"] = now().strftime("%F %T")
    log("finalizado; desligando o timer do vigia")
    sh("systemctl", "disable", "campaign-wd.timer")
    subprocess.Popen(["systemctl", "stop", "campaign-wd.timer"])

def main():
    os.makedirs(STATE_DIR, exist_ok=True)
    st = json.load(open(STATE)) if os.path.exists(STATE) else {}
    cfg = json.load(open(PHASES))
    stop = parse(cfg["stop"])
    first = min(parse(p["start"]) for p in cfg["phases"])
    t = now()
    status = {"t": t.strftime("%F %T"), "fase": None, "reparos": [], "alertas": []}

    if t < first - datetime.timedelta(minutes=5):
        status["fase"] = "antes do T0"
    elif t >= stop + datetime.timedelta(minutes=10):
        status["fase"] = "fim"
        finalize(st)
    elif t >= stop:
        status["fase"] = "encerrando"
    else:
        cur = None
        for p in cfg["phases"]:
            if parse(p["start"]) <= t < parse(p["end"]):
                cur = p
        if not active("testbed-campaign"):
            fix("enable", "testbed-campaign", "controlador parado antes do fim"); status["reparos"].append("controlador")
        if cur is not None and t >= parse(cur["start"]) + datetime.timedelta(minutes=1):
            name = cur["name"]; status["fase"] = name
            if not active(cur["broker_on"]):
                fix("start", cur["broker_on"], "broker da fase parado"); status["reparos"].append("broker_on")
            if active(cur["broker_off"]):
                fix("stop", cur["broker_off"], "broker da outra fase ligado"); status["reparos"].append("broker_off")
            want = "FILTER_EXTRA=%s\n" % " ".join("and not host %s" % ip for ip in cur.get("bpf_exclude", []))
            have = open(ENVFILE).read() if os.path.exists(ENVFILE) else ""
            if have != want:
                with open(ENVFILE, "w") as f:
                    f.write(want)
                fix("restart", "testbed-capture", "BPF da fase errado"); status["reparos"].append("bpf")
                st["nogrow"] = 0
            elif not active("testbed-capture"):
                fix("restart", "testbed-capture", "captura parada"); status["reparos"].append("captura")
                st["nogrow"] = 0
            else:
                b = pcap_bytes()
                if b <= st.get("bytes", -1):
                    st["nogrow"] = st.get("nogrow", 0) + 1
                else:
                    st["nogrow"] = 0
                st["bytes"] = b
                status["pcap_bytes"] = b
                if st["nogrow"] >= 2:
                    fix("restart", "testbed-capture", "pcaps sem crescer há %d voltas" % st["nogrow"])
                    status["reparos"].append("captura-parada"); st["nogrow"] = 0
            cnt = node_counts(name)
            status["nos"] = cnt
            mute = st.setdefault("mute", {})
            for n, c in cnt.items():
                mute[n] = 0 if c > 0 else mute.get(n, 0) + 1
                if mute[n] >= 5 and mute[n] % 5 == 0:
                    ping = sh("ping", "-c2", "-W2", n)
                    msg = "nó %s mudo há %d voltas (ping %s)" % (n, mute[n], "ok" if ping and ping.returncode == 0 else "falhou")
                    log("ALERTA: " + msg); status["alertas"].append(msg)
            allm = st.setdefault("allmute", 0)
            st["allmute"] = allm + 1 if all(c == 0 for c in cnt.values()) else 0
            if st["allmute"] >= 3:
                fix("restart", cur["broker_on"], "todos os nós mudos há %d voltas" % st["allmute"])
                status["reparos"].append("broker-todos-mudos"); st["allmute"] = 0
        else:
            status["fase"] = "transição"
        free = shutil.disk_usage("/mnt/capture").free / 1e9
        status["disco_livre_gb"] = round(free, 1)
        if free < 30:
            log("ALERTA: disco /mnt/capture com %.1f GB livres" % free); status["alertas"].append("disco")
        log("ok fase=%s nos=%s pcaps=%s reparos=%s" % (status["fase"], status.get("nos"), status.get("pcap_bytes"), status["reparos"] or "-"))

    json.dump(st, open(STATE, "w"))
    json.dump(status, open(STATUS, "w"), ensure_ascii=False)

if __name__ == "__main__":
    try:
        main()
    except Exception as e:      # o vigia nunca pode morrer calado
        log("ERRO no vigia: %r" % (e,))
        raise
