#!/usr/bin/env python3
# =====================================================================
# VIGIA da campanha — lado ORANGE (.102, atacante). Root, timer a cada 2 min.
# Não depende do PC. Corrige sozinho:
#   - attack-campaign parado antes do fim                 -> enable --now (reboot-safe)
#   - orchestrator@<fase> parado com janelas por vir      -> start
#   - janela devia ter começado há >60 s e não há INÍCIO
#     no journal do orquestrador desde o início dela      -> restart orchestrator (travou)
#   - janela acabou há >150 s e não há FIM no journal     -> restart orchestrator (ataque pendurado)
#   - binário de ataque vivo FORA de qualquer janela      -> mata (não sujar o Benign)
#   - |offset| Orange-Pi > 0,5 s                          -> restart systemd-timesyncd (>1,5 s = ALERTA)
#   - wifi-watchdog parado                                -> start
# O orquestrador pula sozinho janelas vencidas há >2 min: um reinício perde no máximo a
# janela travada, nunca dispara em lote.
# Depois do fim (stop + 10 min): desliga o próprio timer.
# 20/12/2026 (NSB-fisico c2).
# =====================================================================
import json, os, subprocess, datetime, sys, yaml

PHASES = "/usr/local/etc/campaign_phases.json"
ATT = "/home/douglorange/attacks"
STATE_DIR = "/var/lib/campaign-wd"
STATE = STATE_DIR + "/state.json"
STATUS = STATE_DIR + "/status.json"
LOG = "/var/log/campaign-wd.log"
BINS = sorted(os.listdir(os.path.join(ATT, "bin")))
FMT = "%Y-%m-%d %H:%M:%S"

def now(): return datetime.datetime.now()
def parse(ts): return datetime.datetime.strptime(ts, FMT)

def log(msg):
    line = "[%s] ORANGE-WD %s" % (now().strftime("%F %T"), msg)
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
        sh("systemctl", action, unit, timeout=90)

def journal_since(unit, t):
    r = sh("journalctl", "-u", unit, "--since", t.strftime(FMT), "--no-pager", "-o", "cat", timeout=30)
    return r.stdout if r else ""

def running_bins():
    out = []
    for b in BINS:
        # -f com o caminho completo: o nome do processo (comm) é cortado em 15 caracteres,
        # então pgrep -x não acha attack_time_desync, attack_discovery_poison etc.
        r = sh("pgrep", "-f", "^%s/bin/%s( |$)" % (ATT, b))
        if r is not None and r.returncode == 0:
            out.append(b)
    return out

def main():
    os.makedirs(STATE_DIR, exist_ok=True)
    st = json.load(open(STATE)) if os.path.exists(STATE) else {}
    cfg = json.load(open(PHASES))
    stop = parse(cfg["stop"])
    first = min(parse(p["start"]) for p in cfg["phases"])
    t = now()
    status = {"t": t.strftime(FMT), "fase": None, "reparos": [], "alertas": []}

    if t < first - datetime.timedelta(minutes=5):
        status["fase"] = "antes do T0"
    elif t >= stop + datetime.timedelta(minutes=10):
        status["fase"] = "fim"
        if not st.get("finalized"):
            st["finalized"] = t.strftime(FMT)
            log("CAMPANHA ENCERRADA — desligando o timer do vigia")
            sh("systemctl", "disable", "campaign-wd.timer")
            subprocess.Popen(["systemctl", "stop", "campaign-wd.timer"])
    else:
        # janelas de TODAS as fases (para saber se há ataque legítimo agora)
        wins = []
        cur = None
        for p in cfg["phases"]:
            if parse(p["start"]) <= t < parse(p["end"]):
                cur = p
            y = yaml.safe_load(open(os.path.join(ATT, "campanha-%s.yaml" % p["orchestrator_instance"])))
            for a in y["ataques"]:
                s = parse(a["inicio"])
                wins.append((p["orchestrator_instance"], s, s + datetime.timedelta(minutes=float(a["duracao_min"])), a.get("bin", a["tipo"])))
        if t < stop and not active("attack-campaign"):
            fix("enable", "attack-campaign", "controlador parado antes do fim"); status["reparos"].append("controlador")
        if cur is not None and t >= parse(cur["start"]) + datetime.timedelta(minutes=1):
            inst = cur["orchestrator_instance"]; unit = "orchestrator@%s" % inst
            status["fase"] = cur["name"]
            mine = [w for w in wins if w[0] == inst]
            futuras = [w for w in mine if w[1] > t]
            if not active(unit):
                if futuras:
                    fix("start", unit, "orquestrador parado com %d janelas por vir" % len(futuras)); status["reparos"].append("orq-parado")
            else:
                # janela corrente que começou há > 60 s: precisa de INÍCIO no journal desde então
                corr = [w for w in mine if w[1] + datetime.timedelta(seconds=60) <= t < w[2]]
                for w in corr:
                    if ">> INÍCIO" not in journal_since(unit, w[1] - datetime.timedelta(seconds=5)):
                        if st.get("last_restart_win") != str(w[1]):
                            st["last_restart_win"] = str(w[1])
                            fix("restart", unit, "janela %s (%s) sem INÍCIO após 60 s" % (w[1], w[3])); status["reparos"].append("orq-sem-inicio")
                # última janela encerrada há > 150 s: precisa de FIM no journal desde o início dela
                ends = [w for w in mine if w[2] + datetime.timedelta(seconds=150) <= t and w[2] + datetime.timedelta(minutes=10) > t]
                for w in ends:
                    j = journal_since(unit, w[1] - datetime.timedelta(seconds=5))
                    if ">> INÍCIO" in j and "<< FIM" not in j:
                        if st.get("last_restart_end") != str(w[1]):
                            st["last_restart_end"] = str(w[1])
                            fix("restart", unit, "janela %s (%s) sem FIM 150 s após o fim" % (w[1], w[3])); status["reparos"].append("orq-pendurado")
        else:
            status["fase"] = status["fase"] or "transição"
        # binário de ataque vivo fora de qualquer janela (folga de 20 s nas bordas)
        dentro = any(w[1] - datetime.timedelta(seconds=20) <= t <= w[2] + datetime.timedelta(seconds=20) for w in wins)
        vivos = running_bins()
        status["binarios_vivos"] = vivos
        if vivos and not dentro:
            for b in vivos:
                log("REPARO: kill %s (vivo fora de janela)" % b)
                sh("pkill", "-f", "^%s/bin/%s( |$)" % (ATT, b))
            status["reparos"].append("kill-fora-de-janela")
        # relógio
        try:
            sys.path.insert(0, ATT)
            import orchestrator as o, statistics as stt
            off = stt.median(o.ntp_offset("192.168.0.101") for _ in range(3))
            status["offset_s"] = round(off, 4)
            if abs(off) > 0.5:
                fix("restart", "systemd-timesyncd", "offset %.3f s" % off); status["reparos"].append("ntp")
            if abs(off) > 1.5:
                log("ALERTA: offset %.3f s (> gate 1,5 s)" % off); status["alertas"].append("relogio")
        except Exception as e:
            status["alertas"].append("ntp-falhou")
            log("aviso: medida de offset falhou: %r" % (e,))
        if not active("wifi-watchdog"):
            fix("start", "wifi-watchdog", "parado"); status["reparos"].append("wifi-wd")
        nlab = {}
        for p in cfg["phases"]:
            f = os.path.join(ATT, "labels-%s.csv" % p["orchestrator_instance"])
            nlab[p["name"]] = max(0, sum(1 for _ in open(f)) - 1) if os.path.exists(f) else 0
        status["rotulos"] = nlab
        log("ok fase=%s rotulos=%s vivos=%s offset=%s reparos=%s" % (status["fase"], nlab, vivos or "-", status.get("offset_s"), status["reparos"] or "-"))

    json.dump(st, open(STATE, "w"))
    json.dump(status, open(STATUS, "w"), ensure_ascii=False)

if __name__ == "__main__":
    try:
        main()
    except Exception as e:
        log("ERRO no vigia: %r" % (e,))
        raise
