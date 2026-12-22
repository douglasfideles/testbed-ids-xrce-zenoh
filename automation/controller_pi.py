#!/usr/bin/env python3
# =====================================================================
# Controlador da campanha — lado PI (.101). Roda como serviço (root).
# Por HORÁRIO ABSOLUTO (relógios sincronizados), em cada fase:
#   - deixa SÓ o broker do protocolo ativo (§1);
#   - (re)inicia a captura com o BPF da fase (exclui nós do outro protocolo);
# e no fim, para a captura. SEM gatilho entre placas — o Orange tem seu próprio
# controlador no mesmo cronograma.
#
# Reboot-safe: ao (re)iniciar, pula fases já encerradas e configura a fase CORRENTE.
# Config: /usr/local/etc/campaign_phases.json  (gerado por arm_campaign.sh)
# =====================================================================
import json, subprocess, time, datetime, sys

PHASES = "/usr/local/etc/campaign_phases.json"
ENVFILE = "/etc/testbed-capture.env"

def log(m): print("[%s] PI %s" % (datetime.datetime.now().strftime("%F %T"), m), flush=True)
def sysctl(*a): subprocess.run(["systemctl", *a], check=False)
def now(): return datetime.datetime.now()
def parse(ts): return datetime.datetime.strptime(ts, "%Y-%m-%d %H:%M:%S")

def wait_until(t):
    while now() < t:
        time.sleep(min(30, max(1, (t - now()).total_seconds())))

def configure(ph):
    log("FASE %s — broker ON=%s OFF=%s" % (ph["name"], ph["broker_on"], ph["broker_off"]))
    sysctl("stop", ph["broker_off"])
    sysctl("start", ph["broker_on"])
    bpf = " ".join("and not host %s" % ip for ip in ph.get("bpf_exclude", []))
    with open(ENVFILE, "w") as f:
        f.write("FILTER_EXTRA=%s\n" % bpf)
    sysctl("restart", "testbed-capture")
    log("captura (re)iniciada | BPF extra: [%s]" % bpf)

def main():
    cfg = json.load(open(PHASES))
    stop = parse(cfg["stop"])
    for ph in cfg["phases"]:
        start, end = parse(ph["start"]), parse(ph["end"])
        if now() >= end:
            log("fase %s já encerrada — pulando" % ph["name"]); continue
        if now() < start:
            log("aguardando fase %s até %s" % (ph["name"], ph["start"]))
            wait_until(start)
        configure(ph)        # estamos na fase (ou acabou de começar)
        wait_until(end)      # segura até o fim da fase; a próxima reconfigura
    wait_until(stop)
    sysctl("stop", "testbed-capture")
    log("CAMPANHA ENCERRADA — captura parada.")
    # Desarma: sem RTC, um reboot pode voltar o relógio para ANTES do T0 e o controlador
    # re-rodaria a campanha encerrada (sobrescrevendo pcaps de mesmo nome). Visto em 01/11.
    sysctl("disable", "testbed-campaign")

if __name__ == "__main__":
    main()
