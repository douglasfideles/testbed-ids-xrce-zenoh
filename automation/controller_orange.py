#!/usr/bin/env python3
# =====================================================================
# Controlador da campanha — lado ORANGE (.102, atacante). Serviço (root).
# Por HORÁRIO ABSOLUTO, em cada fase inicia o orquestrador destacado do
# protocolo da fase (orchestrator@<instancia>), que dispara as janelas de
# ataque daquela fase. Reboot-safe: pula fases encerradas; o orquestrador
# tem seu próprio skip de janelas vencidas.
#
# Config: /usr/local/etc/campaign_phases.json (mesma dos dois lados).
# =====================================================================
import json, subprocess, time, datetime

PHASES = "/usr/local/etc/campaign_phases.json"

def log(m): print("[%s] ORANGE %s" % (datetime.datetime.now().strftime("%F %T"), m), flush=True)
def sysctl(*a): subprocess.run(["systemctl", *a], check=False)
def now(): return datetime.datetime.now()
def parse(ts): return datetime.datetime.strptime(ts, "%Y-%m-%d %H:%M:%S")

def wait_until(t):
    while now() < t:
        time.sleep(min(30, max(1, (t - now()).total_seconds())))

def main():
    cfg = json.load(open(PHASES))
    prev = None
    for ph in cfg["phases"]:
        start, end = parse(ph["start"]), parse(ph["end"])
        if now() >= end:
            log("fase %s já encerrada — pulando" % ph["name"]); continue
        if now() < start:
            wait_until(start)
        if prev:
            sysctl("stop", "orchestrator@%s" % prev)   # garante que a anterior parou
        inst = ph["orchestrator_instance"]
        log("FASE %s — iniciando orchestrator@%s" % (ph["name"], inst))
        sysctl("start", "orchestrator@%s" % inst)
        prev = inst
        wait_until(end)
    if prev:
        sysctl("stop", "orchestrator@%s" % prev)
    log("CAMPANHA ENCERRADA — orquestrador parado.")
    # Desarma: sem RTC, um reboot pode voltar o relógio para ANTES do T0 e o controlador
    # re-rodaria a campanha encerrada (sobrescrevendo pcaps de mesmo nome). Visto em 01/11.
    sysctl("disable", "attack-campaign")

if __name__ == "__main__":
    main()
