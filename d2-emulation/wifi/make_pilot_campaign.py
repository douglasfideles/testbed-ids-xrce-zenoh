#!/usr/bin/env python3
# Gera uma campanha-PILOTO enxuta (uma janela por classe/rótulo) a partir de um cronograma
# congelado, com os IPs reescritos p/ a sub-rede emulada. Valida a topologia Wi-Fi e a INTENSIDADE
# dos ataques sem rodar a campanha inteira. O orquestrador roda em --pilot (ignora horários; cada
# janela por pilot_min).
#
#   make_pilot_campaign.py <xrce|zenoh> <frozen_dir> <ipb> <out.yaml> [kind]
#       kind = 36h-classic (padrão) | 12h-proto
#
# IMPORTANTE (05/12): aplica as MESMAS calibrações por janela que o gen_campaign_emu.sh, lidas do
# ambiente, para o piloto ser FIEL ao run real (sem elas o nmap/hping ficam estrangulados no meio
# emulado, sobretudo no Zenoh): SCAN_MIN_RATE, DF_TAIL, DOS_PPS_HEAVY/LIGHT, DFLOOD_PPS, WIFI_RTT_MS.
import sys, os, yaml, copy

proto, frozen_dir, ipb, out = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
kind = sys.argv[5] if len(sys.argv) > 5 else "36h-classic"
src = "%s/campanha-%s-%s.yaml" % (frozen_dir, proto, kind)
cfg = yaml.safe_load(open(src))

def rw(x):
    if isinstance(x, str):
        return x.replace("192.168.0.", ipb + ".")
    if isinstance(x, list):
        return [rw(i) for i in x]
    if isinstance(x, dict):
        return {k: rw(v) for k, v in x.items()}
    return x

seen, janelas = set(), []
for a in cfg["ataques"]:
    r = a.get("rotulo")
    if r in seen:
        continue
    seen.add(r)
    janelas.append(rw(copy.deepcopy(a)))

# ---- MESMAS injeções do gen_campaign_emu.sh (lidas do ambiente) ----
pr = cfg.get("protocolo", proto)
# DiscoveryFlood: taxa efetiva do D1 (DFLOOD_PPS=0 -> máxima)
dpps = os.environ.get("DFLOOD_PPS")
dpps = float(dpps) if dpps not in (None, "") else (407.0 if pr == "xrce" else 385.0)
if dpps > 0:
    for a in janelas:
        if a["tipo"] == "discovery_flood":
            a["taxa_pps"] = dpps
# DoS: taxa efetiva (laço fechado do hping3)
dflt = {"xrce": (1770.0, 476.0), "zenoh": (1797.0, 477.0)}.get(pr, (0.0, 0.0))
eh = os.environ.get("DOS_PPS_HEAVY"); el = os.environ.get("DOS_PPS_LIGHT")
eff = {"ATTACK-DoS-Heavy": float(eh) if eh not in (None, "") else dflt[0],
       "ATTACK-DoS-Light": float(el) if el not in (None, "") else dflt[1]}
for a in janelas:
    if a["tipo"] == "dos_flood" and eff.get(a.get("rotulo"), 0) > 0:
        a["taxa_pps_efetiva"] = eff[a["rotulo"]]
# Scan: nmap --min-rate
smr = [x for x in os.environ.get("SCAN_MIN_RATE", "").split(",") if x.strip()]
if smr:
    v = float(smr[0] if pr == "xrce" or len(smr) == 1 else smr[1])
    for a in janelas:
        if a["tipo"] == "port_scan" and v > 0:
            a["taxa_min"] = v
# DiscoveryFlood: cauda da inundação (só Zenoh tem bloco explícito; XRCE usa o padrão do orquestrador)
if os.environ.get("DF_TAIL") == "1" and pr == "zenoh":
    for a in janelas:
        if a["tipo"] == "discovery_flood":
            a["cauda_prob"] = round(57.0 / 61.0, 6)
            a["cauda_q"] = [3, 4, 9, 13, 15, 19, 29, 38, 45, 142, 238, 747, 980]
if os.environ.get("DF_TAIL") == "0":
    for a in janelas:
        if a["tipo"] == "discovery_flood":
            a["cauda_prob"] = 0.0

rtt = os.environ.get("WIFI_RTT_MS")
pilot = {
    "campanha": cfg.get("campanha", proto) + "-PILOT",
    "protocolo": pr,
    "gateway_ip": rw(cfg.get("gateway_ip", "%s.101" % ipb)),
    "guarda_s": cfg.get("guarda_s", 2),
    "time_scale": 1,
    "wifi_rtt_ms": float(rtt) if rtt not in (None, "") else 1.7,
    "ataques": janelas,
}
yaml.safe_dump(pilot, open(out, "w"), sort_keys=False, allow_unicode=True)
print("piloto: %d janelas (%s) -> %s" % (len(janelas), ", ".join(sorted(seen)), out))
