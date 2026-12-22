#!/bin/bash
# Gera a campanha do D2 e reescreve os IPs para a sub-rede emulada
# (192.168.0.x -> $IPB.x) e a interface (wlan0 -> eth0).
#
#   [TIME_SCALE=k] [SLICE=i/n] [T0V="..."] gen_campaign_emu.sh <xrce|zenoh> "<T0 real, UTC>" [span_h]
#
# Cronograma-base (tempo VIRTUAL):
#   span_h = 36 (rodada FIEL): o cronograma que o D1 de fato executou
#     (configs/campanha-<proto>-3d.yaml), no relógio do D1 (BRT, UTC-3). Mesma ordem,
#     mesmos tempos relativos, mesmas durações. (Antes regerava com gen_campaign_3d.py,
#     cujo desempate usava hash() do Python, que muda por processo: ordens diferentes.)
#   outro span_h (pilotos): gera com configs/gen_campaign_3d.py a partir de T0V
#     (default = T0 real, UTC).
#
# Tempo REAL de execução: inicio_real = T0 + (inicio_virtual - T0v)/k; duração/k.
# Com k=1 é só um deslocamento para o T0 do D2. Com k>1 a campanha roda k vezes mais
# rápido e o YAML ganha time_scale/t0_real/t0_virtual/tz_* — o orquestrador escala as
# taxas dos ataques por k e processing/rescale_time.py devolve pcap e rótulos ao
# tempo virtual.
#
# SLICE=i/n (paralelização em fatias): o trecho virtual [T0v, T0v+span) é dividido em n
# fatias iguais; esta campanha leva só as janelas que começam na fatia i e mapeia o início
# da fatia para o T0 real. n stacks rodam as n fatias AO MESMO TEMPO, em tempo real (k=1),
# e o processamento recorta cada pcap à sua fatia (v_to) antes de juntar os datasets.
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(dirname "$HERE")
PROTO=${1:?xrce|zenoh}; T0=${2:?'T0 "AAAA-MM-DD HH:MM:SS"'}; SPAN=${3:-24}
K=${TIME_SCALE:-1}
RUNDIR=${RUNDIR:-$HERE}
mkdir -p "$RUNDIR/campaigns"
OUT="$RUNDIR/campaigns/campaign-$PROTO-emu.yaml"
IPB=${IPB:-10.0.0}   # base dos IPs emulados (casa com run_campaign.sh)
# BASE_CAMPAIGN (opcional): cronograma-base da rodada fiel. Para as RÉPLICAS do D2 oficial use
# configs/frozen/campanha-<proto>-36h-classic.yaml (ou BASE_CAMPAIGN_DIR=configs/frozen, que
# resolve por protocolo): configs/campanha-<proto>-3d.yaml hoje é a campanha do run6.
if [ -n "${BASE_CAMPAIGN_DIR:-}" ]; then BASE_CAMPAIGN="$BASE_CAMPAIGN_DIR/campanha-$PROTO-${BASE_CAMPAIGN_KIND:-36h-classic}.yaml"; fi
D1YAML="${BASE_CAMPAIGN:-$REPO/configs/campanha-$PROTO-3d.yaml}"
case "$D1YAML" in /*) ;; *) D1YAML="$REPO/$D1YAML";; esac
[ -z "${BASE_CAMPAIGN:-}" ] || [ -f "$D1YAML" ] || { echo "ERRO: BASE_CAMPAIGN $D1YAML não existe" >&2; exit 1; }

# BASE_CAMPAIGN_FORCE=1: usa o cronograma-base dado mesmo com span != 36 (campanha congelada de
# protocolo do NetSecBed: configs/frozen/campanha-<proto>-12h-proto.yaml, span 12).
if [ -f "$D1YAML" ] && { [ "$SPAN" = "36" ] || [ -n "${BASE_CAMPAIGN_FORCE:-}" ]; }; then
    SRC="$D1YAML"; TZV=-3
else
    SRC=$(mktemp); TZV=0
    python3 "$REPO/configs/gen_campaign_3d.py" "$PROTO" "${T0V:-$T0}" "$SPAN" > "$SRC" 2>/dev/null
fi

python3 - "$SRC" "$T0" "$K" "$TZV" "$SPAN" "${SLICE:-1/1}" <<'EOF' | sed -e "s/192\.168\.0\./$IPB./g" -e 's/\bwlan0\b/eth0/g' > "$OUT"
import sys, datetime, yaml
src, t0r, k, tzv, span_h, sl = sys.argv[1], sys.argv[2], float(sys.argv[3]), float(sys.argv[4]), float(sys.argv[5]), sys.argv[6]
fmt = "%Y-%m-%d %H:%M:%S"
cfg = yaml.safe_load(open(src))
P = lambda s: datetime.datetime.strptime(str(s), fmt)
t0v = min(P(a["inicio"]) for a in cfg["ataques"])     # a 1ª janela começa no T0 da campanha
# FATIA i/n do trecho virtual [t0v, t0v+span): só as janelas que COMEÇAM nela.
i, n = (int(x) for x in sl.split("/"))
step = datetime.timedelta(hours=span_h) / n
v_from, v_to = t0v + (i - 1) * step, t0v + i * step
cfg["ataques"] = [a for a in cfg["ataques"] if v_from <= P(a["inicio"]) < v_to]
t0r_dt = P(t0r)
real = lambda v: t0r_dt + (v - v_from) / k
for a in cfg["ataques"]:
    a["inicio"] = real(P(a["inicio"])).strftime("%Y-%m-%d %H:%M:%S.%f" if k != 1 else fmt)
    if k != 1:
        a["duracao_min"] = round(float(a["duracao_min"]) / k, 6)
# DiscoveryFlood com a taxa EFETIVA medida no D1 (limitada pelo Wi-Fi): XRCE 407 pps
# (2.927.274 pacotes / 7.200 s), Zenoh 385 pps (2.771.408 / 7.202 s). DFLOOD_PPS=0 -> taxa máxima.
import os
dpps = os.environ.get("DFLOOD_PPS")
dpps = float(dpps) if dpps not in (None, "") else (407.0 if cfg.get("protocolo") == "xrce" else 385.0)
if dpps > 0:
    for a in cfg["ataques"]:
        if a["tipo"] == "discovery_flood":
            a["taxa_pps"] = dpps
# DoS com a taxa EFETIVA medida no D1 (CALIBRAÇÃO = controle experimental da carga oferecida;
# a taxa não é resultado de fidelidade). Média das 9 janelas do D1, pacotes do atacante / 120 s:
# XRCE Heavy 1770 / Light 476 (run4); Zenoh Heavy 1797 / Light 477 (run5). No WSL2 o hping3
# com -i u500 só faz ~1.300-1.450 pps (o sleep de 500 us dura 600-770 us na VM); o orquestrador
# roda o hping3 em laço fechado até essa taxa. DOS_PPS_HEAVY/LIGHT=0 -> hping3 com o -i nominal.
dflt = {"xrce": (1770.0, 476.0), "zenoh": (1797.0, 477.0)}.get(cfg.get("protocolo"), (0.0, 0.0))
eh = os.environ.get("DOS_PPS_HEAVY"); el = os.environ.get("DOS_PPS_LIGHT")
eff = {"ATTACK-DoS-Heavy": float(eh) if eh not in (None, "") else dflt[0],
       "ATTACK-DoS-Light": float(el) if el not in (None, "") else dflt[1]}
for a in cfg["ataques"]:
    if a["tipo"] == "dos_flood" and eff.get(a.get("rotulo"), 0) > 0:
        a["taxa_pps_efetiva"] = eff[a["rotulo"]]
# Calibrações do D2-wifi v4 DENTRO da campanha (05/12; antes viviam em recapturas emendadas):
#  SCAN_MIN_RATE="<xrce>,<zenoh>" (sondas/s do nmap --min-rate; v4 = 2350,2900). Vazio = nmap livre.
#  DF_TAIL=1: cauda do DiscoveryFlood com a distribuição medida no D1 de cada protocolo (o padrão do
#  orquestrador é a do XRCE; aqui entra a do Zenoh: 57/61 janelas e os percentis do run5).
smr = [x for x in os.environ.get("SCAN_MIN_RATE", "").split(",") if x.strip()]
if smr:
    v = float(smr[0] if cfg.get("protocolo") == "xrce" or len(smr) == 1 else smr[1])
    for a in cfg["ataques"]:
        if a["tipo"] == "port_scan" and v > 0:
            a["taxa_min"] = v
# v6 fase 2 (B5, 11/12/2026; aditivo: sem SCAN_MAX_RATE, ou vazia, nada muda):
#  SCAN_MAX_RATE="<xrce>,<zenoh>" (ou um valor só) -> taxa_max das janelas port_scan (nmap --max-rate;
#  o orquestrador já aceita). Valores medidos: XRCE 2710, Zenoh 2790. Garante taxa_min <= taxa_max: o nmap
#  sai com "QUITTING!" se --min-rate > --max-rate (lote L4 do piloto); nesse caso taxa_min desce ao teto
#  (mesma correção do piloto, docs/v6/pilotos/ferramentas/piloto_v6.sh) e o aviso vai para o stderr (log).
smx = [x for x in os.environ.get("SCAN_MAX_RATE", "").split(",") if x.strip()]
if smx:
    vx = float(smx[0] if cfg.get("protocolo") == "xrce" or len(smx) == 1 else smx[1])
    if vx > 0:
        nfix = 0
        for a in cfg["ataques"]:
            if a["tipo"] == "port_scan":
                a["taxa_max"] = vx
                if float(a.get("taxa_min") or 0) > vx:
                    nfix += 1
                    a["taxa_min"] = vx
        if nfix:
            sys.stderr.write("AVISO: SCAN_MAX_RATE=%g < taxa_min pedida (SCAN_MIN_RATE=%s) em %d janela(s) port_scan: "
                             "taxa_min corrigida para %g (nmap recusa --min-rate > --max-rate: QUITTING!)\n"
                             % (vx, os.environ.get("SCAN_MIN_RATE", ""), nfix, vx))
if os.environ.get("DF_TAIL") == "1" and cfg.get("protocolo") == "zenoh":
    for a in cfg["ataques"]:
        if a["tipo"] == "discovery_flood":
            a["cauda_prob"] = round(57.0 / 61.0, 6)
            a["cauda_q"] = [3, 4, 9, 13, 15, 19, 29, 38, 45, 142, 238, 747, 980]
if os.environ.get("DF_TAIL") == "0":
    for a in cfg["ataques"]:
        if a["tipo"] == "discovery_flood":
            a["cauda_prob"] = 0.0
# Latência do Wi-Fi do atacante (D1): mediana do RTT SYN-ACK -> ACK na captura do Pi, 6.470
# conexões do run5 = 1,69 ms (p10 1,57; p90 5,77). Sem ela a bridge tem RTT ~0 e o TCP não
# agrupa as escritas pequenas (Nagle): o fuzzing Zenoh saía com 40 pacotes/conexão contra 16
# no D1. Aplicada com netem na saída do atacante. WIFI_RTT_MS=0 desliga.
rtt = os.environ.get("WIFI_RTT_MS")
cfg["wifi_rtt_ms"] = float(rtt) if rtt not in (None, "") else 1.7
# v6 (10/12/2026, docs/v6/PLANO-V6.md §2.3 item 2; aditivo: só emite a chave se a variável existir
# e não for vazia, então as campanhas da v5 saem byte a byte iguais):
#  DOS_RTT_JITTER_MS -> wifi_rtt_jitter_ms  jitter do netem do atacante, SÓ nas janelas de dos_flood
#  DOS_RTT_DIST      -> wifi_rtt_dist       uniform|normal|pareto|paretonormal (exige jitter > 0)
#  DOS_DELAY_CURVE   -> dos_delay_curve     opção B do item 2: "pps:ms,pps:ms" (ex. "477:2.4,1797:3.1"),
#                                           consultada pela taxa_pps_efetiva da janela de DoS
#  FLOOD_GAP_S       -> pilot_gap_s         folga (s) entre janelas nas passagens compactas (modo piloto)
def _env(k):
    v = os.environ.get(k)
    return v.strip() if v not in (None, "") and v.strip() else None
v = _env("DOS_RTT_JITTER_MS")
if v is not None:
    j = float(v)
    if j < 0:
        sys.exit("ERRO: DOS_RTT_JITTER_MS=%s < 0" % v)
    cfg["wifi_rtt_jitter_ms"] = j
v = _env("DOS_RTT_DIST")
if v is not None:
    if v.lower() not in ("uniform", "normal", "pareto", "paretonormal"):
        sys.exit("ERRO: DOS_RTT_DIST=%s (use uniform|normal|pareto|paretonormal)" % v)
    if not float(cfg.get("wifi_rtt_jitter_ms", 0) or 0) > 0:
        sys.stderr.write("AVISO: DOS_RTT_DIST=%s sem DOS_RTT_JITTER_MS > 0: o netem ignora a distribuição\n" % v)
    cfg["wifi_rtt_dist"] = v.lower()
v = _env("DOS_DELAY_CURVE")
if v is not None:
    pts = []
    for it in v.replace(";", ",").split(","):
        if not it.strip():
            continue
        try:
            p_, d_ = it.split(":")
            pts.append([float(p_), float(d_)])
        except ValueError:
            sys.exit("ERRO: DOS_DELAY_CURVE=%r: use pps:ms,pps:ms" % v)
    if not pts or any(p < 0 or d < 0 for p, d in pts) or len({p for p, _ in pts}) != len(pts):
        sys.exit("ERRO: DOS_DELAY_CURVE=%r: pares vazios, negativos ou pps repetido" % v)
    cfg["dos_delay_curve"] = sorted(pts)
v = _env("FLOOD_GAP_S")
if v is not None:
    g = float(v)
    if g < 0:
        sys.exit("ERRO: FLOOD_GAP_S=%s < 0" % v)
    cfg["pilot_gap_s"] = g
cfg.update({"time_scale": k, "t0_real": t0r, "tz_real_h": 0,
            "t0_virtual": v_from.strftime(fmt), "tz_virtual_h": tzv,
            "v_to": v_to.strftime(fmt),                 # fim do trecho virtual (recorte)
            "t_end_real": real(v_to).strftime(fmt),     # captura segue até aqui (benigno final)
            "fatia": sl})
sys.stdout.write("# D2: cronograma-base %s, fatia %s: virtual [%s, %s) (UTC%+g) -> real %s..%s (UTC), k=%g\n"
                 % (src.split('/')[-1], sl, v_from, v_to, tzv, t0r, real(v_to), k))
sys.stdout.write(yaml.safe_dump(cfg, sort_keys=False, allow_unicode=True))
EOF
# v6: se o Python sair com erro (ex.: DOS_DELAY_CURVE malformada), não deixa campanha truncada
# nem devolve o caminho dela. No caminho de sucesso nada muda.
GEN_RC=${PIPESTATUS[0]}
if [ "$GEN_RC" != 0 ]; then rm -f "$OUT"; [ "$SRC" = "$D1YAML" ] || rm -f "$SRC"; echo "ERRO: gen_campaign_emu.sh: geração falhou (rc=$GEN_RC)" >&2; exit 1; fi
[ "$SRC" = "$D1YAML" ] || rm -f "$SRC"
echo "$OUT"
