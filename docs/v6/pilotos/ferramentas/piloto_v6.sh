#!/bin/bash
# =====================================================================
# piloto_v6.sh — UMA fatia-piloto compacta da v6 (Fase 2, operador de pilotos). Não muda código do repo:
# gera a campanha COMPLETA com o gen_campaign_emu.sh e as variáveis do cenário (as mesmas injeções da
# rodada: taxa_min do Scan, taxa_pps_efetiva do DoS, cauda do DF, chaves v6), escolhe as janelas pedidas,
# tira o tempo virtual (sem reescala: rótulos e pcap em UTC real) e roda o run_wifi.sh em modo PILOT
# (cada janela PILOT_MIN min, folga pilot_gap_s=FLOOD_GAP_S entre janelas).
#
#   piloto_v6.sh <cenario.env> <rundir> <slice_id> "<spec>" [VAR=valor ...]
#   spec = "ROTULO[:n],ROTULO[:n],..." na ordem de execução; cada item pega a próxima janela ainda não usada
#          daquele rótulo na campanha completa. "BENIGN" = janela benigna sintética (tipo benign).
# VAR=valor sobrepõe o cenário (ex.: WIFI_RTT_MS=0 WIFI_MEDIUM=none PILOT_MIN=25).
# =====================================================================
set -u
REPO=${REPO:-/root/testbed-d2wifi}; W=$REPO/d2-emulation/wifi; D2=$REPO/d2-emulation
SCN=${1:?cenario}; RD=${2:?rundir}; SID=${3:?slice_id}; SPEC=${4:?spec}; shift 4
set -a; source "$SCN"; for kv in "$@"; do export "$kv"; done; set +a
export IPB=$([ "$PROTO" = xrce ] && echo 10.0.0 || echo 10.0.1)
export BASE_CAMPAIGN_DIR=${BASE_CAMPAIGN_DIR:-$REPO/configs/frozen}
export ZENOH_UDP=${ZENOH_UDP:-0} DHCP=${DHCP:-1} WIFI_RTT_MS=${WIFI_RTT_MS:-0.33}
gap=${FLOOD_GAP_S:-20}; rtt=$WIFI_RTT_MS
[ "${WIFI_MEDIUM:-interference}" = none ] && [ -n "${FLOOD_RTT_MS:-}" ] && rtt=$FLOOD_RTT_MS
mkdir -p "$RD/gen"
WIFI_RTT_MS="$rtt" FLOOD_GAP_S="$gap" SLICE=1/1 RUNDIR="$RD/gen" "$D2/gen_campaign_emu.sh" "$PROTO" "$(date -u '+%F %T')" "$SPAN" > "$RD/genpath.txt" 2> "$RD/gen.err" || { echo "PILOTO_FIM 1 (gerador)"; exit 1; }
python3 - "$(tail -1 "$RD/genpath.txt")" "$RD/campanha-piloto.yaml" "$SPEC" "$rtt" "$gap" <<'PY' || { echo "PILOTO_FIM 1 (filtro)"; exit 1; }
import sys, yaml
full, out, spec, rtt, gap = sys.argv[1:6]
c = yaml.safe_load(open(full))
by = {}
for a in c["ataques"]:
    by.setdefault(a["rotulo"], []).append(a)
sel, used = [], {}
for item in [x.strip() for x in spec.split(",") if x.strip()]:
    rot, _, n = item.partition(":"); n = int(n or 1)
    for _ in range(n):
        if rot == "BENIGN":
            sel.append({"tipo": "benign", "ferramenta": "none", "inicio": "2026-12-11 00:00:00", "duracao_min": 2, "rotulo": "BENIGN"}); continue
        i = used.get(rot, 0); sel.append(by[rot][i]); used[rot] = i + 1
for k in ("t0_virtual", "tz_virtual_h", "t0_real", "tz_real_h", "v_from", "v_to"):
    c.pop(k, None)
import os
smx = [x for x in os.environ.get("SCAN_MAX_RATE_PILOTO", "").split(",") if x.strip()]
if smx:   # só no piloto: testa o nmap --max-rate (o orquestrador já aceita taxa_max; o gen_campaign_emu.sh não emite)
    v = float(smx[0] if c.get("protocolo") == "xrce" or len(smx) == 1 else smx[1])
    for a in sel:
        if a["tipo"] == "port_scan":
            a["taxa_max"] = v
            # o nmap recusa --min-rate > --max-rate ("QUITTING!"): o lote 4 caiu nisso; o mínimo desce ao teto
            if float(a.get("taxa_min") or 0) > v: a["taxa_min"] = v
c["time_scale"] = 1; c["ataques"] = sel; c["pilot_gap_s"] = float(gap); c["wifi_rtt_ms"] = float(rtt)
c["campanha"] = str(c.get("campanha", "")) + "-PILOTO-V6"
yaml.safe_dump(c, open(out, "w"), sort_keys=False, allow_unicode=True)
print("piloto: %d janelas: %s | wifi_rtt_ms=%s pilot_gap_s=%s chaves v6=%s" % (len(sel), ",".join(a["rotulo"] for a in sel), rtt, gap,
      {k: c[k] for k in ("wifi_rtt_jitter_ms", "wifi_rtt_dist", "dos_delay_curve") if k in c}))
PY
echo "$(date -u '+%F %T') piloto $PROTO sid=$SID meio=${WIFI_MEDIUM:-interference} wired=${BROKER_WIRED:-0} rtt=$rtt dp_noresp=${DISCPOISON_NO_RESPONDER:-} egress=${PROTO_EGRESS_RATES:-} -> $RD"
RUNDIR="$RD" CAMPAIGN_FILE="$RD/campanha-piloto.yaml" PILOT=1 PILOT_MIN="${PILOT_MIN:-2}" \
  NAME_PREFIX="s$SID-" SLICE_ID="$SID" NO_PROCESS=1 WIFI_RTT_MS="$rtt" \
  bash "$W/run_wifi.sh" "$PROTO" NOW "$SPAN" > "$RD/run.log" 2>&1
rc=$?
echo "$(date -u '+%F %T') PILOTO_FIM $rc ($RD)"
echo $rc > "$RD/PILOTO_RC"
