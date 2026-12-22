#!/bin/bash
# Piloto só-DoS-Heavy (1 fatia isolada, mesma topologia da rodada). Mede no pcap do broker:
# SYN/s do atacante, SYN-ACK por SYN (retransmissão do broker) e RST por SYN (resposta do atacante).
# Referência do D1 (run5, janela de 05/11 00:03): ~1830 SYN/s, SYN-ACK/SYN 1,000, RST/SYN 1,000.
#   uso: [VAR=valor ...] dos_pilot.sh <tag> <xrce|zenoh> [n_janelas=1]
#        variáveis repassadas ao topo_wifi.py: WIFI_MEDIUM, WIFI_EXP, WIFI_MODE, WIFI_ERROR_PROB
#        SPACER=<tipo>: janela de outro tipo (ex.: rogue_publisher) entre as de DoS-Heavy
#        RTT_MS=<ms>: atraso de saída do atacante (campo wifi_rtt_ms da campanha; padrão 0,33 como na rodada)
#   medir pcap existente:  dos_pilot.sh --medir <pcap> <ip_atacante> <porta>
medir(){ # $1=pcap $2=ip atacante $3=porta
  tcpdump -tt -nn -r "$1" "tcp port $3 and host $2 and (tcp[tcpflags] & (tcp-syn|tcp-rst) != 0)" 2>/dev/null \
  | awk '{t=int($1); if($0 ~ /Flags \[S\],/) s[t]++; else if($0 ~ /Flags \[S\.\],/) sa[t]++; else if($0 ~ /Flags \[R/) r[t]++}
         END{for(t in s) if(s[t]>300){n++; S+=s[t]; A+=sa[t]; R+=r[t]}
             if(n) printf "segundos=%d SYN=%d (%.0f/s) SYN-ACK/SYN=%.3f RST/SYN=%.3f\n", n, S, S/n, A/S, R/S; else print "sem inundação de SYN no pcap"}'
}
if [ "$1" = "--medir" ]; then medir "$2" "$3" "${4:-7447}"; exit; fi
TAG=$1; P=$2; N=${3:-1}
cd /root/testbed-d2wifi/d2-emulation
[ "$P" = zenoh ] && IPB=10.0.1 || IPB=10.0.0
python3 - wifi/pilot/campanha-$P-pilot.yaml /root/analise/$TAG.yaml "$N" /root/runs/d2-wifi/$P "${RTT_MS:-0.33}" "${SPACER:-}" <<"PY"
import copy, glob, sys, yaml
c = yaml.safe_load(open(sys.argv[1])); c["wifi_rtt_ms"] = float(sys.argv[5])
# a entrada de DoS-Heavy vem de uma campanha da rodada completa (mesma taxa nominal e efetiva)
heavy = None
for f in sorted(glob.glob(sys.argv[4] + "/slice*/capture/*.campaign.yaml")):
    for a in yaml.safe_load(open(f))["ataques"]:
        if a.get("rotulo") == "ATTACK-DoS-Heavy":
            heavy = a; break
    if heavy: break
heavy = {k: v for k, v in heavy.items() if k != "inicio"}; heavy["duracao_min"] = 2
base_all = list(c["ataques"])
base = [a for a in c["ataques"] if a["tipo"] == "dos_flood"][0]
heavy["inicio"] = base["inicio"]
c["ataques"] = [copy.deepcopy(heavy) for _ in range(int(sys.argv[3]))]
# SPACER=<tipo>: uma janela de outro tipo entre duas de DoS-Heavy. Sem isso as janelas ficam coladas e o
# nfstream (idle 15 s) junta conexões da janela seguinte com as do fim da anterior (mesma porta de origem
# ~9 s depois): 8 % dos fluxos saíam com 2 conexões. Na campanha real as janelas ficam a horas uma da outra.
if len(sys.argv) > 6 and sys.argv[6]:
    sp = [a for a in base_all if a["tipo"] == sys.argv[6]][0]
    out = []
    for h in c["ataques"]:
        out += [h, copy.deepcopy(sp)]
    c["ataques"] = out[:-1]
yaml.safe_dump(c, open(sys.argv[2], "w"), sort_keys=False, allow_unicode=True)
print("campanha:", {k: heavy[k] for k in ("tipo", "taxa_pps", "taxa_pps_efetiva", "rotulo") if k in heavy})
PY
rm -rf wifi/runs/$TAG
WIFI_MODE=${WIFI_MODE:-g} IPB=$IPB RUNDIR=$PWD/wifi/runs/$TAG CAMPAIGN_FILE=/root/analise/$TAG.yaml PILOT=1 PILOT_MIN=2 ZENOH_UDP=0 DHCP=1 \
  NAME_PREFIX=s1- SLICE_ID=1 NO_PROCESS=${NO_PROCESS-1} wifi/run_wifi.sh $P "$(date -u "+%F %T")" > /root/analise/$TAG.run.log 2>&1
echo "rc=$? tag=$TAG proto=$P meio=${WIFI_MEDIUM:-interference} exp=${WIFI_EXP:-3.5} modo=${WIFI_MODE:-g} rtt_ms=${RTT_MS:-0.33} janelas=$N"
grep -E "enlace|FATIA|dropped|Traceback|Error|hping3 em la" /root/analise/$TAG.run.log wifi/runs/$TAG/labels/orchestrator-$P.log 2>/dev/null | cut -c1-200
[ "$P" = zenoh ] && PORTA=7447 || PORTA=8888
echo "RESULTADO $TAG: $(medir wifi/runs/$TAG/capture/$P.pcap $IPB.102 $PORTA)"
[ -x /root/analise/dos_dur.sh ] && echo "ATRASO $TAG: $(/root/analise/dos_dur.sh wifi/runs/$TAG/capture/$P.pcap $IPB.102 $PORTA)"
echo "restos: netns=$(ip netns list | grep -c d2s) radios=$(ls /sys/class/ieee80211 2>/dev/null | wc -l) conteineres=$(docker ps -q | wc -l)"
echo "PILOTO_FIM $TAG"
