#!/bin/bash
# Piloto so-scan com taxa fixa do nmap (1 fatia isolada, 802.11g). Mede no pcap do broker.
#   uso: scan_rate_pilot.sh <tag> <xrce|zenoh> [taxa_min] [taxa_max]
#   medir pcap existente:  scan_rate_pilot.sh --medir <pcap> <ip_atacante>
medir(){ # $1=pcap $2=ip atacante
  tcpdump -nn -r "$1" "src host $2 and tcp[tcpflags] & tcp-syn != 0 and tcp[tcpflags] & tcp-ack == 0" 2>/dev/null \
  | awk '{s=substr($1,1,8); c[s]++; if(!($3" "$5 in u)){u[$3" "$5]=1; q[s]++; U++}; N++}
         END{n=0; for(k in c){n++; if(c[k]>mx)mx=c[k]; if(q[k]>mq)mq=q[k]}
             if(n) printf "segundos=%d SYN=%d (media %.0f/s, max %d/s) | sondas distintas=%d (media %.0f/s, max %d/s) | SYN por sonda=%.2f\n", n, N, N/n, mx, U, U/n, mq, N/U; else print "sem SYN no pcap"}'
}
if [ "$1" = "--medir" ]; then medir "$2" "$3"; exit; fi
TAG=$1; P=$2; RMIN=${3:-}; RMAX=${4:-}
cd /root/testbed-d2wifi/d2-emulation
[ "$P" = zenoh ] && IPB=10.0.1 || IPB=10.0.0
python3 - wifi/pilot/campanha-$P-pilot.yaml /root/analise/$TAG.yaml "$RMIN" "$RMAX" <<"PY"
import sys, yaml
c = yaml.safe_load(open(sys.argv[1])); c["wifi_rtt_ms"] = 0.33
c["ataques"] = [a for a in c["ataques"] if a["tipo"] == "port_scan"]
for a in c["ataques"]:
    if sys.argv[3]: a["taxa_min"] = float(sys.argv[3])
    if sys.argv[4]: a["taxa_max"] = float(sys.argv[4])
yaml.safe_dump(c, open(sys.argv[2], "w"), sort_keys=False, allow_unicode=True)
PY
rm -rf wifi/runs/$TAG
ATTACKER_IMAGE=d2/attacker:scanrate WIFI_MODE=g IPB=$IPB RUNDIR=$PWD/wifi/runs/$TAG CAMPAIGN_FILE=/root/analise/$TAG.yaml PILOT=1 PILOT_MIN=2 ZENOH_UDP=0 DHCP=1 \
  NAME_PREFIX=s1- SLICE_ID=1 NO_PROCESS=1 wifi/run_wifi.sh $P "$(date -u "+%F %T")" > /root/analise/$TAG.run.log 2>&1
echo "rc=$? tag=$TAG proto=$P taxa_min=${RMIN:-livre} taxa_max=${RMAX:-livre}"
grep -E "enlace|FATIA|dropped|Traceback|Error" /root/analise/$TAG.run.log | cut -c1-120
echo "RESULTADO $TAG: $(medir wifi/runs/$TAG/capture/$P.pcap $IPB.102)"
echo "restos: netns=$(ip netns list | grep -c d2s) radios=$(ls /sys/class/ieee80211 2>/dev/null | wc -l) conteineres=$(docker ps -q | wc -l)"
echo "PILOTO_FIM $TAG"
