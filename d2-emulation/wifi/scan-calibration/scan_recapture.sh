#!/bin/bash
# Recaptura as 9 janelas de port_scan de um protocolo com a taxa do nmap fixada, numa fatia
# isolada (802.11g, mesmos parâmetros da rodada completa), em sequência, e processa (nfstream+rótulos).
#   uso: scan_recapture.sh <xrce|zenoh> <taxa_min> [n_janelas=9]
P=$1; RMIN=$2; N=${3:-9}; TAG=scanfix-$P
cd /root/testbed-d2wifi/d2-emulation
[ "$P" = zenoh ] && IPB=10.0.1 || IPB=10.0.0
python3 - wifi/pilot/campanha-$P-pilot.yaml /root/analise/$TAG.yaml "$RMIN" "$N" <<"PY"
import copy, sys, yaml
c = yaml.safe_load(open(sys.argv[1])); c["wifi_rtt_ms"] = 0.33
scan = [a for a in c["ataques"] if a["tipo"] == "port_scan"][0]
scan["taxa_min"] = float(sys.argv[3]); scan["duracao_min"] = 2
c["ataques"] = [copy.deepcopy(scan) for _ in range(int(sys.argv[4]))]
yaml.safe_dump(c, open(sys.argv[2], "w"), sort_keys=False, allow_unicode=True)
PY
rm -rf wifi/runs/$TAG
ATTACKER_IMAGE=d2/attacker:scanrate WIFI_MODE=g IPB=$IPB RUNDIR=$PWD/wifi/runs/$TAG CAMPAIGN_FILE=/root/analise/$TAG.yaml PILOT=1 PILOT_MIN=2 ZENOH_UDP=0 DHCP=1 \
  NAME_PREFIX=s1- SLICE_ID=1 wifi/run_wifi.sh $P "$(date -u "+%F %T")" > /root/analise/$TAG.run.log 2>&1
echo "rc=$? tag=$TAG taxa_min=$RMIN janelas=$N"
grep -E "FATIA|dropped|Traceback|Error|Attack_Type|Label:" /root/analise/$TAG.run.log | cut -c1-200
echo "rótulos: $(grep -c port_scan wifi/runs/$TAG/labels/labels-$P-emu.csv) janelas"
ls -la wifi/runs/$TAG/data/dataset-$P-emu.csv 2>/dev/null | cut -c24-
echo "RESULTADO $TAG: $(/root/analise/scan_rate_pilot.sh --medir wifi/runs/$TAG/capture/$P.pcap $IPB.102)"
echo "restos: netns=$(ip netns list | grep -c d2s) radios=$(ls /sys/class/ieee80211 2>/dev/null | wc -l) conteineres=$(docker ps -q | wc -l)"
echo "RECAPTURA_FIM $TAG"
