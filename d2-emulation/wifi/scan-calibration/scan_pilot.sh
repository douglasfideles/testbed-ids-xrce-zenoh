#!/bin/bash
# piloto so-scan: mede SYN/s do nmap em 1 fatia isolada. uso: scan_pilot.sh <g|n2>
MODE=$1; TAG=scan-$MODE; cd /root/testbed-d2wifi/d2-emulation
python3 - wifi/pilot/campanha-xrce-pilot.yaml /root/$TAG.yaml <<"PY"
import sys, yaml
c = yaml.safe_load(open(sys.argv[1])); c["wifi_rtt_ms"] = 0.33
c["ataques"] = [a for a in c["ataques"] if a["tipo"] == "port_scan"]
yaml.safe_dump(c, open(sys.argv[2], "w"), sort_keys=False, allow_unicode=True)
PY
rm -rf wifi/runs/$TAG
WIFI_MODE=$MODE IPB=10.0.0 RUNDIR=$PWD/wifi/runs/$TAG CAMPAIGN_FILE=/root/$TAG.yaml PILOT=1 PILOT_MIN=2 ZENOH_UDP=0 DHCP=1 \
  NAME_PREFIX=s1- SLICE_ID=1 NO_PROCESS=1 wifi/run_wifi.sh xrce "$(date -u "+%F %T")" > /root/$TAG.run.log 2>&1
echo "rc=$? modo=$MODE"; grep -E "enlace|FATIA|dropped" /root/$TAG.run.log | cut -c1-120
P=wifi/runs/$TAG/capture/xrce.pcap
tcpdump -nn -r $P "src host 10.0.0.102 and tcp[tcpflags] & tcp-syn != 0 and tcp[tcpflags] & tcp-ack == 0" 2>/dev/null | awk "{split(\$1,a,\".\"); c[a[1]]++} END{for(k in c)print k,c[k]}" | sort | awk -v m=$MODE "{n++; s+=\$2; if(\$2>x)x=\$2} END{if(n)printf \"RESULTADO modo=%s segundos=%d SYN=%d media=%.0f/s max=%d/s\n\",m,n,s,s/n,x; else print \"RESULTADO modo=\" m \" sem SYN\"}"
echo "restos: netns=$(ip netns list | grep -c d2s) radios=$(ls /sys/class/ieee80211 2>/dev/null | wc -l)"
