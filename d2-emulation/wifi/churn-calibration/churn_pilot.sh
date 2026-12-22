#!/bin/bash
# Piloto das reconexões no DiscoveryFlood: 1 fatia isolada, campanha curta (rogue_publisher, discovery_flood,
# fuzzing; janelas de PILOT_MIN min, padrão 2), mesma topologia da rodada. Mede as reconexões por janela.
#   uso: [DF_DOWNLINK="2700,500,15"] [PILOT_MIN=2] churn_pilot.sh <tag> <xrce|zenoh>
TAG=$1; P=$2
cd /root/testbed-d2wifi/d2-emulation
[ "$(docker ps -q | wc -l)" = 0 ] || { echo "há contêiner rodando; abortando"; docker ps --format '{{.Names}}'; echo "PILOTO_FIM $TAG"; exit 1; }
[ "$P" = zenoh ] && IPB=10.0.1 || IPB=10.0.0
rm -rf wifi/runs/$TAG; mkdir -p wifi/runs/$TAG
python3 - "$P" wifi/runs/$TAG/campanha.yaml <<'PY'
import sys, yaml
p, out = sys.argv[1], sys.argv[2]
c = yaml.safe_load(open("wifi/pilot/campanha-%s-pilot.yaml" % p))
keep = ["rogue_publisher", "discovery_flood", "fuzzing"]
c["ataques"] = [a for k in keep for a in c["ataques"] if a["tipo"] == k][:3]
# Mesmos parâmetros de ataque da rodada real (a campanha-piloto não tem taxa_pps: sem ela a inundação sai na
# taxa máxima, satura o meio emulado e derruba a BSS; a rodada usa ~400 pps, como medido no D1).
import glob
real = yaml.safe_load(open(sorted(glob.glob("/root/runs/d2-wifi/%s/slice1/campaigns/*.yaml" % p))[0]))
for a in c["ataques"]:
    r = [x for x in real["ataques"] if x["tipo"] == a["tipo"]]
    if r:
        a.update({k: v for k, v in r[0].items() if k != "inicio"})
c["wifi_rtt_ms"] = real.get("wifi_rtt_ms", c.get("wifi_rtt_ms"))
yaml.safe_dump(c, open(out, "w"), allow_unicode=True, sort_keys=False)
print("campanha:", [(a["tipo"], a.get("taxa_pps")) for a in c["ataques"]], "wifi_rtt_ms", c.get("wifi_rtt_ms"))
PY
WIFI_MODE=g IPB=$IPB RUNDIR=$PWD/wifi/runs/$TAG CAMPAIGN_FILE=$PWD/wifi/runs/$TAG/campanha.yaml PILOT=1 PILOT_MIN=${PILOT_MIN:-2} ZENOH_UDP=0 DHCP=1 \
  NAME_PREFIX=s1- SLICE_ID=1 NO_PROCESS=1 wifi/run_wifi.sh $P "$(date -u "+%F %T")" > /root/analise/$TAG.run.log 2>&1
echo "rc=$? tag=$TAG proto=$P DF_DOWNLINK=${DF_DOWNLINK:-desligado}"
grep -E "DF_DOWNLINK|FATIA|Traceback|Error|INVALID" /root/analise/$TAG.run.log | cut -c1-420
PC=wifi/runs/$TAG/capture/$P.pcap; ls -la $PC
cat wifi/runs/$TAG/labels/labels-$P-emu.csv
if [ "$P" = xrce ]; then python3 wifi/churn-calibration/churn_medir.py $PC wifi/runs/$TAG/labels/labels-$P-emu.csv; else python3 wifi/churn-calibration/zenoh_df_medir.py $PC wifi/runs/$TAG/labels/labels-$P-emu.csv; fi
echo "restos: netns=$(ip netns list | grep -c d2s) radios=$(ls /sys/class/ieee80211 2>/dev/null | wc -l) conteineres=$(docker ps -q | wc -l)"
echo "PILOTO_FIM $TAG"
