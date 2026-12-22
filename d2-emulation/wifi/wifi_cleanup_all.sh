#!/bin/bash
# Limpeza GERAL do D2-wifi — só para máquina DEDICADA e só quando NENHUMA fatia está rodando
# (o lançador chama antes de cada lote). Remove tudo o que as fatias criam: contêineres mn.*,
# bridges OVS dos APs, hostapd/wmediumd, rádios hwsim, namespaces d2s* e /run/d2wifi.
# Em máquina compartilhada use wifi_cleanup.sh (restrito). Rodar como root.
if pgrep -f 'python3 .*topo_wifi.py' >/dev/null 2>&1 && [ -z "${FORCE:-}" ]; then
    echo "wifi_cleanup_all: há fatia rodando (topo_wifi.py) — não limpo. FORCE=1 para forçar."; exit 1
fi
pkill -9 -f 'python3 .*topo_wifi.py' 2>/dev/null
pkill -9 -f 'dhcp_router.py' 2>/dev/null
ids=$(docker ps -aq --filter name='^/mn\.' 2>/dev/null); [ -n "$ids" ] && docker rm -f -v $ids >/dev/null 2>&1
for br in $(ovs-vsctl list-br 2>/dev/null | grep -E '^(ap1|s[0-9]+-ap)$'); do ovs-vsctl --if-exists del-br "$br"; done
pkill -9 -x hostapd 2>/dev/null
pkill -9 -x wmediumd 2>/dev/null
sleep 1
lsmod | grep -q '^mac80211_hwsim' && { rmmod mac80211_hwsim 2>/dev/null || { sleep 2; rmmod mac80211_hwsim 2>/dev/null; }; }
for ns in $(ip netns list 2>/dev/null | awk '{print $1}' | grep -E '^d2s[0-9]+$'); do ip netns del "$ns" 2>/dev/null; done
rm -rf /run/d2wifi /var/lib/d2wifi
echo "wifi_cleanup_all: contêineres=$(docker ps -aq --filter name='^/mn\.' | wc -l) hostapd=$(pgrep -cx hostapd) wmediumd=$(pgrep -cx wmediumd) hwsim=$(lsmod | grep -c '^mac80211_hwsim') netns=$(ip netns list 2>/dev/null | grep -c '^d2s')"
