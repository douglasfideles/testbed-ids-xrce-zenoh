#!/bin/bash
# Limpeza RESTRITA ao que o D2-wifi cria — para máquina COMPARTILHADA. Rodar como root.
# NÃO usar `mn -c`: ele faz `killall ping`, apaga /tmp/*.log e /tmp/*.out de QUALQUER usuário
# e remove todo contêiner com o rótulo do containernet.
# Remove só: contêineres mn.<nome> do experimento, a bridge OVS do AP, o hostapd/wmediumd que o
# mn-wifi subiu, os shells de nó do mininet, os rádios hwsim e os .apconf/.staconf do diretório.
# Não toca em: wpa_supplicant do sistema, interface Wi-Fi real, ifb, /tmp, processos de terceiros.
BASES="${WIFI_NODES:-ap1 ap br n1 n2 n3 atk broker node1 node2 node3 attacker sta1 sta2 sta3 d1 d2}"
# prefixos de fatia (s1-, s2-, ...) + sem prefixo. PFX_LIST pode ser passado; senão varre os mn.* existentes.
PFXS="${PFX_LIST:-}"
if [ -z "$PFXS" ]; then
  PFXS=$(docker ps -a --format '{{.Names}}' 2>/dev/null | sed -n 's/^mn\.\(s[0-9]\+-\).*/\1/p' | sort -u)
fi
for pfx in "" $PFXS; do
  for n in $BASES; do
    docker rm -f "mn.${pfx}${n}" >/dev/null 2>&1 || true
    ovs-vsctl --if-exists del-br "${pfx}${n}" 2>/dev/null || true
  done
done
pkill -9 -f 'hostapd.*\.apconf' 2>/dev/null || true      # só o hostapd do mn-wifi (usa <ap>-wlanN.apconf)
pkill -9 -x wmediumd 2>/dev/null || true
pkill -9 -f 'mininet:(ap1|broker|node[0-9]|attacker|sta[0-9]|d[0-9])' 2>/dev/null || true
pkill -9 -f 'wpa_supplicant -B -Dnl80211' 2>/dev/null || true   # padrão do mn-wifi; não casa com o do sistema
for i in $(ip -o link show 2>/dev/null | grep -oE '(ap1|sta[0-9]+|broker|node[0-9]+|attacker)-(wlan|eth|mp)[0-9]+' | sort -u); do
  ip link del "$i" 2>/dev/null || true
done
if lsmod | grep -q '^mac80211_hwsim'; then rmmod mac80211_hwsim 2>/dev/null || true; fi
rm -f ./*.apconf ./*.staconf ./*.nodeParams 2>/dev/null || true
# domínio regulatório: devolve ao que estava antes (gravado pelo wifi_guard.sh), se mudou
REG0=$(cat /run/d2wifi-guard.reg 2>/dev/null)
REG1=$(iw reg get 2>/dev/null | awk '/^country/{sub(":","",$2); print $2; exit}')
[ -n "$REG0" ] && [ "$REG0" != "$REG1" ] && iw reg set "$REG0" 2>/dev/null || true
exit 0
