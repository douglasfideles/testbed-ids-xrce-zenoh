#!/bin/bash
# Watchdog de Wi-Fi do Orange (.102). Pinga o Pi (gateway/broker, sempre no ar);
# se ficar inalcançável, escala a recuperação:
#   ~3,4min sem Pi -> bounce da wlan0 + netplan apply (recupera quedas leves)
#   ~5,7min sem Pi -> REBOOT (último recurso)
# Limites acima dos 2 min de cada janela de ataque: DiscoveryFlood/DoS congestionam a
# rede e o Pi some por >60s; com bounce em 3 falhas (~68s) o watchdog cortava o
# próprio ataque (run4, 01/11 13:37, 14:38, 15:40).
# OBS honesta: o driver Unisoc (sprdwl_ng/uwe5622 SDIO) às vezes trava "duro" e só
# um corte de energia resolve — reboot pode não bastar. Isto pega as quedas leves e
# sinaliza (reboot) as graves; a prevenção real é o DoS reduzido.
PEER=192.168.0.101
BOUNCE_AT=6     # ~34 s por volta (sleep 30 + ping)
REBOOT_AT=10
FAILS=0
logger -t wifi-wd "watchdog iniciado (peer=$PEER)"
while true; do
  if ping -c2 -W3 "$PEER" >/dev/null 2>&1; then
    [ "$FAILS" -ne 0 ] && logger -t wifi-wd "Pi de volta (após $FAILS falhas)"
    FAILS=0
  else
    FAILS=$((FAILS + 1))
    logger -t wifi-wd "Pi inalcançável (falha $FAILS)"
    if [ "$FAILS" -eq "$BOUNCE_AT" ]; then
      logger -t wifi-wd "recuperação: bounce wlan0 + netplan apply"
      ip link set wlan0 down; sleep 3; ip link set wlan0 up
      netplan apply 2>/dev/null; sleep 12
    elif [ "$FAILS" -ge "$REBOOT_AT" ]; then
      logger -t wifi-wd "recuperação falhou -> REBOOT"
      sync; systemctl reboot
    fi
  fi
  sleep 30
done
