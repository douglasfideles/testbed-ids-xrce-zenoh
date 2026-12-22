#!/bin/bash
# Guarda do Wi-Fi REAL da máquina durante os testes com hwsim. Rodar como root.
# A VPS só tem rede pelo Wi-Fi físico e a unidade netplan-wpa-<if> não tem Restart=: se o
# wpa_supplicant do sistema morrer, a máquina some da rede para todos. Este guarda roda como
# unidade transitória do systemd (independe do SSH) e, a cada 15 s, religa o Wi-Fi real se ele
# cair e devolve o domínio regulatório original. Só observa/recupera; não altera nada em uso.
#   uso: wifi_guard.sh start | stop | status
UNIT=d2wifi-guard
IF=$(ip route show default 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}')
case "${1:-status}" in
start)
  [ -d "/sys/class/net/$IF/wireless" ] || { echo "rota padrão ($IF) não é Wi-Fi: guarda desnecessário"; exit 0; }
  iw reg get | awk '/^country/{sub(":","",$2); print $2; exit}' > /run/d2wifi-guard.reg
  systemctl is-active -q $UNIT && { echo "guarda já ativo ($IF)"; exit 0; }
  systemd-run --quiet --unit=$UNIT --description="Guarda do Wi-Fi real durante o D2-wifi" \
    /bin/bash -c "IF=$IF; REG0=\$(cat /run/d2wifi-guard.reg); bad=0
      while true; do
        if ! pgrep -f \"wpa_supplicant.*-i\$IF\" >/dev/null || iw dev \$IF link 2>/dev/null | grep -q 'Not connected'; then
          bad=\$((bad+1))
        else bad=0; fi
        if [ \$bad -ge 2 ]; then
          echo \"Wi-Fi real (\$IF) fora há \$((bad*15))s: reiniciando netplan-wpa-\$IF\"
          systemctl restart netplan-wpa-\$IF.service; networkctl reconfigure \$IF 2>/dev/null; bad=0
        fi
        R=\$(iw reg get 2>/dev/null | awk '/^country/{sub(\":\",\"\",\$2); print \$2; exit}')
        [ -n \"\$REG0\" ] && [ \"\$R\" != \"\$REG0\" ] && { echo \"regdomain \$R -> \$REG0\"; iw reg set \$REG0; }
        sleep 15
      done"
  echo "guarda ativo: interface $IF, regdomain $(cat /run/d2wifi-guard.reg)";;
stop)
  systemctl stop $UNIT 2>/dev/null; systemctl reset-failed $UNIT 2>/dev/null; rm -f /run/d2wifi-guard.reg
  echo "guarda parado";;
status)
  systemctl is-active $UNIT 2>/dev/null; journalctl -u $UNIT -n 8 --no-pager 2>/dev/null | tail -n 8;;
esac
