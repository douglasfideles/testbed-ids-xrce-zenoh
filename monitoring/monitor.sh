#!/usr/bin/env bash
# =====================================================================
# Monitor NÃO-INTRUSIVO do testbed D1 — roda no PC do pesquisador (WSL).
#
# SÓ LÊ (ssh read-only): status da captura, pcaps crescendo, rótulos, saúde
# elétrica, nós publicando e sincronização de relógio. NÃO reinicia nada e
# NÃO injeta tráfego no testbed. Como o IP do PC (192.168.0.100) é EXCLUÍDO
# do pcap (filtro BPF da captura), rodar isto NÃO contamina o dataset.
#
# Uso:
#   ./monitor.sh            # um retrato agora
#   ./monitor.sh --watch    # atualiza a cada 30s (Ctrl-C p/ sair)
#   ./monitor.sh --watch 60 # a cada 60s
# =====================================================================
set -u
PI="ssh -n -i $HOME/.ssh/raspb4private -o ConnectTimeout=6 -o BatchMode=yes dfidele@192.168.0.101"
OR="ssh -n -i $HOME/.ssh/orange_zero2w -o ConnectTimeout=6 -o BatchMode=yes douglorange@192.168.0.102"
PW="${TESTBED_SUDO_PW:?defina TESTBED_SUDO_PW no ambiente (senha de sudo do Pi/Orange; nao gravar em arquivo versionado)}"

snap() {
  echo "=========== TESTBED D1  —  $(date '+%F %T %Z') ==========="
  echo "----- Pi (.101): captura / HD / saúde -----"
  $PI "echo '$PW' | sudo -S -p '' sh -c '
        printf \"captura (systemd): %s\n\" \"\$(systemctl is-active testbed-capture)\";
        printf \"saúde elétrica   : %s\n\" \"\$(vcgencmd get_throttled)\";
        printf \"HD /mnt/capture  : \"; df -h /mnt/capture | tail -1;
        echo \"pcaps (5 últimos):\"; ls -lh --time-style=+%H:%M /mnt/capture/pcaps/*.pcap 2>/dev/null | tail -5 | awk \"{print \\\"   \\\"\\\$5, \\\$6, \\\$7}\";
        printf \"total pcaps      : %s arquivos, %s\n\" \"\$(ls /mnt/capture/pcaps/*.pcap 2>/dev/null | wc -l)\" \"\$(du -sh /mnt/capture/pcaps 2>/dev/null | cut -f1)\";
        printf \"brokers          : xrce-agent=%s zenohd=%s\n\" \"\$(systemctl is-active xrce-agent)\" \"\$(systemctl is-active zenohd)\";
     ' 2>/dev/null" 2>/dev/null
  echo "----- Nós ESP32 (amostra 4s, pacotes por IP) -----"
  $PI "echo '$PW' | sudo -S -p '' timeout 4 tcpdump -i wlan0 -nn 'udp port 8888 or tcp port 7447' 2>/dev/null \
        | grep -oE '192.168.0.10[3-9]' | sort | uniq -c | awk '{printf \"   %s  %s pkt/4s\n\", \$2, \$1}'" 2>/dev/null
  echo "----- Orange (.102): orquestrador / rótulos / relógio -----"
  $OR "P=\$(pgrep -af 'orchestrator.py' | grep -v pgrep | head -1);
       printf 'orquestrador     : %s\n' \"\${P:-PARADO}\";
       echo 'últimos rótulos  :'; tail -n 4 ~/attacks/labels.csv 2>/dev/null | sed 's/^/   /';
       cd ~/attacks && python3 -c 'import orchestrator as o; import sys
try:
    off=o.ntp_offset(\"192.168.0.101\"); print(\"relógio Orange↔Pi: %+.0f ms\" % (off*1000))
except Exception as e: print(\"relógio: medida falhou (%s)\" % e)' 2>/dev/null" 2>/dev/null
  echo "==========================================================="
}

if [ "${1:-}" = "--watch" ]; then
  while true; do clear; snap; echo "(--watch; Ctrl-C p/ sair; próximo em ${2:-30}s)"; sleep "${2:-30}"; done
else
  snap
fi
