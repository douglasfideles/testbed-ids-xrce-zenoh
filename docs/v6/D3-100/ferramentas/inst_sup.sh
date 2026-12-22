#!/bin/bash
set -u
P=$1; T=/root/runs/v6/D3-100; H=$T/ferramentas
md5sum $H/supervisor_d3100.sh $H/c5_nlbuf.py | cut -c1-12
{ crontab -l 2>/dev/null | grep -v '^#' | grep -v supervisor_d3100
  echo "*/15 * * * * bash $H/supervisor_d3100.sh $P > /dev/null 2>&1"
  echo "@reboot sleep 120; bash $H/supervisor_d3100.sh $P > /dev/null 2>&1"; } > /tmp/cron.new
crontab /tmp/cron.new && rm /tmp/cron.new
echo "--- crontab:"; crontab -l | grep -v '^#'
nohup setsid bash $H/supervisor_d3100.sh $P > /dev/null 2>&1 < /dev/null &
sleep 90
echo "--- log:"; tail -6 $T/supervisor-$P.log
echo "--- proc:"; pgrep -af '[w]ifi_round.sh' | cut -c1-200 | head -3
echo "--- round:"; head -4 /root/runs/v6/d3-$P-n100/round.log 2>&1; echo "rmem_max=$(sysctl -n net.core.rmem_max)"
