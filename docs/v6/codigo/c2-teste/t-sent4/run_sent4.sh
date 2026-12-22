#!/bin/bash
# e2e: sentinela real (blocos de 20 s) + accept_v6.py chamado ANTES do bloco que contém o fim da fatia fechar
set -u
R=/root/v6-c2/repo; W=$R/d2-emulation/wifi; T=/root/v6-c2/t-sent4; rm -rf $T; mkdir -p $T/fatia/capture $T/fatia/labels
sleep 200 & VIG=$!
STALL_BLOCK_S=20 nohup setsid bash $W/sentinel_stall.sh $T/stall.jsonl $VIG > /dev/null 2>&1 < /dev/null &
sleep 3
A=$(date -u -d "+1 seconds" '+%F %T'); B=$(date -u -d "+25 seconds" '+%F %T')
printf "t0_real: '%s'\nt_end_real: '%s'\ntz_real_h: 0\n" "$A" "$B" > $T/fatia/capture/xrce.campaign.yaml
echo '{}' > $T/fatia/state.json
sleep 27   # a fatia "acabou" agora; o bloco que contém o fim ainda está aberto
echo "aceite às $(date -u +%T) (fim da fatia $B; blocos fechados até agora: $(wc -l < $T/stall.jsonl 2>/dev/null || echo 0))"
STALL_BLOCK_S=20 python3 $W/diag/accept_v6.py --rundir $T/fatia --proto xrce --stall-log $T/stall.jsonl --require-stall; echo "rc=$?"
echo "terminou às $(date -u +%T)"; python3 -c "import json;print(json.load(open('$T/fatia/ACCEPT-v6.json'))['stall'])"
python3 -c "
import json
for l in open('$T/stall.jsonl'):
    r=json.loads(l); print(' bloco', round(r['t0']), round(r['t1']), 'max', r['max_ms'], 'ge100', r['ge100'])
print(' fim da fatia', __import__('calendar').timegm(__import__('time').strptime('$B','%Y-%m-%d %H:%M:%S')))"
kill $VIG; sleep 25; cat $T/stall.sentinela.log
