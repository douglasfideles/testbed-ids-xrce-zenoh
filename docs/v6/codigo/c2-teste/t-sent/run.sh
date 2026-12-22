#!/bin/bash
T=/root/v6-c2/t-sent; W=/root/v6-c2/repo/d2-emulation/wifi
rm -f $T/stall*; ip netns add d2s99 2>/dev/null
ip netns exec d2s99 env WMD_NL_RCVBUF=262144 python3 $T/fake_wmd.py 262144 100 & FP=$!
sleep 1; WP=$(pgrep -x wmediumd | head -1); echo "fake wmediumd pid=$WP ns=$(ip netns identify $WP)"
A=$(date -u "+%F %T"); sleep 70 & SP=$!
STALL_BLOCK_S=20 WMD_SAMPLE_S=2 bash $W/sentinel_stall.sh $T/stall.jsonl $SP &
sleep 1
STALL_BLOCK_S=20 bash $W/sentinel_stall.sh $T/stall.jsonl $SP; echo "segunda sentinela rc=$? (esperado: já ativa)"
wait $SP; B=$(date -u "+%F %T"); sleep 25
R=$T/fatia; rm -rf $R; mkdir -p $R/capture $R/labels
printf "t0_real: %s\ntz_real_h: 0\nt_end_real: %s\n" "'$A'" "'$B'" > $R/capture/xrce.campaign.yaml
echo "{\"netns\": \"d2s99\", \"wmediumd_pid\": $WP}" > $R/state.json
FI=$(date -u -d "$A 20 sec" "+%F %T"); FF=$(date -u -d "$A 40 sec" "+%F %T")
printf "inicio,fim,protocolo,tipo,ferramenta,alvo,porta,rotulo\n%s,%s,xrce,fuzzing,x,y,,ATTACK-Fuzzing\n" "$FI" "$FF" > $R/labels/labels-xrce-emu.csv
cat $R/capture/xrce.campaign.yaml; wc -l $T/stall.jsonl $T/stall.wmd.log; tail -2 $T/stall.wmd.log; cat $T/stall.sentinela.log
echo "--- positivo (rcvbuf 262144)"; python3 $W/diag/accept_v6.py --rundir $R --proto xrce --stall-log $T/stall.jsonl --require-stall --rcvbuf 262144 --wmd-log $T/stall.wmd.log; echo rc=$?
echo "--- negativo (rcvbuf 8388608)"; python3 $W/diag/accept_v6.py --rundir $R --proto xrce --stall-log $T/stall.jsonl --rcvbuf 8388608 --wmd-log $T/stall.wmd.log; echo rc=$?
echo "--- sem sentinela + require"; python3 $W/diag/accept_v6.py --rundir $R --proto xrce --stall-log $T/nao-existe.jsonl --require-stall; echo rc=$?
kill $FP 2>/dev/null; wait; ip netns del d2s99; echo "netns: $(ip netns list | grep -c d2s99)"; echo SENT_FIM
