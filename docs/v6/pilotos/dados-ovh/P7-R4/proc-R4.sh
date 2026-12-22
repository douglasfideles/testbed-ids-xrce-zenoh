#!/bin/bash
B=/root/runs/v6/pilotos/P7
while [ ! -f $B/R4/DONE ]; do sleep 15; done
for s in X-scan-repo X-df-2700 X-df-3200 X-df-3400; do
  bash $B/bin/proc_p7.sh $B/R4 $s xrce
done
for s in X-df-2700 X-df-3200 X-df-3400; do
  python3 $B/bin/churn_medir.py $B/R4/$s/capture/xrce.pcap $B/R4/$s/labels/labels-xrce-emu.csv > $B/R4/$s/churn.txt 2>&1; echo CHURN $s $?
done
L=$B/R4/X-scan-repo
docker run --rm --cpus 2 --network none -v $B:$B -w $B --entrypoint python3 d2/analysis $B/bin/forma_scan.py --dataset $L/data-pad/dataset-xrce-emu.csv --janelas $L/labels/labels-xrce-emu.csv --broker 10.0.0.101 --out $L/forma.json > $L/forma.log 2>&1; echo FORMA-X $?
docker run --rm --cpus 1 --network none -v $B:$B -w $B --entrypoint python3 d2/analysis $B/bin/portas_broker.py $L/capture/xrce.pcap 10.0.0.101 10.0.0.102 > $L/portas.txt 2>&1; echo PORTAS-X $?
echo PROC_R4_FIM
