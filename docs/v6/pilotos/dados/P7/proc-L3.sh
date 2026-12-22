#!/bin/bash
B=/root/runs/v6/pilotos/P7
bash $B/bin/proc_p7.sh $B/L3 Z-scan-repo zenoh
bash $B/bin/proc_p7.sh $B/L3 X-scan-repo-v xrce
L=$B/L3/X-scan-repo-v
docker run --rm --cpus 2 --network none -v $B:$B -w $B --entrypoint python3 d2/analysis $B/bin/forma_scan.py --dataset $L/data-pad/dataset-xrce-emu.csv --janelas $L/labels/labels-xrce-emu.csv --broker 10.0.0.101 --out $L/forma.json > $L/forma.log 2>&1; echo FORMA-X $?
docker run --rm --cpus 1 --network none -v $B:$B -w $B --entrypoint python3 d2/analysis $B/bin/portas_broker.py $L/capture/xrce.pcap 10.0.0.101 10.0.0.102 > $L/portas.txt 2>&1; echo PORTAS-X $?
echo PROC_L3_FIM
