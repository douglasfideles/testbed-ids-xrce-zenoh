#!/bin/bash
# testes unitários sintéticos do accept_v6.py (só stdlib, sem pcap)
ACC=/mnt/d/PROJETOS/react/Git/testbed-ids-xrce-zenoh/d2-emulation/wifi/diag/accept_v6.py
U=$(pwd)/work; rm -rf "$U"; mkdir -p "$U"
A=$(date -u -d '2026-12-11 10:00:00' +%s); B=$(date -u -d '2026-12-11 11:00:00' +%s)
mkfatia() { # $1 = dir
  mkdir -p "$1/capture" "$1/labels"
  printf "t0_real: '2026-12-11 10:00:00'\nt_end_real: '2026-12-11 11:00:00'\ntz_real_h: 0\n" > "$1/capture/xrce.campaign.yaml"
  echo '{"netns": "d2s7", "wmediumd_pid": 4242}' > "$1/state.json"
  printf 'rotulo,inicio,fim\nATTACK-Fuzzing,2026-12-11T10:20:00,2026-12-11T10:22:00\nATTACK-Scan,2026-12-11T10:40:00,2026-12-11T10:45:00\n' > "$1/labels/labels-xrce-emu.csv"
}
blk() { # t0 t1 [ev_t ev_ms]
  if [ -n "${3:-}" ]; then ev="[[$3, $4]]"; else ev="[]"; fi
  echo "{\"t0\": $1, \"t1\": $2, \"ev\": $ev}"
}
run() { echo "--- $1"; shift; "$@"; echo "rc=$?"; }

echo "=== (a) cauda"
F=$U/a1; mkfatia $F
for ((t=A-30; t<B-200; t+=60)); do blk $t $((t+60)); done > $U/a1.jsonl
run "a1: blocos até B-200, sem sentinela viva -> espera STALL_WAIT_S=3 e reprova cauda" \
  env STALL_WAIT_S=3 python3 $ACC --rundir $F --proto xrce --stall-log $U/a1.jsonl --require-stall
python3 -c "import json;print(json.load(open('$F/ACCEPT-v6.json'))['stall'])"

F=$U/a2; mkfatia $F; cp $U/a1.jsonl $U/a2.jsonl
# o bloco que contém o fim (com um evento de 130 ms 60 s antes do fim) só aparece 4 s depois do início do aceite
( sleep 4; t=$((B-200)); while [ $t -lt $((B+60)) ]; do if [ $t -le $((B-60)) ] && [ $((t+60)) -gt $((B-60)) ]; then blk $t $((t+60)) $((B-60)) 130; else blk $t $((t+60)); fi; t=$((t+60)); done >> $U/a2.jsonl ) &
run "a2: cauda chega durante a espera com 1 evento de 130 ms nos últimos 60 s -> reprova congelamento-ge100" \
  env STALL_WAIT_S=30 python3 $ACC --rundir $F --proto xrce --stall-log $U/a2.jsonl --require-stall
wait
python3 -c "import json;print(json.load(open('$F/ACCEPT-v6.json'))['stall'])"

F=$U/a3; mkfatia $F
for ((t=A-30; t<B+60; t+=60)); do blk $t $((t+60)); done > $U/a3.jsonl
run "a3: cobre tudo, sem evento -> OK sem espera" python3 $ACC --rundir $F --proto xrce --stall-log $U/a3.jsonl --require-stall
python3 -c "import json;print(json.load(open('$F/ACCEPT-v6.json'))['stall'])"

echo "=== (b) volta conjunta sem mínimo"
F=$U/b1; mkfatia $F
echo '{"sem_ataque": {"n": 1, "por_hora": 1.0, "volta_conj": 1.0}, "horas": 1}' > $U/b1.json
run "b1: 1 silêncio com volta conjunta, padrão (SIL_VOLTA_MIN_N=0) -> reprova" python3 $ACC --rundir $F --proto xrce --silence-json $U/b1.json
run "b1': mesmo com SIL_VOLTA_MIN_N=3 (proposta, depende do PREREG) -> OK" env SIL_VOLTA_MIN_N=3 python3 $ACC --rundir $F --proto xrce --silence-json $U/b1.json

echo "=== (c) descartes no Fuzzing (janela 10:20-10:22)"
FI=$(date -u -d '2026-12-11 10:20:00' +%s); FF=$(date -u -d '2026-12-11 10:22:00' +%s)
wmd() { # $1 = arquivo; amostras de 10 em 10 s de $2 a $3 com d dado por função awk
  awk -v a=$2 -v b=$3 -v fi=$FI -v ff=$FF -v modo=$4 'BEGIN{for(t=a;t<=b;t+=10){d=0;
     if(modo=="dentro" && t>fi+30) d=7;
     if(modo=="antes" ) d=5;
     printf "T %d d2s7 pid=4242 exe=/opt/wmediumd-bigbuf/wmediumd pedido=262144 rb=524288 d=%d\n", t, d}}' > $1
}
for c in "c1 $A $B nada" "c2 $A $B dentro" "c3 $((FI+60)) $B antes" "c4 $A $((FI+60)) nada"; do
  set -- $c; F=$U/$1; mkfatia $F
  for ((t=A-30; t<B+60; t+=60)); do blk $t $((t+60)); done > $U/$1.jsonl
  wmd $U/$1.wmd.log $2 $3 $4
done
run "c1: sem descarte -> OK" python3 $ACC --rundir $U/c1 --proto xrce --stall-log $U/c1.jsonl --rcvbuf 262144 --wmd-log $U/c1.wmd.log
run "c2: contador 0 -> 7 dentro da janela -> reprova netlink-descartes-fuzzing=7" python3 $ACC --rundir $U/c2 --proto xrce --stall-log $U/c2.jsonl --rcvbuf 262144 --wmd-log $U/c2.wmd.log
run "c3: 1a amostra só 60 s depois do início da janela, já com d=5 (antes: base dv[0]=5 -> 0 descartes) -> agora base 0 -> reprova =5" python3 $ACC --rundir $U/c3 --proto xrce --stall-log $U/c3.jsonl --rcvbuf 262144 --wmd-log $U/c3.wmd.log
python3 -c "import json;print(json.load(open('$U/c3/ACCEPT-v6.json'))['wmediumd'])"
run "c4: amostras param no meio da janela (wmediumd/amostrador sumiu) -> reprova sem-amostra-depois" python3 $ACC --rundir $U/c4 --proto xrce --stall-log $U/c4.jsonl --rcvbuf 262144 --wmd-log $U/c4.wmd.log
run "c5: buffer 8 MB pedido -> reprova pedido/efetivo" python3 $ACC --rundir $U/c1 --proto xrce --stall-log $U/c1.jsonl --rcvbuf 8388608 --wmd-log $U/c1.wmd.log
echo UT_FIM
