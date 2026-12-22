#!/bin/bash
# Teste do c3-discpoison (v6) na Linode (host de ANALISE; nenhuma captura de dataset aqui).
# Rede docker de teste isolada (bridge c3dp, 172.31.253.0/24): "broker" .101 roda a sonda,
# "atacante" .102 roda o orquestrador com 1 janela de DP (campanha-teste-dp.yaml, 45 s em --pilot).
# tcpdump no bridge do host. O atacante perde a rota default (como a estação Wi-Fi da emulação):
# com rota default o responder do binário entra em laço com o próprio broadcast (artefato do teste).
# Variantes:
#   v6   : DISCPOISON_NO_RESPONDER=1 + sonda --fisico           -> esperado 12 x 70 B + 12 ICMP 3/3 (98 B), 0 UDP da 7400
#   v5   : sem a variável            + sonda sem opções          -> igual à v5: 47 B + 106 B de resposta
#   zero : DISCPOISON_NO_RESPONDER=0 + sonda sem opções          -> igual à v5 ("0" = desligado)
#   orig : sem a variável            + sonda .orig-v6 (v5 pura)  -> referência da v5
set -u
D=/root/v6-c3/teste; cd $D
IMG=d2/attacker:unified          # orquestrador montado por cima (-v), sem construir imagem
docker network create --subnet 172.31.253.0/24 c3dp >/dev/null
BR=br-$(docker network inspect -f '{{.Id}}' c3dp | cut -c1-12)
for TAG in v6 v5 zero orig; do
  case $TAG in
    v6)   ENVF="-e DISCPOISON_NO_RESPONDER=1"; PROBER=discpoison_prober.py; PF="--fisico" ;;
    v5)   ENVF="";                            PROBER=discpoison_prober.py; PF="" ;;
    zero) ENVF="-e DISCPOISON_NO_RESPONDER=0"; PROBER=discpoison_prober.py; PF="" ;;
    orig) ENVF="";                            PROBER=discpoison_prober.py.orig-v6; PF="" ;;
  esac
  rm -f cap-$TAG.pcap labels-$TAG.csv orq-$TAG.log prober-$TAG.log
  tcpdump -i $BR -U -w cap-$TAG.pcap 'not ip6' >/dev/null 2>&1 & TP=$!
  sleep 1
  docker run -d --rm --name c3dp-att --network c3dp --ip 172.31.253.102 --cpus 1 --cap-add NET_ADMIN $ENVF \
     -e IFACE=eth0 -v $D:/t -v $D/orchestrator_emu.py:/opt/orchestrator_emu.py:ro \
     --entrypoint bash $IMG -c "ip route del default; python3 -u /opt/orchestrator_emu.py /t/campanha-teste-dp.yaml --labels /t/labels-$TAG.csv --pilot --pilot-min 0.75 > /t/orq-$TAG.log 2>&1" >/dev/null
  sleep 3
  timeout 120 docker run --rm --name c3dp-brk --network c3dp --ip 172.31.253.101 --cpus 1 -v $D:/t \
     --entrypoint python3 $IMG -u /t/$PROBER --campaign /t/campanha-teste-dp.yaml --attacker 172.31.253.102 \
     --port 7400 --n 12 --pilot $PF > prober-$TAG.log 2>&1
  for i in $(seq 1 60); do docker inspect c3dp-att >/dev/null 2>&1 || break; sleep 1; done
  docker rm -f c3dp-att >/dev/null 2>&1
  sleep 1; kill $TP; wait $TP 2>/dev/null
  echo "== $TAG (env: ${ENVF:-nenhuma}; sonda: $PROBER $PF)"; cat prober-$TAG.log
  grep -E "discovery_poison|INÍCIO|FIM" orq-$TAG.log
  tcpdump -nn -e -r cap-$TAG.pcap 'udp port 7400 or icmp' 2>/dev/null | \
     sed -E 's/^[0-9:.]+ //; s/[0-9a-f:]{17} > [0-9a-f:]{17}, //; s/ethertype IPv4 \(0x0800\), //; s/\.[0-9]+ >/ >/; s/port [0-9]+ unreach/port N unreach/' | \
     sort | uniq -c
  echo "   pcap: $(stat -c %s cap-$TAG.pcap) B, md5 $(md5sum < cap-$TAG.pcap | cut -c1-32)"
done
docker network rm c3dp >/dev/null
echo TESTE_C3_FIM
