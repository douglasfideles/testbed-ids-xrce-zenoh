#!/bin/bash
# Teste do orquestrador v6 (c1) num contêiner isolado (--network none, IFACE=lo, alvo 127.0.0.1).
set -u
cd /root/v6-c1/teste
sed 's/10\.0\.1\.101/127.0.0.1/g' campanha-teste-dos-zenoh.yaml > camp-lo.yaml
python3 - <<'PY'
import yaml
c = yaml.safe_load(open("camp-lo.yaml"))
for k in ("wifi_rtt_jitter_ms", "wifi_rtt_dist", "dos_delay_curve"):
    c.pop(k, None)
open("camp-lo-v5.yaml", "w").write(yaml.safe_dump(c, sort_keys=False, allow_unicode=True))
PY
INNER='
cd /t
python3 -u /opt/orchestrator_emu.py /t/$CAMP --labels /t/labels-$TAG.csv --pilot --pilot-min 0.1 > /t/orq-$TAG.log 2>&1 &
P=$!
while kill -0 $P 2>/dev/null; do echo "$(date +%T.%N | cut -c1-12) $(tc qdisc show dev lo | tr "\n" " ")"; sleep 0.5; done > /t/tc-$TAG.log
wait $P; echo "rc=$?" >> /t/orq-$TAG.log
'
for TAG in v6 v5; do
  CAMP=camp-lo.yaml; [ $TAG = v5 ] && CAMP=camp-lo-v5.yaml
  rm -f labels-$TAG.csv
  timeout 200 docker run --rm --network none --cap-add NET_ADMIN --cpus 1 -e IFACE=lo -e CAMP=$CAMP -e TAG=$TAG \
     -v /root/v6-c1/teste:/t --entrypoint bash d2/attacker:v6 -c "$INNER"
  echo "== $TAG: orquestrador"; cat orq-$TAG.log
  echo "== $TAG: qdisc distintas em lo durante a rodada"; cut -d" " -f2- tc-$TAG.log | sed "s/refcnt [0-9]*//" | sort | uniq -c
  echo "== $TAG: rótulos"; cat labels-$TAG.csv
done
echo "== unidade: _netem_args/egress_root/_curve_delay"
timeout 60 docker run --rm --network none --cap-add NET_ADMIN -e IFACE=lo --entrypoint python3 d2/attacker:v6 - <<'PY'
import sys; sys.path.insert(0, "/opt")
import subprocess as sp
import orchestrator_emu as o
show = lambda: sp.run(["tc", "qdisc", "show", "dev", "lo"], capture_output=True, text=True).stdout.strip().replace("\n", " | ")
for args in [("", 0.33), ("", 0.33, 0.8, "paretonormal"), ("", 3.0, 1.0, "normal"), ("", 3.0, 1.0, "pareto"),
             ("", 3.0, 1.0, "uniform"), ("", 0.0, 0.5, ""), ("2mbit", 0.33, 0.8, "normal"), ("2mbit", 0.33),
             ("", 3.0, 0.0, "normal"), ("", 3.0, 1.0, "gauss"), ("", 0.0)]:
    ok = o.egress_root(*args); print("egress_root%r -> %s :: %s" % (args, ok, show()))
pts = o._parse_curve("477:2.4,1797:3.1")
print("curva", pts, [(p, round(o._curve_delay(pts, p), 4)) for p in (100, 477, 1000, 1797, 3000)])
print("curva lista", o._parse_curve([[1797, 3.1], [477, 2.4]]), "dict", o._parse_curve([{"pps": 477, "ms": 2.4}]))
o._CFG = {"wifi_rtt_ms": 0.33}
print("sem chaves v6 ->", o._dos_netem({"taxa_pps_efetiva": 1797}))
o._CFG = {"wifi_rtt_ms": 0.33, "wifi_rtt_jitter_ms": 0.8}
print("só jitter ->", o._dos_netem({"taxa_pps_efetiva": 1797}))
o._CFG = {"wifi_rtt_ms": 0.33, "dos_delay_curve": [[477, 2.4], [1797, 3.1]]}
print("só curva H ->", o._dos_netem({"taxa_pps_efetiva": 1797}), "L ->", o._dos_netem({"taxa_pps_efetiva": 477}), "sem efetiva ->", o._dos_netem({"taxa_pps": 1000}))
PY
echo TESTE_C1_FIM
