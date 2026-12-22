echo "== unidade: _netem_args/egress_root/_curve_delay"
timeout 60 docker run -i --rm --network none --cap-add NET_ADMIN -e IFACE=lo --entrypoint python3 d2/attacker:v6 - <<'PY'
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
echo UNIT_FIM
