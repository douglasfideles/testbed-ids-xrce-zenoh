#!/usr/bin/env python3
"""Resumo de saúde do host num intervalo: stall.py (jsonl) + vps_stats.sh (txt).
  resumo_saude.py <stall.jsonl> <stats.txt> <t0_epoch> <t1_epoch> [data_utc AAAA-MM-DD]
Blocos de stall contados se t0 do bloco >= t0-1 e t1 do bloco <= t1+61 (cobertura reportada);
eventos >= 50 ms contados pelo instante. vps_stats: linhas com hora dentro de [t0, t1]."""
import sys, json, datetime
st, sv, t0, t1 = sys.argv[1], sys.argv[2], float(sys.argv[3]), float(sys.argv[4])
day = sys.argv[5] if len(sys.argv) > 5 else datetime.datetime.fromtimestamp(t0, datetime.timezone.utc).strftime("%Y-%m-%d")
bl = [json.loads(l) for l in open(st) if l.strip().startswith("{")]
bl = [b for b in bl if b["t1"] > t0 and b["t0"] < t1]
cov = sum(min(b["t1"], t1) - max(b["t0"], t0) for b in bl) / (t1 - t0) if bl else 0
ev = [e for b in bl for e in b.get("ev", []) if t0 <= e[0] <= t1]
mx = max([b["max_ms"] for b in bl] or [0])
def q(v, p):
    if not v: return None
    v = sorted(v); k = (len(v) - 1) * p / 100.0; i = int(k)
    return round(v[i] + (v[min(i + 1, len(v) - 1)] - v[i]) * (k - i), 2)
cpu, stl, ram = [], [], []
for l in open(sv):
    f = l.split()
    if len(f) < 5 or f[0] == "ts": continue
    t = datetime.datetime.strptime(day + " " + f[0], "%Y-%m-%d %H:%M:%S").replace(tzinfo=datetime.timezone.utc).timestamp()
    if t0 <= t <= t1:
        cpu.append(float(f[1])); stl.append(float(f[2])); ram.append(float(f[4]))
out = dict(intervalo_s=round(t1 - t0), blocos=len(bl), cobertura=round(cov, 3), max_ms=mx,
           ev_ge50=sum(1 for e in ev if e[1] >= 50), ev_ge100=sum(1 for e in ev if e[1] >= 100),
           ev_ge20_blocos=sum(b.get("20-100", 0) for b in bl), eventos=ev,
           amostras_stats=len(cpu), cpu_p50=q(cpu, 50), cpu_p95=q(cpu, 95), cpu_max=max(cpu or [0]),
           steal_p95=q(stl, 95), steal_max=max(stl or [0]), ram_max_mb=max(ram or [0]))
print(json.dumps(out))
