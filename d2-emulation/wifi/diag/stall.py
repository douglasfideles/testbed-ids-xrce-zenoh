#!/usr/bin/env python3
"""Detector de congelamento do host (laço de sleep de 5 ms; atraso extra = pausa do host).

Cópia de docs/problemas-v5/diag-0812/stall.py (md5 cf8c4c67..., guardada como stall.py.orig-v6),
com acréscimos para a sentinela da v6 (sentinel_stall.sh). As chaves do original saem iguais
(host, seg, iter, max_ms, 20-100, 100-200, 200-500, >=500, por_min_ge100); as novas são:
  t0, t1      instante (epoch, s) de início e fim do bloco;
  50-100, ge50, ge100   contagens de eventos >= 50 ms e >= 100 ms;
  ev          lista [epoch_s, ms] de cada evento >= 50 ms (para atribuir o evento a uma fatia).
uso: stall.py [duração_s]   (padrão 300, como o original)
"""
import json
import socket
import sys
import time

dur = float(sys.argv[1]) if len(sys.argv) > 1 else 300
t0w = time.time()
t_end = time.monotonic() + dur
ev = []
n = 0
mx = 0
ev50 = []
while time.monotonic() < t_end:
    a = time.monotonic()
    time.sleep(0.005)
    d = (time.monotonic() - a - 0.005) * 1000
    n += 1
    mx = max(mx, d)
    if d > 20:
        ev.append(round(d, 1))
        if d >= 50:
            ev50.append([round(time.time(), 3), round(d, 1)])
b = lambda lo, hi: sum(1 for x in ev if lo <= x < hi)
out = dict(host=socket.gethostname(), seg=dur, iter=n, max_ms=round(mx, 1),
           **{"20-100": b(20, 100), "100-200": b(100, 200), "200-500": b(200, 500), ">=500": b(500, 1e9)},
           por_min_ge100=round(sum(1 for x in ev if x >= 100) / (dur / 60), 2))
out.update({"t0": round(t0w, 3), "t1": round(time.time(), 3), "50-100": b(50, 100),
            "ge50": sum(1 for x in ev if x >= 50), "ge100": sum(1 for x in ev if x >= 100), "ev": ev50})
print(json.dumps(out), flush=True)
