import sys, re, time, subprocess, signal, inspect
sys.path.insert(0, "/opt"); import orchestrator_emu as o
src = inspect.getsource(o._hping_paced)
src = src.replace("        sent += n\n", "        sent += n\n        print('blk iu=%d run=%.2f nh=%s n=%s over_us=%.0f want=%.0f' % (iu, run, nh, n, over*1e6, want), flush=True)\n")
ns = dict(o.__dict__); exec(src, ns)
ns["_hping_paced"](["hping3", "-q", "-2", "-p", "8888"], "10.9.9.2", 1770.0, 30)
