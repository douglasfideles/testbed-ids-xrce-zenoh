import sys, inspect
sys.path.insert(0, "/opt"); import orchestrator_emu as o
src = inspect.getsource(o._hping_paced)
old = "normal = abs(run - chunk) < 0.3 and nh and 0.7 * exp <= nh <= 1.4 * exp"
assert old in src
# proposta: o teto da contagem "normal" é a taxa com atraso por pacote ZERO (o máximo físico do -i pedido),
# não 1,4x a taxa com o palpite atual; o piso continua 0,7x (pega travadas)
src = src.replace(old, "normal = abs(run - chunk) < 0.3 and nh and 0.7 * exp <= nh <= 1.05 * run / (iu / 1e6)")
src = src.replace("        sent += n\n", "        sent += n\n        print('blk iu=%d nh=%s over_us=%.0f want=%.0f' % (iu, nh, over*1e6, want), flush=True)\n")
ns = dict(o.__dict__); exec(src, ns)
ns["_hping_paced"](["hping3", "-q", "-2", "-p", "8888"], "10.9.9.2", float(sys.argv[1]), 60)
