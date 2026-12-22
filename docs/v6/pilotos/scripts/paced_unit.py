# B6 (v6 fase 2): teste de unidade do _hping_paced no conteiner d2/attacker:v6, interface dummy.
# uso: python3 paced_unit.py <modulo: orch_new|orch_old> <alvo_pps> <dur_s>
# Importa o modulo SEM alterar o codigo (diferente do paced_fix.py, que trocava a condicao por exec).
import sys, importlib
sys.path.insert(0, "/b6")
o = importlib.import_module(sys.argv[1])
o._hping_paced(["hping3", "-q", "-2", "-p", "8888"], "10.9.9.2", float(sys.argv[2]), float(sys.argv[3]))
