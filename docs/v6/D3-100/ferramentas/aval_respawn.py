#!/usr/bin/env python3
"""Critério do piloto RESPAWN (docs/v6/D3-100/RESPAWN-XRCE.md, escrito antes do piloto).
uso: aval_respawn.py <taxa_min.txt> <labels.csv> <N>
Nós ativos por minuto = IPs de nó (exceto .101 broker e .102 atacante) com pacote IP no minuto, menos 2
(infraestrutura vista em toda fatia saudável: gateway .1 e o próprio broker em outra pilha; 102 = 100 + 2).
PASSA se: (R1) nos 3 últimos minutos completos, ativos >= N-2; (R2) nenhum trecho > 10 min seguidos com
ativos <= N/10 (rede morta); (R3) em todo minuto que começa >= 8 min depois do fim de um ataque e antes
do próximo ataque, ativos >= N-5."""
import sys, csv, datetime as dt
taxa, lab, N = sys.argv[1], sys.argv[2], int(sys.argv[3])
import os
FIM = int(os.environ.get('NOS_FIM_MIN', N - 2)); POS = int(os.environ.get('NOS_POS_MIN', N - 5)); GAP = int(os.environ.get('NOS_POS_GAP_S', 480))
rows = []
for ln in open(taxa):
    p = ln.split()
    if len(p) < 9 or p[1] != 'brk': continue
    # nbrk = IPs (fora broker e atacante) que mandaram pacote ao broker .101 no minuto; sem a coluna, nsrc-2
    rows.append((p[0], int(p[14]) if len(p) >= 15 and p[13] == 'nbrk' else int(p[8]) - 2))
def ts(s): return dt.datetime.fromisoformat(s)
L = [(ts(r['inicio']), ts(r['fim'])) for r in csv.DictReader(open(lab, newline=''))]
day = L[0][0].date() if L else dt.date.today()
M = [(dt.datetime.fromisoformat(h) if 'T' in h else dt.datetime.combine(day, dt.time.fromisoformat(h)), a) for h, a in rows]
if len(M) < 20:
    print("SEM DADOS: %d minutos em %s" % (len(M), taxa)); sys.exit(2)
full = M[1:-1]
r1 = all(a >= FIM for _, a in full[-3:])
run = best = 0
for _, a in full:
    run = run + 1 if a <= N // 10 else 0; best = max(best, run)
r2 = best <= 10
bad = []
for t, a in full:
    prev = [f for i, f in L if f <= t]; nxt = [i for i, f in L if i > t]
    if prev and (t - max(prev)).total_seconds() >= GAP and (not nxt or (min(nxt) - t).total_seconds() >= 60) \
       and not any(i <= t <= f for i, f in L):
        if a < POS: bad.append((t.strftime('%H:%M'), a))
r3 = not bad
print("ativos/min:", " ".join(str(a) for _, a in M))
print("R1 fim>=%d: %s (%s) | R2 morta<=10min: %s (max %d) | R3 pos-ataque>=%d: %s %s" %
      (FIM, r1, [a for _, a in full[-3:]], r2, best, POS, r3, bad[:10]))
print("VEREDITO", "PASSA" if (r1 and r2 and r3) else "REPROVA")
