#!/usr/bin/env python3
"""Corrige os rótulos de uma captura compacta de inundação com MAIS DE UMA classe e a separa por classe.

Problema (NetSecBed-wifi Zenoh, 06/12/2026): na captura compacta as janelas rodam coladas
(FragBomb logo depois de Timestamp etc.). O rotulador tem uma tolerância de borda e dá aos fluxos
que começam nos primeiros segundos de uma janela o rótulo da janela ANTERIOR. Com janelas coladas
de classes diferentes, os fluxos de ataque saem com o rótulo da classe vizinha, e o splice_windows.py
insere o mesmo fluxo duas vezes (na janela dele, pelo horário, e na anterior, como retardatário).

Correção, só com o que está na captura:
  - cada fluxo de ataque vai para a janela em que COMEÇA;
  - exceção, a cauda da janela anterior: fluxo que começa até --borda s depois do início da janela
    e usa uma porta do atacante já vista num fluxo que começou na janela anterior (é o fim daquela
    sessão, cortado pelo extrator); e fluxo sem porta (ICMP) que começa até --borda s do início;
  - o Attack_Type do fluxo de ataque passa a ser o da janela a que ele foi atribuído;
  - fluxo Benign fica como está, na janela em que começa.
Saída: um CSV por classe (<out-dir>/flood-<classe>.csv) só com os fluxos das janelas daquela classe,
para servir de --new ao splice_windows.py, e um relatório JSON.

Uso: fix_flood_labels.py --in <dataset.csv> --labels <labels.csv> --tz -3 --atacante 10.0.1.102 --out-dir <dir>
"""
import argparse
import collections
import csv
import datetime as dt
import json
import os

T, LAB = "bidirectional_first_seen_ms", "Attack_Type"


def to_ms(s, tz_h):
    d = dt.datetime.fromisoformat(s.strip().replace(" ", "T"))
    return int(d.replace(tzinfo=dt.timezone(dt.timedelta(hours=tz_h))).timestamp() * 1000)


ap = argparse.ArgumentParser()
ap.add_argument("--in", dest="inp", required=True)
ap.add_argument("--labels", required=True)
ap.add_argument("--tz", type=float, default=-3)
ap.add_argument("--atacante", required=True)
ap.add_argument("--borda", type=float, default=3.0)
ap.add_argument("--out-dir", required=True)
a = ap.parse_args()

W = []
with open(a.labels, newline="", encoding="utf-8") as f:
    for r in csv.DictReader(f):
        W.append(dict(ini=to_ms(r["inicio"], a.tz), fim=to_ms(r["fim"], a.tz), cls=r["rotulo"].replace("ATTACK-", "")))
W.sort(key=lambda w: w["ini"])
with open(a.inp, newline="", encoding="utf-8") as f:
    rd = csv.DictReader(f)
    header = rd.fieldnames
    rows = list(rd)
borda = int(a.borda * 1000)


def janela(t):
    """Janela em que o instante cai (a última que começou antes dele); -1 se antes da primeira com folga."""
    k = -1
    for i, w in enumerate(W):
        if t >= w["ini"]:
            k = i
    if k == -1 and t >= W[0]["ini"] - 5000:
        k = 0
    if k == len(W) - 1 and t > W[k]["fim"] + 60000:
        return -1
    return k


def porta(r):
    if r["src_ip"] == a.atacante and r["src_port"] not in ("", "0"):
        return r["src_port"]
    if r["dst_ip"] == a.atacante and r["dst_port"] not in ("", "0"):
        return r["dst_port"]
    return None


visto = collections.defaultdict(set)           # janela -> portas do atacante em fluxos que começaram nela
for r in rows:
    if r[LAB] != "Benign":
        k, p = janela(int(r[T])), porta(r)
        if k >= 0 and p and int(r[T]) - W[k]["ini"] > borda:
            visto[k].add(p)
for r in rows:                                  # fluxos novos que começam ainda dentro da borda (não são cauda)
    if r[LAB] != "Benign":
        k, p = janela(int(r[T])), porta(r)
        if k >= 0 and p and int(r[T]) - W[k]["ini"] <= borda and not (k > 0 and p in visto[k - 1]):
            visto[k].add(p)

rep = dict(janelas=len(W), fluxos=len(rows), antes=collections.Counter(), depois=collections.Counter(),
           trocas=collections.Counter(), caudas=0, fora=0)
por_classe = collections.defaultdict(list)
for r in rows:
    t = int(r[T])
    k = janela(t)
    if k < 0:
        rep["fora"] += 1
        continue
    if r[LAB] != "Benign":
        p = porta(r)
        if k > 0 and t - W[k]["ini"] <= borda and (p is None or p in visto[k - 1]):
            k -= 1
            rep["caudas"] += 1
        novo = W[k]["cls"]
        rep["antes"][r[LAB]] += 1
        rep["depois"][novo] += 1
        if novo != r[LAB]:
            rep["trocas"][f"{r[LAB]} -> {novo}"] += 1
        r[LAB] = novo
    por_classe[W[k]["cls"]].append(r)

os.makedirs(a.out_dir, exist_ok=True)
rep["arquivos"] = {}
for cls, rs in sorted(por_classe.items()):
    p = os.path.join(a.out_dir, f"flood-{cls}.csv")
    with open(p, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=header, lineterminator="\n")
        w.writeheader()
        w.writerows(rs)
    rep["arquivos"][cls] = dict(arquivo=p, fluxos=len(rs), por_rotulo=dict(collections.Counter(r[LAB] for r in rs)))
for k in ("antes", "depois", "trocas"):
    rep[k] = dict(rep[k])
with open(os.path.join(a.out_dir, "fix-flood-labels.json"), "w", encoding="utf-8") as f:
    json.dump(rep, f, ensure_ascii=False, indent=1)
print(json.dumps(rep, ensure_ascii=False, indent=1))
