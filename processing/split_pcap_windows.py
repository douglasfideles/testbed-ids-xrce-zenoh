#!/usr/bin/env python3
"""Corta um pcap nas fronteiras das janelas de ataque de um arquivo de rótulos.

Por quê (D3-wifi, 07/12/2026): numa captura compacta as janelas de um ataque rodam coladas. O
NFStream só fecha um fluxo depois de 15 s sem pacotes; se a ferramenta de ataque reusa a mesma
porta de origem no começo da janela seguinte, o último pacote de uma janela e o primeiro da outra
viram UM fluxo (7 a 8 % dos fluxos de DoS-Heavy). Extraindo os fluxos de cada janela de um pcap
separado, isso não acontece: nenhum fluxo atravessa a fronteira.

Com --atacante, a fronteira é ajustada para o instante em que a ferramenta de ataque recomeça: o
hping3 numera a porta de origem em sequência e volta ao início quando a janela seguinte dispara. O
rótulo marca a troca com erro de até ~1 s, e os pacotes da janela anterior que sobram depois dele
se fundiriam com os da seguinte. Procura-se, em ±--folga s do rótulo, o pacote do atacante cuja
porta de origem cai mais de 1000 em relação ao anterior sem ser a volta natural em 65535.

Saída: <out-dir>/<prefixo>.w00.pcap, .w01.pcap, ... (um por janela; o que vem antes da 1ª janela
fica no w00). Só stdlib; lê pcap clássico (micro ou nanossegundos, qualquer ordem de bytes).

Uso: split_pcap_windows.py --pcap <in.pcap> --labels <labels.csv> --tz -3 --out-dir <dir> [--rotulo ATTACK-DoS-Heavy]
"""
import argparse
import bisect
import csv
import datetime as dt
import json
import os
import struct

ap = argparse.ArgumentParser()
ap.add_argument("--pcap", required=True)
ap.add_argument("--labels", required=True)
ap.add_argument("--tz", type=float, default=0)
ap.add_argument("--rotulo", default="", help="só as janelas com este rótulo viram fronteira (vazio = todas)")
ap.add_argument("--atacante", default="", help="IP do atacante: ajusta cada fronteira ao reinício da sequência de portas")
ap.add_argument("--folga", type=float, default=5.0)
ap.add_argument("--out-dir", required=True)
a = ap.parse_args()


def to_s(s):
    d = dt.datetime.fromisoformat(s.strip().replace(" ", "T"))
    return d.replace(tzinfo=dt.timezone(dt.timedelta(hours=a.tz))).timestamp()


with open(a.labels, newline="", encoding="utf-8") as f:
    ini = sorted(to_s(r["inicio"]) for r in csv.DictReader(f) if not a.rotulo or r.get("rotulo") == a.rotulo)
assert ini, "nenhuma janela nos rótulos"
cortes = ini[1:]                                   # fronteiras = início da 2ª janela em diante
os.makedirs(a.out_dir, exist_ok=True)
pref = os.path.basename(a.pcap)[:-len(".pcap")]


def cabecalho(f):
    gh = f.read(24)
    magic = gh[:4]
    if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
        end = "<"
    elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
        end = ">"
    else:
        raise SystemExit("não é pcap clássico: " + magic.hex())
    return gh, end, (1e9 if magic in (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d") else 1e6)


ajuste = []
if a.atacante:                                      # 1ª passada: porta de origem do atacante perto de cada fronteira
    ipb = bytes(int(x) for x in a.atacante.split("."))
    perto = [[] for _ in cortes]
    with open(a.pcap, "rb") as f:
        gh, end, frac = cabecalho(f)
        rh = struct.Struct(end + "IIII")
        while True:
            h = f.read(16)
            if len(h) < 16:
                break
            s, u, incl, _ = rh.unpack(h)
            data = f.read(incl)
            t = s + u / frac
            k = bisect.bisect_left(cortes, t - a.folga)
            if k >= len(cortes) or abs(t - cortes[k]) > a.folga:
                continue
            if len(data) < 38 or data[12:14] != b"\x08\x00" or data[26:30] != ipb or data[23] not in (6, 17):
                continue
            l4 = 14 + (data[14] & 0x0F) * 4
            if len(data) >= l4 + 2:
                perto[k].append((t, int.from_bytes(data[l4:l4 + 2], "big")))
    novos = []
    for k, (c, pk) in enumerate(zip(cortes, perto)):
        cand = [pk[i][0] for i in range(1, len(pk)) if pk[i][1] < pk[i - 1][1] - 1000 and pk[i - 1][1] < 65000]
        if len(cand) == 1:
            novos.append(cand[0] - 1e-7)
            ajuste.append(dict(janela=k + 1, rotulo=c, corte=cand[0], desloc_s=round(cand[0] - c, 3), pacotes_vistos=len(pk)))
        else:
            novos.append(c)
            ajuste.append(dict(janela=k + 1, rotulo=c, corte=c, desloc_s=0.0, pacotes_vistos=len(pk), aviso=f"{len(cand)} reinícios achados; mantido o rótulo"))
    cortes = novos

with open(a.pcap, "rb") as f:
    gh, end, frac = cabecalho(f)
    outs = [open(os.path.join(a.out_dir, f"{pref}.w{i:02d}.pcap"), "wb") for i in range(len(cortes) + 1)]
    for o in outs:
        o.write(gh)
    n = [0] * len(outs)
    rh = struct.Struct(end + "IIII")
    while True:
        h = f.read(16)
        if len(h) < 16:
            break
        s, u, incl, _ = rh.unpack(h)
        data = f.read(incl)
        k = bisect.bisect_right(cortes, s + u / frac)
        outs[k].write(h)
        outs[k].write(data)
        n[k] += 1
    for o in outs:
        o.close()
rep = dict(pcap=a.pcap, janelas=len(ini), arquivos=len(outs), pacotes_por_arquivo=n, total=sum(n), ajuste=ajuste)
with open(os.path.join(a.out_dir, "split.report.json"), "w") as f:
    json.dump(rep, f, indent=1)
print(json.dumps(rep))
