#!/usr/bin/env python3
"""Completa até o quadro mínimo Ethernet (60 B sem FCS) os quadros RECEBIDOS pelo ponto de captura.

Por quê: na captura física (wlan0 do Pi), todo quadro que chega ao Pi tem pelo menos 60 B (o
caminho pelo roteador completa o quadro curto com zeros), e os quadros que o próprio Pi envia
saem com o tamanho real (42 B num ARP, 54 B num ACK puro). Conferido nos pcaps do D1 (run4 e
run5): 0 quadros com menos de 60 B vindos de outros hosts; do Pi, a maioria. A captura emulada
(hwsim) entrega o tamanho real nos dois sentidos. Este passo reproduz a regra física no pcap
emulado, antes da extração de fluxos:

    quadro com MAC de origem != MAC do broker e tamanho < 60 B  ->  completado com zeros até 60 B
    quadro enviado pelo broker                                   ->  inalterado

O MAC do broker é descoberto no próprio pcap (primeiro pacote IPv4 com origem --local-ip), ou
dado em --local-mac. Só aceita pcap clássico com enlace Ethernet. Carimbos de tempo, ordem e
conteúdo dos pacotes não mudam; só o comprimento dos quadros curtos recebidos.

Uso: pad_frames.py --in x.pcap --out x.pad.pcap --local-ip 10.0.1.101 [--min 60] [--report r.json]
"""
import argparse
import json
import struct
import sys

MAGICS = {b"\xd4\xc3\xb2\xa1": "<", b"\xa1\xb2\xc3\xd4": ">", b"\x4d\x3c\xb2\xa1": "<", b"\xa1\xb2\x3c\x4d": ">"}


def find_local_mac(path: str, local_ip: bytes) -> bytes:
    with open(path, "rb") as f:
        gh = f.read(24)
        e = MAGICS[gh[:4]]
        rec = struct.Struct(e + "IIII")
        while True:
            h = f.read(16)
            if len(h) < 16:
                return b""
            _, _, caplen, _ = rec.unpack(h)
            d = f.read(caplen)
            if caplen >= 34 and d[12:14] == b"\x08\x00" and d[26:30] == local_ip:
                return d[6:12]


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--in", dest="inp", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--local-ip", default="")
    ap.add_argument("--local-mac", default="")
    ap.add_argument("--min", type=int, default=60)
    ap.add_argument("--report", default="")
    a = ap.parse_args()

    with open(a.inp, "rb") as f:
        gh = f.read(24)
    if gh[:4] not in MAGICS:
        sys.exit("não é pcap clássico: %s" % a.inp)
    e = MAGICS[gh[:4]]
    snaplen, linktype = struct.unpack(e + "II", gh[16:24])
    if linktype != 1:
        sys.exit("enlace %d não é Ethernet: %s" % (linktype, a.inp))
    if a.local_mac:
        mac = bytes.fromhex(a.local_mac.replace(":", ""))
    else:
        mac = find_local_mac(a.inp, bytes(int(x) for x in a.local_ip.split(".")))
    if len(mac) != 6:
        sys.exit("MAC do broker não encontrado (use --local-ip ou --local-mac)")

    rec = struct.Struct(e + "IIII")
    mn = a.min
    n = local = padded = truncated = added = 0
    hist = {}
    with open(a.inp, "rb", buffering=1 << 22) as f, open(a.out, "wb", buffering=1 << 22) as o:
        o.write(f.read(24))
        while True:
            h = f.read(16)
            if len(h) < 16:
                break
            ts, tf, caplen, wlen = rec.unpack(h)
            d = f.read(caplen)
            n += 1
            if d[6:12] == mac:
                local += 1
            elif wlen < mn:
                if caplen < wlen:          # quadro curto e ainda cortado pelo snaplen: não deveria existir
                    truncated += 1
                else:
                    hist[wlen] = hist.get(wlen, 0) + 1
                    added += mn - wlen
                    d = d + b"\x00" * (mn - caplen)
                    h = rec.pack(ts, tf, mn, mn)
                    padded += 1
            o.write(h)
            o.write(d)
    rep = dict(entrada=a.inp, saida=a.out, mac_broker=mac.hex(":"), quadro_minimo=mn, pacotes=n,
               enviados_pelo_broker=local, completados=padded, bytes_acrescentados=added,
               curtos_truncados_ignorados=truncated,
               completados_por_tamanho_original={str(k): v for k, v in sorted(hist.items())})
    if a.report:
        json.dump(rep, open(a.report, "w"), indent=1)
    print("pad_frames: %d pacotes, %d do broker (%s), %d completados até %d B (%s)"
          % (n, local, rep["mac_broker"], padded, mn, ", ".join("%s B: %d" % kv for kv in rep["completados_por_tamanho_original"].items())))


if __name__ == "__main__":
    main()
