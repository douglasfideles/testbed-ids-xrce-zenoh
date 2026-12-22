#!/usr/bin/env python3
"""Limpo (modo protocolo) a partir do sem-ruído, com o clean_dataset.py congelado.

O sem-ruído já tem a coluna Scenario no fim, que o clean_dataset.py leria como campo numérico inválido. Este script
manda o sem-ruído SEM a última coluna para o clean_dataset.py por um FIFO (o formato da entrada original, que não tem
Scenario), lê a saída por outro FIFO (o clean_dataset.py acrescenta a Scenario) e:
  --check <limpo de referência>  compara com um limpo existente (cabeçalho, linhas, md5 na ordem e impressão
                                 digital do multiconjunto de linhas, que não depende da ordem)
  --out <csv>                    grava o resultado
Uso: limpa_de_semruido.py --in <sem-ruido.csv> --scenario D2 --report <json> [--check ref.csv] [--out out.csv]
"""
import argparse
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import threading

CLEAN = "/root/testbed-d2wifi/processing/clean_dataset.py"
MASK = (1 << 64) - 1


def fp_lines(it):
    """md5 na ordem + soma/xor de hashes de 64 bits (multiconjunto) + contagem."""
    md5, s, x, n = hashlib.md5(), 0, 0, 0
    for ln in it:
        md5.update(ln)
        h = int.from_bytes(hashlib.blake2b(ln, digest_size=8).digest(), "little")
        s = (s + h) & MASK
        x ^= h
        n += 1
    return dict(md5_ordem=md5.hexdigest(), soma=s, xor=x, linhas=n)


def strip_last(line: bytes) -> bytes:
    # a última coluna (Scenario) é texto curto sem vírgula nem aspas (D1/D2/D3)
    body = line.rstrip(b"\n")
    i = body.rfind(b",")
    assert i > 0
    return body[:i] + b"\n"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--in", dest="inp", required=True)
    ap.add_argument("--scenario", required=True)
    ap.add_argument("--report", required=True)
    ap.add_argument("--check")
    ap.add_argument("--out")
    a = ap.parse_args()
    tmp = tempfile.mkdtemp(dir=os.path.dirname(a.report))
    fifo = os.path.join(tmp, "fifo.csv")
    fin = os.path.join(tmp, "entrada.csv")
    os.mkfifo(fifo)
    os.mkfifo(fin)
    proc = subprocess.Popen([sys.executable, CLEAN, "--in", fin, "--out", fifo, "--scenario", a.scenario,
                             "--report", a.report, "--modo", "protocolo"])

    def feed():
        with open(a.inp, "rb") as src, open(fin, "wb") as dst:
            hdr = src.readline()
            assert hdr.rstrip(b"\n").split(b",")[-1] == b"Scenario"
            dst.write(strip_last(hdr))
            for ln in src:
                dst.write(strip_last(ln))

    th = threading.Thread(target=feed, daemon=True)
    th.start()
    fo = open(a.out, "wb") if a.out else None
    lines = []

    def gen():
        with open(fifo, "rb") as f:
            hdr = f.readline()
            cols = hdr.rstrip(b"\n").split(b",")
            assert cols[-1] == b"Scenario" and b"Scenario" not in cols[:-1], cols[-3:]
            if fo:
                fo.write(hdr)
            yield hdr
            for ln in f:
                if fo:
                    fo.write(ln)
                yield ln

    res = fp_lines(gen())
    rc = proc.wait()
    th.join()
    if fo:
        fo.close()
    os.remove(fifo)
    os.remove(fin)
    os.rmdir(tmp)
    out = dict(entrada=a.inp, rc=rc, gerado=res)
    if a.check:
        with open(a.check, "rb") as f:
            out["referencia"] = fp_lines(f)
        g, r = out["gerado"], out["referencia"]
        out["igual_na_ordem"] = g["md5_ordem"] == r["md5_ordem"]
        out["igual_como_multiconjunto"] = (g["soma"], g["xor"], g["linhas"]) == (r["soma"], r["xor"], r["linhas"])
    print(json.dumps(out, indent=1))
    assert rc == 0


if __name__ == "__main__":
    main()
