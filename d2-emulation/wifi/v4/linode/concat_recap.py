#!/usr/bin/env python3
"""Junta recapturas feitas em fatias diferentes (em paralelo ou em máquinas diferentes) num único
par dataset + rótulos para o splice_windows.py, que casa a i-ésima janela original com a i-ésima
recapturada e precisa de janelas que não se sobreponham no tempo.

A k-ésima recaptura tem todos os carimbos de tempo (colunas *_first_seen_ms / *_last_seen_ms e
inicio/fim dos rótulos) deslocados de k x --step-h horas. O splice desloca tudo de novo para o
horário da janela original, então esse deslocamento não aparece no dataset final.

Uso: concat_recap.py --run <dataset.csv>:<labels.csv> [--run ...] --out-data <csv> --out-labels <csv>
"""
import argparse, csv, datetime as dt, sys


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--run", action="append", required=True)
    ap.add_argument("--step-h", type=float, default=12.0)
    ap.add_argument("--out-data", required=True)
    ap.add_argument("--out-labels", required=True)
    a = ap.parse_args()
    header = lab_fields = None
    nflows = nwin = 0
    with open(a.out_data, "w", newline="", encoding="utf-8") as fd, open(a.out_labels, "w", newline="", encoding="utf-8") as fl:
        wd = csv.writer(fd); wl = None
        for k, spec in enumerate(a.run):
            data, labels = spec.split(":")
            delta = int(k * a.step_h * 3600 * 1000)
            with open(data, newline="", encoding="utf-8") as f:
                rd = csv.reader(f); h = next(rd)
                if header is None:
                    header = h; wd.writerow(h)
                elif h != header:
                    sys.exit("ERRO: cabeçalhos diferentes em %s" % data)
                tcols = [i for i, c in enumerate(h) if c.endswith(("_first_seen_ms", "_last_seen_ms"))]
                for r in rd:
                    if delta:
                        for i in tcols:
                            if r[i] not in ("", "0"):            # 0 = direção sem pacotes
                                r[i] = str(int(float(r[i])) + delta)
                    wd.writerow(r); nflows += 1
            with open(labels, newline="", encoding="utf-8") as f:
                rd = csv.DictReader(f)
                if wl is None:
                    lab_fields = rd.fieldnames
                    wl = csv.DictWriter(fl, fieldnames=lab_fields, lineterminator="\n"); wl.writeheader()
                elif rd.fieldnames != lab_fields:
                    sys.exit("ERRO: colunas de rótulo diferentes em %s" % labels)
                for r in rd:
                    for c in ("inicio", "fim"):
                        s = r[c].strip(); sep = "T" if "T" in s else " "
                        d = dt.datetime.fromisoformat(s.replace(" ", "T")) + dt.timedelta(milliseconds=delta)
                        r[c] = d.strftime("%Y-%m-%d" + sep + "%H:%M:%S")
                    wl.writerow(r); nwin += 1
            print("recaptura %d: %s (+%g h)" % (k, data, k * a.step_h))
    print("total: %d fluxos, %d janelas -> %s ; %s" % (nflows, nwin, a.out_data, a.out_labels))


if __name__ == "__main__":
    main()
