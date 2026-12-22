#!/usr/bin/env python3
"""Desloca um cronograma pronto para um novo T0, sem mexer em mais nada.

Uso: python3 configs/shift_campaign.py <campanha.yaml> "<AAAA-MM-DD HH:MM:SS>" > saida.yaml

A 1ª janela passa a começar no T0 informado; ordem, classes, intervalos e parâmetros
ficam idênticos. É o que o arm_campaign.sh usa quando recebe CAMPAIGN_XRCE/CAMPAIGN_ZENOH
(réplica exata de uma coleta), em vez de regerar com gen_campaign_3d.py.
"""
import datetime as dt
import sys

import yaml

FMT = "%Y-%m-%d %H:%M:%S"


def main():
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    src, t0 = sys.argv[1], dt.datetime.strptime(sys.argv[2], FMT)
    cfg = yaml.safe_load(open(src, encoding="utf-8"))
    starts = [dt.datetime.strptime(str(a["inicio"]), FMT) for a in cfg["ataques"]]
    delta = t0 - min(starts)
    for a, s in zip(cfg["ataques"], starts):
        a["inicio"] = (s + delta).strftime(FMT)
    sys.stdout.write("# Deslocado de %s para T0=%s por shift_campaign.py (%d janelas)\n"
                     % (src.split("/")[-1], sys.argv[2], len(starts)))
    sys.stdout.write(yaml.safe_dump(cfg, sort_keys=False, allow_unicode=True))
    sys.stderr.write("%d janelas; 1a %s; ultima %s\n"
                     % (len(starts), t0.strftime(FMT), (max(starts) + delta).strftime(FMT)))


if __name__ == "__main__":
    main()
