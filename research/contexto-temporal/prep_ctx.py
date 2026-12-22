#!/usr/bin/env python3
"""Preparo para o estudo de contexto temporal: o MESMO split por janela do transfer_xai.py + tempo, IPs, MACs e portas.

Saída: <dados>/xai/prep-ctx/<cen>_<proto>.parquet com
  features base (33 no XRCE-DDS, 57 no Zenoh), Attack_Type, janela, split,
  t_start, t_end (ms, int64), src_ip, dst_ip, src_mac, dst_mac (inteiros: código dentro do cenário, NUNCA usar
  como feature), src_port, dst_port, l4 (6 = TCP, 17 = UDP), rede (fatia do emulado; 0 no físico: cada fatia é
  uma rede própria, com MACs próprios, e o contexto temporal não atravessa fatias).

O split vem de transfer_xai.prep_one refeito numa pasta própria (xai/prep-ctx/_base): mesma semente e mesma
regra do preparo oficial, sem tocar em xai/prep e sem depender de um prep antigo na máquina.
<dados> = variável ANALYSIS_ROOT (nas VMs: /root/analise) ou a raiz do repositório.

Uso: prep_ctx.py D1 D2-wifi D1-r2 D3-wifi [--protos xrce zenoh] [--force]
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

import numpy as np
import pandas as pd
import pyarrow.csv as pacsv

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1] / "processing"))
import transfer_xai as tx  # noqa: E402

DATA = tx.ROOT
OUT = DATA / "xai" / "prep-ctx"
tx.PREP = OUT / "_base"
EXTRA = ["src_ip", "dst_ip", "src_mac", "dst_mac", "src_port", "dst_port", "protocol",
         "bidirectional_first_seen_ms", "bidirectional_last_seen_ms", "Attack_Type"]


def csv_path(scen: str, proto: str) -> Path:
    return DATA / f"datasets-{tx.FAMILY}" / scen / f"dataset-{proto}.csv"


def codes(a: pd.Series, b: pd.Series):
    idx = pd.Index(pd.unique(pd.concat([a, b]).astype(str)))
    return idx.get_indexer(a.astype(str)).astype(np.int32), idx.get_indexer(b.astype(str)).astype(np.int32), len(idx)


def prep(scen: str, proto: str) -> dict:
    t0 = time.time()
    src = csv_path(scen, proto)
    base_p = tx.PREP / f"{scen}_{proto}.parquet"
    # NetSecBed: cada janela real tem fluxos longos no início e os de fim de sessão ~120 s depois; com o
    # intervalo padrão de 60 s a janela real vira duas. 150 s é o valor das análises publicadas do NetSecBed.
    tx.WIN_GAP_MS = 150_000 if scen.startswith(("D1-proto", "NetSecBed")) else 60_000
    tx.prep_one(scen, proto, force=base_p.exists() and base_p.stat().st_mtime < src.stat().st_mtime)
    base = pd.read_parquet(base_p)
    hdr = src.open().readline().strip().split(",")
    cols = EXTRA + (["fatia"] if "fatia" in hdr else [])
    ex = pacsv.read_csv(src, convert_options=pacsv.ConvertOptions(include_columns=cols)).to_pandas()
    assert len(ex) == len(base), f"{scen}_{proto}: {len(ex)} linhas no CSV, {len(base)} no prep"
    assert (ex["Attack_Type"].astype(str).to_numpy() == base["Attack_Type"].astype(str).to_numpy()).all()
    assert (ex["src_port"].to_numpy() == base["src_port"].to_numpy()).all()
    assert (ex["dst_port"].to_numpy() == base["dst_port"].to_numpy()).all()
    base["src_ip"], base["dst_ip"], n_ip = codes(ex["src_ip"], ex["dst_ip"])
    base["src_mac"], base["dst_mac"], n_mac = codes(ex["src_mac"], ex["dst_mac"])
    base["rede"] = ex["fatia"].to_numpy().astype(np.int32) if "fatia" in ex else np.int32(0)
    base["l4"] = ex["protocol"].to_numpy().astype(np.int16)
    base["t_start"] = ex["bidirectional_first_seen_ms"].to_numpy().astype(np.int64)
    base["t_end"] = ex["bidirectional_last_seen_ms"].to_numpy().astype(np.int64)
    assert (base["t_end"] >= base["t_start"]).all()
    OUT.mkdir(parents=True, exist_ok=True)
    base.to_parquet(OUT / f"{scen}_{proto}.parquet", index=False)
    info = dict(cenario=scen, protocolo=proto, linhas=len(base), ips=n_ip, macs=n_mac,
                redes=int(base.rede.nunique()), horas=round((base.t_end.max() - base.t_start.min()) / 3.6e6, 1),
                fluxos_por_classe=base.Attack_Type.value_counts().to_dict(),
                janelas=json.loads((tx.PREP / f"{scen}_{proto}.json").read_text())["janelas_por_classe"],
                segundos=round(time.time() - t0))
    (OUT / f"{scen}_{proto}.json").write_text(json.dumps(info, ensure_ascii=False, indent=1))
    return info


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("scenarios", nargs="+")
    ap.add_argument("--protos", nargs="+", default=tx.PROTOS)
    ap.add_argument("--force", action="store_true")
    a = ap.parse_args()
    for s in a.scenarios:
        for p in a.protos:
            if not csv_path(s, p).exists():
                tx.log(f"prep-ctx {s}_{p}: sem CSV nesta máquina, pulando")
                continue
            if (OUT / f"{s}_{p}.parquet").exists() and not a.force:
                tx.log(f"prep-ctx {s}_{p}: já existe")
                continue
            i = prep(s, p)
            tx.log(f"prep-ctx {s}_{p}: {i['linhas']} linhas, {i['ips']} IPs, {i['macs']} MACs, {i['redes']} redes, "
                   f"{i['horas']} h ({i['segundos']} s)")


if __name__ == "__main__":
    main()
