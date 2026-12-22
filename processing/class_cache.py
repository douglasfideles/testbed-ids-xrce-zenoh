#!/usr/bin/env python3
"""Lê UMA vez cada dataset (CSV de 1-3 GB no D:, lento) e guarda um cache pequeno.

Para cada (família, cenário, protocolo) grava analysis-cache/<família>/<cenário>-<proto>/
(sample.csv.gz + stats.json: formato portátil entre versões de pandas, serve no Colab) com:
  sample       amostra uniforme determinística de até --cap fluxos por classe (classes
               menores que o teto entram INTEIRAS), com as 57 features, endereços, portas,
               protocolo e o papel do fluxo (flowroles.add_roles);
  totals       contagem exata de fluxos por classe;
  role_stats   contagem exata de fluxos, pacotes e bytes por (classe, papel);
  minps        histograma exato de {src2dst,dst2src,bidirectional}_min_ps por classe
               (prova do padding de 60 B e do timestamp TCP sem depender da amostra);
  meta         arquivo de origem, tamanho, mtime, teto, semente.

O cache é reaproveitado enquanto o CSV não mudar de tamanho. Toda a análise
(analyze_d2_variant.py) roda só sobre os caches.

Uso:
  class_cache.py --scenario D1 D2 D2-wifi [--family sem-ruido limpos] [--proto xrce zenoh]
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import sys
import time
from collections import Counter, defaultdict
from pathlib import Path

import numpy as np
import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parent))
from flowroles import META_COLS, add_roles, feature_columns  # noqa: E402

ROOT = Path(os.environ.get("ANALYSIS_ROOT") or Path(__file__).resolve().parent.parent)
CACHE = ROOT / "analysis-cache"
MINPS = ("src2dst_min_ps", "dst2src_min_ps", "bidirectional_min_ps")


def dataset_path(family: str, scenario: str, proto: str) -> Path:
    return ROOT / f"datasets-{family}" / scenario / f"dataset-{proto}.csv"


def cache_path(family: str, scenario: str, proto: str) -> Path:
    return CACHE / family / f"{scenario}-{proto}"


def save(data: dict, family: str, scenario: str, proto: str) -> None:
    cp = cache_path(family, scenario, proto)
    cp.mkdir(parents=True, exist_ok=True)
    data["sample"].to_csv(cp / "sample.csv.gz", index=False, compression={"method": "gzip", "compresslevel": 5})
    stats = dict(
        meta=data["meta"], totals=data["totals"], report=data.get("report"),
        role_stats={f"{c}|{r}": v for (c, r), v in data["role_stats"].items()},
        minps={cls: {col: {str(k): int(n) for k, n in cnt.items()} for col, cnt in d.items()}
               for cls, d in data["minps"].items()})
    tmp = cp / "stats.json.tmp"
    tmp.write_text(json.dumps(stats, ensure_ascii=False, indent=1), encoding="utf-8")
    tmp.replace(cp / "stats.json")          # stats.json por último = cache completo


def load_stats(family: str, scenario: str, proto: str) -> dict:
    st = json.loads((cache_path(family, scenario, proto) / "stats.json").read_text(encoding="utf-8"))
    st["role_stats"] = {tuple(k.split("|", 1)): v for k, v in st["role_stats"].items()}
    st["minps"] = {cls: {col: {float(k): n for k, n in cnt.items()} for col, cnt in d.items()}
                   for cls, d in st["minps"].items()}
    return st


def load(family: str, scenario: str, proto: str) -> dict:
    st = load_stats(family, scenario, proto)
    st["sample"] = pd.read_csv(cache_path(family, scenario, proto) / "sample.csv.gz", low_memory=False,
                               dtype={"src_ip": str, "dst_ip": str, "src_mac": str, "dst_mac": str,
                                      "Attack_Type": str, "papel": str})
    return st


def exists(family: str, scenario: str, proto: str) -> bool:
    cp = cache_path(family, scenario, proto)
    return (cp / "stats.json").exists() and (cp / "sample.csv.gz").exists()


def is_fresh(family: str, scenario: str, proto: str, cap: int) -> bool:
    """Cache em dia = existe e o CSV de origem não mudou (tamanho + mtime). Sem o CSV de
    origem (caso do Colab, que recebe só o cache dos cenários de referência) o cache vale."""
    if not exists(family, scenario, proto):
        return False
    dp = dataset_path(family, scenario, proto)
    if not dp.exists():
        return True
    meta = load_stats(family, scenario, proto)["meta"]
    st = dp.stat()
    return meta["size"] == st.st_size and meta["cap"] >= cap


REPORT_KEYS = ("fluxos_entrada", "fluxos_limpo", "classes_entrada", "classes_limpo",
               "removidos_por_motivo", "mantidos_por_regra")


def read_report(family: str, scenario: str, proto: str) -> dict | None:
    """Resumo do relatório de clean_dataset.py (o que a limpeza removeu, ex.: DHCP), se existir."""
    rp = dataset_path(family, scenario, proto).with_suffix(".report.json")
    if not rp.exists():
        return None
    r = json.loads(rp.read_text(encoding="utf-8"))
    return {k: r[k] for k in REPORT_KEYS if k in r}


def attach_report(family: str, scenario: str, proto: str) -> bool:
    """Acrescenta o relatório de limpeza a um cache antigo, sem reler o CSV."""
    sj = cache_path(family, scenario, proto) / "stats.json"
    st = json.loads(sj.read_text(encoding="utf-8"))
    if st.get("report") is not None:
        return False
    rep = read_report(family, scenario, proto)
    if rep is None:
        return False
    st["report"] = rep
    sj.write_text(json.dumps(st, ensure_ascii=False, indent=1), encoding="utf-8")
    return True


def build(family: str, scenario: str, proto: str, cap: int, seed: int, chunk: int) -> dict:
    path = dataset_path(family, scenario, proto)
    with path.open(newline="", encoding="utf-8") as f:
        header = next(csv.reader(f))
    feats = feature_columns(header)
    meta_cols = [c for c in META_COLS if c in header]
    missing = [c for c in ("protocol", "src_ip", "dst_ip", "src_port", "dst_port", "Attack_Type")
               if c not in header]
    if missing:
        raise SystemExit(f"{path}: faltam colunas {missing}")
    digest = hashlib.blake2b(f"{family}/{scenario}/{proto}".encode(), digest_size=8).digest()
    rng = np.random.default_rng(seed ^ int.from_bytes(digest, "little"))

    kept: dict[str, pd.DataFrame] = {}
    totals: Counter = Counter()
    role_stats: dict = defaultdict(lambda: np.zeros(3, dtype=np.int64))
    minps: dict = defaultdict(lambda: {c: Counter() for c in MINPS})
    rows = 0
    t0 = time.time()
    for ch in pd.read_csv(path, usecols=feats + meta_cols, chunksize=chunk, low_memory=False,
                          dtype={"src_ip": str, "dst_ip": str, "src_mac": str, "dst_mac": str,
                                 "Attack_Type": str}):
        rows += len(ch)
        ch["papel"] = add_roles(ch, proto, scenario)
        ch["__prio"] = rng.random(len(ch))
        g = ch.groupby(["Attack_Type", "papel"], sort=False).agg(
            n=("protocol", "size"), pk=("bidirectional_packets", "sum"),
            by=("bidirectional_bytes", "sum"))
        for (cls, role), r in g.iterrows():
            role_stats[(cls, role)] += np.array([r.n, r.pk, r.by], dtype=np.int64)
        for cls, part in ch.groupby("Attack_Type", sort=False):
            totals[cls] += len(part)
            for c in MINPS:
                minps[cls][c].update(part[c].value_counts().to_dict())
            if cls in kept:
                part = pd.concat((kept[cls], part), ignore_index=True)
            if len(part) > cap:
                part = part.nsmallest(cap, "__prio", keep="first")
            kept[cls] = part
        if rows % (chunk * 10) == 0:
            print(f"    {rows:,} linhas, {time.time() - t0:.0f}s", flush=True)
    if not kept:
        raise SystemExit(f"{path}: nenhuma linha")
    sample = pd.concat(kept.values(), ignore_index=True).drop(columns="__prio")
    st = path.stat()
    return dict(
        meta=dict(path=str(path.relative_to(ROOT)), size=st.st_size, mtime=int(st.st_mtime),
                  cap=cap, seed=seed, rows=rows, family=family, scenario=scenario, proto=proto,
                  features=feats, seconds=round(time.time() - t0)),
        sample=sample,
        report=read_report(family, scenario, proto),
        totals=dict(totals),
        role_stats={k: dict(n=int(v[0]), packets=int(v[1]), bytes=int(v[2]))
                    for k, v in role_stats.items()},
        minps={cls: {c: dict(cnt) for c, cnt in d.items()} for cls, d in minps.items()},
    )


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--scenario", nargs="+", required=True)
    ap.add_argument("--family", nargs="+", default=["sem-ruido", "limpos"],
                    choices=["sem-ruido", "limpos"])
    ap.add_argument("--proto", nargs="+", default=["xrce", "zenoh"], choices=["xrce", "zenoh"])
    ap.add_argument("--cap", type=int, default=20000)
    ap.add_argument("--seed", type=int, default=20261202)
    ap.add_argument("--chunk", type=int, default=200000)
    ap.add_argument("--force", action="store_true")
    a = ap.parse_args()
    faltou = 0
    for sc in a.scenario:
        for fam in a.family:
            for pr in a.proto:
                tag = f"{fam}/{sc}/{pr}"
                dp = dataset_path(fam, sc, pr)
                if not a.force and is_fresh(fam, sc, pr, a.cap):
                    extra = " (+ relatório de limpeza)" if attach_report(fam, sc, pr) else ""
                    print(f"ok     {tag}: cache em dia{extra}", flush=True)
                    continue
                if not dp.exists():
                    print(f"FALTA  {tag}: sem cache e sem {dp.relative_to(ROOT)}", flush=True)
                    faltou += 1
                    continue
                print(f"lendo  {tag} ({dp.stat().st_size / 1e9:.2f} GB)", flush=True)
                data = build(fam, sc, pr, a.cap, a.seed, a.chunk)
                save(data, fam, sc, pr)
                print(f"feito  {tag}: {data['meta']['rows']:,} fluxos, amostra "
                      f"{len(data['sample']):,}, {data['meta']['seconds']}s", flush=True)
    sys.exit(1 if faltou else 0)


if __name__ == "__main__":
    main()
