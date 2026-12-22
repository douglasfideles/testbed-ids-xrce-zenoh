#!/usr/bin/env python3
"""Rank the 57 flow features directly from D1/D2/D3.

The script streams each CSV and retains a deterministic uniform priority sample
per attack class. It never uses identifiers, absolute timestamps, scenario,
slice, addresses, ports, nDPI metadata, or labels as predictors.

For every scenario/protocol and for every attack-vs-benign comparison it reports:
  - directionless univariate ROC effect: abs(2*AUC - 1), in [0, 1];
  - two-sample KS statistic, in [0, 1];
  - median direction and values.

The discriminative score is the mean of ROC effect and KS. This is an
association ranking, not a causal claim and not a substitute for a grouped
multivariate classifier.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
from pathlib import Path

import numpy as np
import pandas as pd
from scipy.stats import ks_2samp, rankdata


SCENARIOS = ("D1", "D2", "D3")
PROTOCOLS = ("xrce", "zenoh")
# Release v2 (17/11/2026): D1 and D2 live in datasets-limpos/D1|D2; the v2 D3 is the
# 36-hour campaign in datasets-limpos/D3-36h (same files as limpo_D3_v2.zip).
# datasets-limpos/D3 is the old 3-hour D3 and must not be used.
SCENARIO_DIRS = {"D1": "D1", "D2": "D2", "D3": "D3-36h"}


def feature_columns(header: list[str]) -> list[str]:
    durations = [c for c in header if c.endswith("_duration_ms")]
    flags = [
        c for c in header
        if any(c.endswith(f"_{flag}_packets") for flag in
               ("syn", "cwr", "ece", "urg", "ack", "psh", "rst", "fin"))
    ]
    volumes = [
        c for c in header
        if c.endswith(("_packets", "_bytes")) and c not in flags
    ]
    packet_sizes = [
        c for c in header
        if c.endswith(("_min_ps", "_mean_ps", "_stddev_ps", "_max_ps"))
    ]
    piat = [c for c in header if c.endswith("_piat_ms")]
    cols = durations + volumes + packet_sizes + piat + flags
    if len(cols) != 57 or len(set(cols)) != 57:
        raise ValueError(f"expected 57 unique flow features, found {len(cols)}")
    return cols


def family(name: str) -> str:
    if name.endswith("_duration_ms"):
        return "duration"
    if name.endswith(("_min_ps", "_mean_ps", "_stddev_ps", "_max_ps")):
        return "packet_size"
    if name.endswith("_piat_ms"):
        return "inter_arrival"
    if any(name.endswith(f"_{flag}_packets") for flag in
           ("syn", "cwr", "ece", "urg", "ack", "psh", "rst", "fin")):
        return "tcp_flags"
    return "volume"


def file_seed(path: Path, base_seed: int) -> int:
    digest = hashlib.blake2b(str(path).encode(), digest_size=8).digest()
    return base_seed ^ int.from_bytes(digest, "little")


def priority_sample(path: Path, features: list[str], cap: int, chunk_size: int,
                    seed: int) -> tuple[pd.DataFrame, dict[str, int]]:
    usecols = features + ["Attack_Type"]
    rng = np.random.default_rng(file_seed(path, seed))
    kept: dict[str, pd.DataFrame] = {}
    totals: dict[str, int] = {}

    for chunk in pd.read_csv(path, usecols=usecols, chunksize=chunk_size,
                             low_memory=False):
        chunk["__priority"] = rng.random(len(chunk))
        for label, part in chunk.groupby("Attack_Type", sort=False):
            label = str(label)
            totals[label] = totals.get(label, 0) + len(part)
            if label in kept:
                part = pd.concat((kept[label], part), ignore_index=True)
            if len(part) > cap:
                part = part.nsmallest(cap, "__priority", keep="first")
            kept[label] = part

    if not kept:
        raise ValueError(f"no rows read from {path}")
    sample = pd.concat(kept.values(), ignore_index=True).drop(columns="__priority")
    return sample, totals


def auc_value(benign: np.ndarray, attack: np.ndarray) -> float:
    values = np.concatenate((benign, attack))
    ranks = rankdata(values, method="average")
    n0, n1 = len(benign), len(attack)
    rank_sum_attack = ranks[n0:].sum()
    return float((rank_sum_attack - n1 * (n1 + 1) / 2) / (n0 * n1))


def compare(sample: pd.DataFrame, features: list[str], scenario: str,
            protocol: str, attack_name: str) -> list[dict[str, object]]:
    benign_df = sample[sample["Attack_Type"] == "Benign"]
    if attack_name == "ALL_ATTACKS":
        attack_df = sample[sample["Attack_Type"] != "Benign"]
    else:
        attack_df = sample[sample["Attack_Type"] == attack_name]
    if len(benign_df) < 20 or len(attack_df) < 20:
        return []

    rows: list[dict[str, object]] = []
    for col in features:
        benign = benign_df[col].to_numpy(dtype=float, copy=False)
        attack = attack_df[col].to_numpy(dtype=float, copy=False)
        benign = benign[np.isfinite(benign)]
        attack = attack[np.isfinite(attack)]
        if len(benign) < 20 or len(attack) < 20:
            continue
        auc = auc_value(benign, attack)
        auc_effect = abs(2.0 * auc - 1.0)
        ks = float(ks_2samp(benign, attack, method="asymp").statistic)
        med_b = float(np.median(benign))
        med_a = float(np.median(attack))
        if med_a > med_b:
            direction = "higher"
        elif med_a < med_b:
            direction = "lower"
        else:
            direction = "same_median"
        rows.append({
            "scenario": scenario,
            "protocol": protocol,
            "attack": attack_name,
            "feature": col,
            "family": family(col),
            "n_benign": len(benign),
            "n_attack": len(attack),
            "auc": auc,
            "auc_effect": auc_effect,
            "ks": ks,
            "score": (auc_effect + ks) / 2.0,
            "median_benign": med_b,
            "median_attack": med_a,
            "direction": direction,
        })
    return rows


def aggregate(scores: pd.DataFrame, attack: str | None = None) -> pd.DataFrame:
    data = scores if attack is None else scores[scores["attack"] == attack]
    grouped = data.groupby(["attack", "feature", "family"], as_index=False).agg(
        median_score=("score", "median"),
        min_score=("score", "min"),
        max_score=("score", "max"),
        median_auc_effect=("auc_effect", "median"),
        median_ks=("ks", "median"),
        corpora=("score", "size"),
        directions=("direction", lambda x: ";".join(sorted(set(x)))),
    )
    grouped["rank"] = grouped.groupby("attack")["median_score"].rank(
        method="min", ascending=False
    ).astype(int)
    return grouped.sort_values(["attack", "rank", "feature"])


def fmt(x: float) -> str:
    return f"{x:.3f}"


def write_report(out_dir: Path, samples: pd.DataFrame, scores: pd.DataFrame,
                 global_rank: pd.DataFrame, attack_rank: pd.DataFrame,
                 cap: int) -> None:
    lines = [
        "# Importância discriminativa calculada diretamente nos datasets",
        "",
        "Esta análise foi calculada sobre D1, D2 e D3 para XRCE-DDS e Zenoh. "
        "Ela usa as 57 features numéricas de duração, volume, tamanho, intervalo "
        "e flags. Identificadores, endereços, portas, timestamps absolutos, cenário, "
        "fatia, metadados nDPI e rótulos não entram como preditores.",
        "",
        f"Amostragem uniforme determinística por classe, limitada a {cap:,} fluxos "
        "por classe e corpus. O escore é a média entre `abs(2*AUC-1)` e a "
        "estatística KS. Ambos variam de 0 a 1. O resultado mede associação "
        "discriminativa univariada, não causalidade nem importância condicional "
        "num modelo multivariado.",
        "",
        "## Contagem das amostras",
        "",
        "| Cenário | Protocolo | Classe | Linhas no dataset | Amostra |",
        "|---|---|---|---:|---:|",
    ]
    for r in samples.sort_values(["scenario", "protocol", "attack"]).itertuples():
        lines.append(f"| {r.scenario} | {r.protocol} | {r.attack} | {r.total:,} | {r.sample:,} |")

    top = global_rank[global_rank["attack"] == "ALL_ATTACKS"].head(15)
    lines += [
        "",
        "## Ranking agregado: qualquer ataque contra benigno",
        "",
        "| Rank | Feature | Família | Escore mediano | Pior corpus | Melhor corpus | Direções |",
        "|---:|---|---|---:|---:|---:|---|",
    ]
    for r in top.itertuples():
        lines.append(
            f"| {r.rank} | `{r.feature}` | {r.family} | {fmt(r.median_score)} | "
            f"{fmt(r.min_score)} | {fmt(r.max_score)} | {r.directions} |"
        )

    lines += ["", "## Top 8 por ataque", ""]
    for attack in sorted(a for a in attack_rank["attack"].unique()
                         if a != "ALL_ATTACKS"):
        lines += [f"### {attack}", "", "| Rank | Feature | Família | Escore mediano | Direções |",
                  "|---:|---|---|---:|---|"]
        for r in attack_rank[attack_rank["attack"] == attack].head(8).itertuples():
            lines.append(
                f"| {r.rank} | `{r.feature}` | {r.family} | "
                f"{fmt(r.median_score)} | {r.directions} |"
            )
        lines.append("")

    lines += [
        "## Como interpretar",
        "",
        "- Feature com escore alto e `min_score` alto separa ataque de benigno em "
        "todos os corpora avaliados.",
        "- Feature alta apenas no agregado pode estar identificando uma classe "
        "volumétrica e falhar nas demais; por isso o ranking por ataque é o principal.",
        "- Direções diferentes entre corpora indicam instabilidade ou mistura de "
        "subcomportamentos.",
        "- Tamanhos de pacote exigem ablação por causa de padding Ethernet, TCP "
        "timestamp e SPDP.",
        "- Flags TCP são interpretáveis para Zenoh/TCP, mas podem ser constantes "
        "em XRCE-DDS/UDP.",
        "- Antes de publicar, o grupo deve confirmar o mecanismo causal de cada "
        "feature e executar classificação com split agrupado por janela.",
        "",
        "## Arquivos",
        "",
        "- `feature_scores_all.csv`: todas as comparações por corpus e ataque.",
        "- `feature_ranking_global.csv`: ranking agregado de qualquer ataque.",
        "- `feature_ranking_by_attack.csv`: rankings específicos por classe.",
        "- `sample_counts.csv`: população e amostra por corpus/classe.",
        "- `analysis-config.json`: parâmetros da execução.",
    ]
    (out_dir / "RESULTADOS.md").write_text("\n".join(lines) + "\n", encoding="utf-8")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", type=Path, default=Path("."))
    ap.add_argument("--out", type=Path,
                    default=Path("docs/feature-audit/computed"))
    ap.add_argument("--cap-per-class", type=int, default=6000)
    ap.add_argument("--chunk-size", type=int, default=120000)
    ap.add_argument("--seed", type=int, default=20261123)
    args = ap.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)

    first = args.root / "datasets-limpos/D1/dataset-xrce.csv"
    with first.open(newline="", encoding="utf-8") as f:
        features = feature_columns(next(csv.reader(f)))

    score_rows: list[dict[str, object]] = []
    sample_rows: list[dict[str, object]] = []
    for scenario in SCENARIOS:
        for protocol in PROTOCOLS:
            path = (args.root / "datasets-limpos" / SCENARIO_DIRS[scenario]
                    / f"dataset-{protocol}.csv")
            print(f"sampling {scenario}/{protocol}: {path}", flush=True)
            sample, totals = priority_sample(
                path, features, args.cap_per_class, args.chunk_size, args.seed
            )
            observed = sample["Attack_Type"].value_counts().to_dict()
            for attack, total in totals.items():
                sample_rows.append({
                    "scenario": scenario,
                    "protocol": protocol,
                    "attack": attack,
                    "total": total,
                    "sample": int(observed.get(attack, 0)),
                })
            attacks = sorted(a for a in totals if a != "Benign")
            score_rows.extend(compare(
                sample, features, scenario, protocol, "ALL_ATTACKS"
            ))
            for attack in attacks:
                score_rows.extend(compare(
                    sample, features, scenario, protocol, attack
                ))
            print(f"done {scenario}/{protocol}: {len(sample):,} sampled rows", flush=True)

    scores = pd.DataFrame(score_rows)
    samples = pd.DataFrame(sample_rows)
    global_rank = aggregate(scores[scores["attack"] == "ALL_ATTACKS"])
    attack_rank = aggregate(scores[scores["attack"] != "ALL_ATTACKS"])

    scores.to_csv(args.out / "feature_scores_all.csv", index=False)
    global_rank.to_csv(args.out / "feature_ranking_global.csv", index=False)
    attack_rank.to_csv(args.out / "feature_ranking_by_attack.csv", index=False)
    samples.to_csv(args.out / "sample_counts.csv", index=False)
    config = {
        "scenarios": list(SCENARIOS),
        "scenario_dirs": SCENARIO_DIRS,
        "release": "v2",
        "protocols": list(PROTOCOLS),
        "features": features,
        "feature_count": len(features),
        "cap_per_class": args.cap_per_class,
        "chunk_size": args.chunk_size,
        "seed": args.seed,
        "score": "mean(abs(2*AUC-1), KS)",
    }
    (args.out / "analysis-config.json").write_text(
        json.dumps(config, indent=2) + "\n", encoding="utf-8"
    )
    write_report(args.out, samples, scores, global_rank, attack_rank,
                 args.cap_per_class)
    print(f"wrote results to {args.out}", flush=True)


if __name__ == "__main__":
    main()
