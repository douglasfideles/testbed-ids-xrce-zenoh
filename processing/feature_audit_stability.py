#!/usr/bin/env python3
"""Stability checks over docs/feature-audit/computed/feature_scores_all.csv.

Reads only the output of analyze_feature_importance.py (no dataset access) and
writes four CSVs next to it:
  robust_by_attack.csv     features with median score >= 0.70 and worst >= 0.65
                           over every corpus where the attack has >= 20 flows;
  rank_agreement.csv       Spearman of the 57-feature ranking and top-10 overlap
                           between corpora (D1-D2, D1-D3, D2-D3), per attack and
                           protocol, plus how many features are saturated (>= .99);
  family_gap_d1_d2.csv     best score per feature family in D1 and D2;
  sign_flips.csv           features whose score differs by >= 0.30 between D1
                           and D2 for the same attack and protocol.
"""

from __future__ import annotations

import argparse
from pathlib import Path

import pandas as pd
from scipy.stats import spearmanr


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--dir", type=Path, default=Path("docs/feature-audit/computed"))
    args = ap.parse_args()
    s = pd.read_csv(args.dir / "feature_scores_all.csv")
    per_attack = s[s["attack"] != "ALL_ATTACKS"]

    robust = (
        per_attack.groupby(["attack", "feature", "family"])
        .agg(median_score=("score", "median"), worst=("score", "min"),
             best=("score", "max"), corpora=("score", "size"),
             directions=("direction", lambda x: ";".join(sorted(set(x)))))
        .reset_index()
    )
    robust = robust[(robust.median_score >= 0.70) & (robust.worst >= 0.65)]
    robust.sort_values(["attack", "median_score", "worst"],
                       ascending=[True, False, False]).to_csv(
        args.dir / "robust_by_attack.csv", index=False)

    rows = []
    for attack in sorted(s["attack"].unique()):
        for proto in ("xrce", "zenoh"):
            by = {
                sc: s[(s.attack == attack) & (s.protocol == proto) & (s.scenario == sc)]
                .set_index("feature")["score"]
                for sc in ("D1", "D2", "D3")
            }
            for x, y in (("D1", "D2"), ("D1", "D3"), ("D2", "D3")):
                if by[x].empty or by[y].empty:
                    continue
                common = by[x].index.intersection(by[y].index)
                rho = spearmanr(by[x][common], by[y][common]).correlation
                top_x = set(by[x].nlargest(10).index)
                top_y = set(by[y].nlargest(10).index)
                rows.append({
                    "attack": attack, "protocol": proto, "pair": f"{x}-{y}",
                    "spearman": round(float(rho), 3),
                    "top10_overlap": len(top_x & top_y),
                    "saturated_x": int((by[x] >= 0.99).sum()),
                    "saturated_y": int((by[y] >= 0.99).sum()),
                })
    pd.DataFrame(rows).to_csv(args.dir / "rank_agreement.csv", index=False)

    d12 = per_attack[per_attack.scenario.isin(["D1", "D2"])]
    fam = (d12.groupby(["attack", "protocol", "family", "scenario"])["score"]
           .max().unstack().reset_index())
    fam["gap_d1_minus_d2"] = fam["D1"] - fam["D2"]
    fam.round(3).to_csv(args.dir / "family_gap_d1_d2.csv", index=False)

    wide = d12.pivot_table(index=["attack", "protocol", "feature"],
                           columns="scenario",
                           values=["score", "median_benign", "median_attack"])
    wide.columns = [f"{a}_{b}" for a, b in wide.columns]
    wide = wide.reset_index()
    wide["gap_d1_minus_d2"] = wide["score_D1"] - wide["score_D2"]
    flips = wide[wide["gap_d1_minus_d2"].abs() >= 0.30]
    flips.reindex(flips["gap_d1_minus_d2"].abs().sort_values(ascending=False).index) \
        .round(3).to_csv(args.dir / "sign_flips.csv", index=False)
    print(f"wrote stability CSVs to {args.dir}")


if __name__ == "__main__":
    main()
