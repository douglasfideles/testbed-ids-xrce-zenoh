#!/usr/bin/env python3
"""Avalia o D3 cortado aos três nós (D3r) contra o D1-r2 inteiro."""
import hashlib
import json
import os
import sys
from pathlib import Path

import numpy as np

sys.path.insert(0, "/root/testbed-d2wifi/processing")
import transfer_xai as T

CT = Path("/root/ctx/research/contexto-temporal")
sys.path.insert(0, str(CT))
import harness as H

H.PREP = T.ROOT / "xai" / "prep-ctx-v6"
MOD = CT / "dos-scan-diag" / "mods" / "ds_taxa_so_origem.py"
TRAIN = "D3-wifi-v6f-n3"
TARGET = "D1-r2"
SEEDS = [20261123, 1, 2, 3, 4]
CAP = 20000
N_BOOT = 500


def main():
    outdir = Path(os.environ["OUT"])
    outdir.mkdir(parents=True, exist_ok=True)
    mod = H.load_idea(MOD)
    train = H.Scen(mod, TRAIN, "xrce", rules=False)
    target = H.Scen(mod, TARGET, "xrce", rules=False)
    assert train.cols == target.cols
    classes = sorted(set(np.unique(train.label)) | set(np.unique(target.label)))
    codigo = {c: i for i, c in enumerate(classes)}
    y_train = np.array([codigo[c] for c in train.label], dtype=np.int32)
    y_target = np.array([codigo[c] for c in target.label], dtype=np.int32)
    rows = []
    for seed in SEEDS:
        itr = train.rows("", "train", CAP, seed)
        ite = target.rows("", "all", None, seed)
        for modelo in ["xgb", "rf"]:
            fit, present = H.fit(modelo, seed, train.X(itr), y_train[itr])
            pred = H.predict(fit, present, target.X(ite))
            score = H.scores(y_target[ite], pred, target.jan[ite], classes, N_BOOT)
            rows.append(
                dict(
                    celula=f"{TRAIN}->{TARGET}",
                    modelo=modelo,
                    semente=seed,
                    n_treino=int(len(itr)),
                    n_teste=int(len(ite)),
                    n_df_pred_benign=int(
                        np.sum(
                            (target.label[ite] == "DiscoveryFlood")
                            & (np.array(classes)[pred] == "Benign")
                        )
                    ),
                    **score,
                )
            )

    result = {
        "analise": "D3r (D3-wifi-v6f-n3) com 19 features de contexto",
        "posterior": True,
        "sementes": SEEDS,
        "cap_por_janela": CAP,
        "split_seed": T.SPLIT_SEED,
        "win_gap_ms": T.WIN_GAP_MS,
        "classes": classes,
        "sha256_script": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        "avaliacoes": rows,
    }
    (outdir / "xrce_contexto_d3r.json").write_text(
        json.dumps(result, ensure_ascii=False, indent=1), encoding="utf-8"
    )
    print("D3R_CONTEXTO_FIM", len(rows))


if __name__ == "__main__":
    main()
