#!/usr/bin/env python3
"""Avalia XRCE com as 13 taxas, removendo as 6 features de vínculo IP--MAC."""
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
TREINOS = ["D1-v6", "D2-wifi-v6f", "D3-wifi-v6f"]
TARGET = "D1-r2"
SEEDS = [20261123, 1, 2, 3, 4]
CAP = 20000
N_BOOT = 500


def main():
    outdir = Path(os.environ["OUT"])
    outdir.mkdir(parents=True, exist_ok=True)
    mod = H.load_idea(MOD)
    nomes = TREINOS + [TARGET]
    cenarios = {nome: H.Scen(mod, nome, "xrce", rules=False) for nome in nomes}
    keep = [
        i for i, nome in enumerate(cenarios[TARGET].cols) if not nome.startswith("vinc_")
    ]
    assert len(keep) == 13, (len(keep), cenarios[TARGET].cols)
    for sc in cenarios.values():
        assert [sc.cols[i] for i in keep] == [cenarios[TARGET].cols[i] for i in keep]

    classes = sorted({c for sc in cenarios.values() for c in np.unique(sc.label)})
    codigo = {c: i for i, c in enumerate(classes)}
    y = {
        nome: np.array([codigo[c] for c in sc.label], dtype=np.int32)
        for nome, sc in cenarios.items()
    }

    def x(nome, idx):
        sc = cenarios[nome]
        return np.hstack([sc.base[idx], sc.fv[idx][:, keep]])

    rows = []
    for treino in TREINOS:
        for seed in SEEDS:
            itr = cenarios[treino].rows("", "train", CAP, seed)
            ite = cenarios[TARGET].rows("", "all", None, seed)
            for modelo in ["xgb", "rf"]:
                fit, present = H.fit(modelo, seed, x(treino, itr), y[treino][itr])
                pred = H.predict(fit, present, x(TARGET, ite))
                score = H.scores(
                    y[TARGET][ite], pred, cenarios[TARGET].jan[ite], classes, N_BOOT
                )
                f1 = score["f1_classe"]
                rows.append(
                    dict(
                        celula=f"{treino}->{TARGET}",
                        modelo=modelo,
                        semente=seed,
                        n_treino=int(len(itr)),
                        macro_sem_mitm=float(
                            np.mean([v for classe, v in f1.items() if classe != "MitM"])
                        ),
                        **score,
                    )
                )

    result = {
        "analise": "33 features de fluxo + 13 taxas; 6 vinc_* removidas",
        "posterior": True,
        "sementes": SEEDS,
        "cap_por_janela": CAP,
        "split_seed": T.SPLIT_SEED,
        "win_gap_ms": T.WIN_GAP_MS,
        "features_contexto": [cenarios[TARGET].cols[i] for i in keep],
        "classes": classes,
        "sha256_script": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        "avaliacoes": rows,
    }
    (outdir / "xrce_sem_vinculo.json").write_text(
        json.dumps(result, ensure_ascii=False, indent=1), encoding="utf-8"
    )
    print("SEM_VINCULO_FIM", len(rows))


if __name__ == "__main__":
    main()
