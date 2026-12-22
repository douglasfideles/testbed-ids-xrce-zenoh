#!/usr/bin/env python3
"""Completa as sementes 2, 3 e 4 do contexto zerado por janela (análise posterior)."""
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
SCENARIOS = ["D1-v6", "D1-r2", "D2-wifi-v6f", "D3-wifi-v6f"]
SEEDS = [2, 3, 4]
CAP = 20000
N_BOOT = 500


def ctx_por_janela(mod, df, grupos, ncols):
    out = np.full((len(df), ncols), np.nan, dtype=np.float32)
    for grupo in np.unique(grupos):
        idx = np.flatnonzero(grupos == grupo)
        feat, _ = H.compute(mod, df.iloc[idx], "xrce")
        out[idx] = feat.to_numpy(np.float32)
    assert not np.isnan(out).any()
    return out


def main():
    outdir = Path(os.environ["OUT"])
    outdir.mkdir(parents=True, exist_ok=True)
    mod = H.load_idea(MOD)
    cenarios = {}
    fv = {}
    for nome in SCENARIOS:
        sc = H.Scen(mod, nome, "xrce", rules=False)
        bruto = H.load(nome, "xrce")
        fv[nome] = ctx_por_janela(
            mod, bruto, bruto["janela"].astype(str).to_numpy(), sc.fv.shape[1]
        )
        cenarios[nome] = sc

    classes = sorted({c for sc in cenarios.values() for c in np.unique(sc.label)})
    codigo = {c: i for i, c in enumerate(classes)}
    y = {
        nome: np.array([codigo[c] for c in sc.label], dtype=np.int32)
        for nome, sc in cenarios.items()
    }

    def x(nome, idx):
        return np.hstack([cenarios[nome].base[idx], fv[nome][idx]])

    rows = []
    for treino in SCENARIOS:
        for seed in SEEDS:
            itr = cenarios[treino].rows("", "train", CAP, seed)
            for modelo in ["xgb", "rf"]:
                fit, present = H.fit(modelo, seed, x(treino, itr), y[treino][itr])
                for teste in SCENARIOS:
                    inteiro = teste == "D1-r2" and teste != treino
                    parte = "all" if inteiro else "test"
                    ite = cenarios[teste].rows("", parte, None, seed)
                    pred = H.predict(fit, present, x(teste, ite))
                    score = H.scores(
                        y[teste][ite], pred, cenarios[teste].jan[ite], classes, N_BOOT
                    )
                    rows.append(
                        dict(
                            celula=f"{treino}->{teste}",
                            modelo=modelo,
                            semente=seed,
                            teste_inteiro=inteiro,
                            n_treino=int(len(itr)),
                            n_teste=int(len(ite)),
                            **score,
                        )
                    )

    result = {
        "analise": "contexto zerado por janela; complemento das sementes",
        "posterior": True,
        "sementes": SEEDS,
        "cap_por_janela": CAP,
        "split_seed": T.SPLIT_SEED,
        "win_gap_ms": T.WIN_GAP_MS,
        "classes": classes,
        "sha256_script": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        "avaliacoes": rows,
    }
    (outdir / "win_seeds_2_3_4.json").write_text(
        json.dumps(result, ensure_ascii=False, indent=1), encoding="utf-8"
    )
    print("WIN_REST_FIM", len(rows))


if __name__ == "__main__":
    main()
