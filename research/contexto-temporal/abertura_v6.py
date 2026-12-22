#!/usr/bin/env python3
"""Abertura única da v6 para o XRCE-DDS com contexto temporal (adendo v6.1, seção 17, item 5).

Reusa SEM ALTERAR Scen, fit, predict e scores do harness.py. Muda só: nomes dos cenários, sementes, preparo
(semente de split e gap do PREREG, pasta própria) e a regra de teste (alvo inteiro, como XAI_TEST_SCENARIO_WHOLE).

Célula = treino nas janelas de treino da origem (até CAP_TR fluxos por janela); teste = cenário inteiro se o
cenário de teste está em --whole e é diferente do de treino, senão as janelas de teste do split dele.

Uso (docker d2/xai, ANALYSIS_ROOT=/root/analise, XAI_SPLIT_SEED e XAI_WIN_GAP_MS no ambiente):
  abertura_v6.py <modulo.py> --scenarios D1-v6 D1-r2 D2-wifi-v6f D3-wifi-v6f --whole D1-r2 --out <json>
  ensaio: abertura_v6.py <modulo.py> --scenarios D1 D2-wifi --whole "" --seeds 20261123 --models xgb --prep-dir prep-ctx --out <json>
"""
from __future__ import annotations

import argparse
import gc
import hashlib
import json
import os
import sys
import time
from pathlib import Path

import numpy as np
import pandas as pd

REPO = Path(os.environ.get("V6_REPO", "/root/testbed-d2wifi"))
CT = Path(os.environ.get("V6_CTX", "/root/ctx/research/contexto-temporal"))
sys.path.insert(0, str(REPO / "processing"))
import transfer_xai as tx  # noqa: E402  (o congelado do repositório; o harness reusa este módulo já importado)

sys.path.insert(0, str(CT))
import harness as H  # noqa: E402
import prep_ctx as PC  # noqa: E402

assert H.tx is tx and PC.tx is tx, "harness/prep_ctx importaram outro transfer_xai"
SEEDS = [20261123, 1, 2, 3, 4]
CAP_TR = 20000
N_BOOT = 500
TRIO = ["DoS-Heavy", "DoS-Light", "Scan"]


def prep_v6(scen: str, proto: str, out: Path, gap: int) -> None:
    """prep_ctx.prep com o gap fixo (o original escolhe 60 s no clássico) e numa pasta própria."""
    if (out / f"{scen}_{proto}.parquet").exists():
        return
    PC.OUT = out
    tx.PREP = out / "_base"
    orig = tx.prep_one

    def prep_one(s, p, force=False):
        tx.WIN_GAP_MS = gap          # o prep_ctx.prep regrava este valor antes de chamar; aqui ele volta ao pedido
        return orig(s, p, force=force)

    tx.prep_one = prep_one
    try:
        i = PC.prep(scen, proto)
    finally:
        tx.prep_one = orig
    H.log(f"prep {scen}_{proto}: {i['linhas']} linhas, janelas {i['janelas']} ({i['segundos']} s)")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("idea", type=Path)
    ap.add_argument("--scenarios", nargs="+", required=True)
    ap.add_argument("--whole", default="D1-r2")
    ap.add_argument("--proto", default="xrce")
    ap.add_argument("--seeds", nargs="+", type=int, default=SEEDS)
    ap.add_argument("--models", nargs="+", default=["xgb", "rf"])
    ap.add_argument("--prep-dir", default="prep-ctx-v6")
    ap.add_argument("--out", type=Path, required=True)
    a = ap.parse_args()
    whole = {s for s in a.whole.replace(",", " ").split() if s}
    assert whole <= set(a.scenarios), "--whole cita cenário fora de --scenarios"
    gap = int(os.environ.get("XAI_WIN_GAP_MS", "60000"))
    prep_dir = tx.ROOT / "xai" / a.prep_dir
    if a.prep_dir != "prep-ctx":
        for s in a.scenarios:
            prep_v6(s, a.proto, prep_dir, gap)
    H.PREP = prep_dir
    mod = H.load_idea(a.idea)
    S = {s: H.Scen(mod, s, a.proto, rules=False) for s in a.scenarios}
    classes = sorted({c for v in S.values() for c in np.unique(v.label)})
    code = {c: i for i, c in enumerate(classes)}
    Y = {s: np.array([code[c] for c in v.label], dtype=np.int32) for s, v in S.items()}
    trio = [code[c] for c in TRIO if c in code]
    rows = []
    for tr in a.scenarios:
        for seed in a.seeds:
            itr = S[tr].rows("", "train", CAP_TR, seed)
            Xtr, ytr = S[tr].X(itr), Y[tr][itr]
            for kind in a.models:
                t = time.time()
                m, present = H.fit(kind, seed, Xtr, ytr)
                msg = []
                for te in a.scenarios:
                    inteiro = te in whole and te != tr
                    ite = S[te].rows("", "all" if inteiro else "test", None, seed)
                    sc = H.scores(Y[te][ite], H.predict(m, present, S[te].X(ite)), S[te].jan[ite], classes, N_BOOT)
                    f1 = sc["f1_classe"]
                    sc["macro_trio"] = float(np.mean([f1[c] for c in TRIO if c in f1])) if trio else None
                    rows.append(dict(celula=f"{tr}->{te}", treino=tr, teste=te, teste_inteiro=inteiro, modelo=kind,
                                     semente=seed, n_treino=int(len(itr)), n_teste_total=int(len(ite)), **sc))
                    msg.append(f"{te}{'*' if inteiro else ''} {sc['macro']:.3f}")
                H.log(f"  {tr} {kind} semente {seed}: " + "  ".join(msg) + f"  ({time.time() - t:.0f} s)")
                del m
            del Xtr
            gc.collect()
    av = pd.DataFrame(rows)
    g = av.groupby(["celula", "modelo"], sort=False)
    resumo = {f"{c} [{k}]": dict(macro_media=round(float(x.macro.mean()), 4), macro_dp=round(float(x.macro.std(ddof=0)), 4),
                                 trio_media=None if x.macro_trio.isna().all() else round(float(x.macro_trio.mean()), 4),
                                 ic_semente1=x.ic.iloc[0], teste_inteiro=bool(x.teste_inteiro.iloc[0]),
                                 f1_classe=pd.DataFrame(list(x.f1_classe)).mean().round(4).to_dict())
              for (c, k), x in g}
    rec = dict(modulo=a.idea.name, sha256=hashlib.sha256(a.idea.read_bytes()).hexdigest(), proto=a.proto,
               cenarios=a.scenarios, teste_inteiro=sorted(whole), sementes=a.seeds, modelos=a.models, cap_treino=CAP_TR,
               n_boot=N_BOOT, semente_split=tx.SPLIT_SEED, win_gap_ms=gap, familia=tx.FAMILY,
               transfer_xai_md5=hashlib.md5((REPO / "processing" / "transfer_xai.py").read_bytes()).hexdigest(),
               features_novas=next(iter(S.values())).cols, classes=classes, quando=time.strftime("%Y-%m-%d %H:%M:%S"),
               resumo=resumo, avaliacoes=rows)
    a.out.parent.mkdir(parents=True, exist_ok=True)
    a.out.write_text(json.dumps(rec, ensure_ascii=False, indent=1))
    for k, v in resumo.items():
        H.log(f"{k}: macro {v['macro_media']:.4f} ± {v['macro_dp']:.4f}  trio {v['trio_media']}")


if __name__ == "__main__":
    main()
