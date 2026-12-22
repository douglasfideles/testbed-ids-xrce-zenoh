#!/usr/bin/env python3
"""Trilha xrce-contexto (ciclo ScientistTwo pós-abertura, 14/12/2026). Análise POSTERIOR.

Avaliação do XRCE-DDS com as 19 features de ds_taxa_so_origem.py, reusando SEM ALTERAR Scen, compute, fit,
predict e scores do harness.py, com o mesmo preparo da abertura (xai/prep-ctx-v6) e a regra de teste da
abertura_v6.py (alvo inteiro se está em --whole e não é o cenário de treino; senão as janelas de teste do split).

Variações (uma por chamada):
  --ctx whole  contexto sobre o cenário inteiro (= abertura)
  --ctx part   treino: contexto só dos fluxos de treino; teste do split: só dos de teste; alvo inteiro: cenário inteiro
  --ctx win    contexto dentro de cada janela do split, em todo cenário (alvo inteiro inclusive)
  --cap N      fluxos de treino por janela (0 = sem corte)
  --fset A|A-C conjunto por fluxo (A-C = sem estatísticas de tamanho); as 19 de contexto ficam sempre
  --perm       rótulos de treino embaralhados entre janelas (tx.permute_window_labels)
  --sub-benign CEN:N:REPS  no treino de CEN, mantém N fluxos Benign sorteados (REPS sorteios, semente do sorteio = rep)
  --dump-df    grava a predição de cada fluxo DiscoveryFlood do D1-r2 por célula
"""
from __future__ import annotations

import argparse
import gc
import hashlib
import json
import sys
import time
from pathlib import Path

import numpy as np
import pandas as pd

sys.path.insert(0, "/root/testbed-d2wifi/processing")
import transfer_xai as tx  # noqa: E402

CT = Path("/root/ctx/research/contexto-temporal")
sys.path.insert(0, str(CT))
import harness as H  # noqa: E402

assert H.tx is tx
H.PREP = tx.ROOT / "xai" / "prep-ctx-v6"
MOD = CT / "dos-scan-diag" / "mods" / "ds_taxa_so_origem.py"
TRIO = ["DoS-Heavy", "DoS-Light", "Scan"]
N_BOOT = 500


def ctx_by(mod, df: pd.DataFrame, groups: np.ndarray, ncols: int) -> np.ndarray:
    out = np.full((len(df), ncols), np.nan, dtype=np.float32)
    for g in pd.unique(groups):
        idx = np.flatnonzero(groups == g)
        f, _ = H.compute(mod, df.iloc[idx], "xrce")
        out[idx] = f.to_numpy(np.float32)
    assert not np.isnan(out).any()
    return out


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--scenarios", nargs="+", default=["D1-v6", "D1-r2", "D2-wifi-v6f", "D3-wifi-v6f"])
    ap.add_argument("--whole", default="D1-r2")
    ap.add_argument("--seeds", nargs="+", type=int, default=[20261123, 1, 2, 3, 4])
    ap.add_argument("--models", nargs="+", default=["xgb", "rf"])
    ap.add_argument("--ctx", choices=["whole", "part", "win"], default="whole")
    ap.add_argument("--cap", type=int, default=20000)
    ap.add_argument("--fset", choices=["A", "A-C"], default="A")
    ap.add_argument("--perm", action="store_true")
    ap.add_argument("--sub-benign", default="")
    ap.add_argument("--train-only", nargs="*", default=None, help="só estes cenários de treino")
    ap.add_argument("--dump-df", action="store_true")
    ap.add_argument("--drop", nargs="*", default=[], help="features por fluxo a tirar (nome exato)")
    ap.add_argument("--out", type=Path, required=True)
    a = ap.parse_args()
    whole = {s for s in a.whole.replace(",", " ").split() if s}
    cap = a.cap or None
    mod = H.load_idea(MOD)
    base_names = tx.base_features("xrce")
    assert set(a.drop) <= set(base_names), f"--drop com nome desconhecido: {set(a.drop) - set(base_names)}"
    keep_base = [base_names.index(c) for c in tx.feature_sets("xrce")[a.fset] if c not in a.drop]
    S, FV = {}, {}
    for s in a.scenarios:
        sc = H.Scen(mod, s, "xrce", rules=False)
        sc.base = sc.base[:, keep_base]
        fv_whole = sc.fv
        if a.ctx == "whole":
            FV[s] = dict(train=fv_whole, test=fv_whole, all=fv_whole)
        else:
            df = H.load(s, "xrce")
            if a.ctx == "part":
                fp = ctx_by(mod, df, df["split"].to_numpy(), fv_whole.shape[1])
                FV[s] = dict(train=fp, test=fp, all=fv_whole)
            else:
                fw = ctx_by(mod, df, df["janela"].astype(str).to_numpy(), fv_whole.shape[1])
                FV[s] = dict(train=fw, test=fw, all=fw)
            d = {k: float(np.mean(np.abs(FV[s]["train"][:, j] - fv_whole[:, j]) > 1e-6)) for j, k in enumerate(sc.cols)}
            H.log(f"{s}: fração de linhas em que a feature muda ({a.ctx} × whole): "
                  + ", ".join(f"{k} {v:.3f}" for k, v in d.items() if v > 0))
            del df
        S[s] = sc
        gc.collect()
    cols = [base_names[i] for i in keep_base] + S[a.scenarios[0]].cols
    classes = sorted({c for v in S.values() for c in np.unique(v.label)})
    code = {c: i for i, c in enumerate(classes)}
    Y = {s: np.array([code[c] for c in v.label], dtype=np.int32) for s, v in S.items()}

    def X(s: str, idx: np.ndarray, part: str) -> np.ndarray:
        return np.hstack([S[s].base[idx], FV[s][part][idx]])

    sub = None
    if a.sub_benign:
        cen, n, reps = a.sub_benign.split(":")
        sub = (cen, int(n), int(reps))
    rows, cms, dumps = [], {}, {}
    trains = a.train_only if a.train_only else a.scenarios
    for tr in trains:
        for seed in a.seeds:
            itr0 = S[tr].rows("", "train", cap, seed)
            reps = [None]
            if sub and sub[0] == tr:
                reps = list(range(sub[2]))
            for rep in reps:
                itr = itr0
                if rep is not None:
                    ben = itr0[Y[tr][itr0] == code["Benign"]]
                    oth = itr0[Y[tr][itr0] != code["Benign"]]
                    pick = np.random.default_rng(1000 + rep).choice(ben, size=min(sub[1], len(ben)), replace=False)
                    itr = np.sort(np.concatenate([oth, pick]))
                Xtr, ytr = X(tr, itr, "train"), Y[tr][itr]
                if a.perm:
                    ytr = tx.permute_window_labels(ytr, S[tr].jan[itr])
                ntr_cls = {classes[c]: int((Y[tr][itr] == c).sum()) for c in np.unique(Y[tr][itr])}
                for kind in a.models:
                    t = time.time()
                    m, present = H.fit(kind, seed, Xtr, ytr)
                    msg = []
                    for te in a.scenarios:
                        inteiro = te in whole and te != tr
                        part = "all" if inteiro else "test"
                        ite = S[te].rows("", part, None, seed)
                        pred = H.predict(m, present, X(te, ite, part))
                        yte = Y[te][ite]
                        sc = H.scores(yte, pred, S[te].jan[ite], classes, N_BOOT)
                        f1 = sc["f1_classe"]
                        sc["macro_trio"] = float(np.mean([f1[c] for c in TRIO if c in f1]))
                        sc["macro_sem_mitm"] = float(np.mean([v for c, v in f1.items() if c != "MitM"]))
                        cm = np.zeros((len(classes), len(classes)), dtype=np.int64)
                        np.add.at(cm, (yte, pred), 1)
                        key = f"{tr}->{te}|{kind}|{seed}|{rep}"
                        cms[key] = cm.tolist()
                        rows.append(dict(celula=f"{tr}->{te}", treino=tr, teste=te, teste_inteiro=inteiro, modelo=kind,
                                         semente=seed, rep=rep, n_treino=int(len(itr)), n_treino_classe=ntr_cls,
                                         n_teste_total=int(len(ite)), **sc))
                        if a.dump_df and te == "D1-r2":
                            dfm = yte == code["DiscoveryFlood"]
                            dumps[key] = dict(idx=ite[dfm].tolist(), pred=[classes[c] for c in pred[dfm]])
                        msg.append(f"{te}{'*' if inteiro else ''} {sc['macro']:.4f}")
                    H.log(f"  {tr} {kind} s{seed} rep{rep}: " + "  ".join(msg) + f"  ({time.time() - t:.0f} s)")
                    del m
                del Xtr
                gc.collect()
    av = pd.DataFrame(rows)
    resumo = {}
    for (c, k), x in av.groupby(["celula", "modelo"], sort=False):
        resumo[f"{c} [{k}]"] = dict(
            macro_media=round(float(x.macro.mean()), 4), macro_dp=round(float(x.macro.std(ddof=0)), 4),
            sem_mitm_media=round(float(x.macro_sem_mitm.mean()), 4), trio_media=round(float(x.macro_trio.mean()), 4),
            ic_primeira=x.ic.iloc[0], n=len(x), f1_classe=pd.DataFrame(list(x.f1_classe)).mean().round(4).to_dict())
    rec = dict(script="st2_ctx.py", sha256_script=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
               modulo_sha256=hashlib.sha256(MOD.read_bytes()).hexdigest(), args={k: str(v) for k, v in vars(a).items()},
               semente_split=tx.SPLIT_SEED, win_gap_ms=tx.WIN_GAP_MS, familia=tx.FAMILY, classes=classes,
               colunas=cols, quando=time.strftime("%Y-%m-%d %H:%M:%S"), resumo=resumo, avaliacoes=rows, cms=cms,
               dumps=dumps)
    a.out.parent.mkdir(parents=True, exist_ok=True)
    a.out.write_text(json.dumps(rec, ensure_ascii=False, indent=1, default=lambda o: o.item() if hasattr(o, "item") else str(o)))
    for k, v in resumo.items():
        H.log(f"{k}: macro {v['macro_media']:.4f} ± {v['macro_dp']:.4f} sem_mitm {v['sem_mitm_media']:.4f} "
              f"trio {v['trio_media']:.4f}")
    H.log("ST2_FIM")


if __name__ == "__main__":
    main()
