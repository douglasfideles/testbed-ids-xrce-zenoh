#!/usr/bin/env python3
"""Contrafactual do padding Ethernet: quanto da queda de transferência some se o cenário emulado
tiver o quadro mínimo de 60 B que a captura física tem?

A captura física entrega com 60 B todo quadro RECEBIDO menor que isso (padding Ethernet); a
emulada entrega o tamanho real (42 B num UDP vazio, 54 B num ACK). Aqui o padding é aplicado às
FEATURES do cenário emulado, sem recapturar nem reextrair:

  direção em que todos os pacotes têm < 60 B  -> min = média = max = 60, desvio = 0, bytes = 60 x pacotes (exato)
  direção com pacotes < 60 B e >= 60 B        -> só o mínimo vai a 60 (aproximação; média e bytes ficam)
  bidirecional                                -> recalculado das duas direções (bytes, mínimo, máximo, média)

Qual direção recebe padding é decidido pelos dados da referência: a direção é tratada se, na
referência, menos de 1 % dos fluxos têm mínimo < 60 B nela.

Uso: padding_counterfactual.py --ref D1 --new D2-wifi [--floor D1-r2] --out <dir> [--protos xrce zenoh]
Saída: <out>/padding-contrafactual.csv e .md. Precisa de `transfer_xai.py prep` e `train` já feitos
(usa os modelos XGBoost do conjunto A salvos e as mesmas tabelas preparadas).
"""
import argparse
import json
import sys
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.metrics import confusion_matrix
from sklearn.utils.class_weight import compute_sample_weight
from xgboost import XGBClassifier

sys.path.insert(0, str(Path(__file__).resolve().parent))
import transfer_xai as T  # noqa: E402

MIN_FRAME = 60.0
DIRS = ("src2dst", "dst2src")


def macro_f1(cm: np.ndarray, classes: list, merge_dos: bool) -> float:
    cm = cm.astype(float).copy()
    cl = list(classes)
    if merge_dos and "DoS-Heavy" in cl and "DoS-Light" in cl:
        a, b = cl.index("DoS-Heavy"), cl.index("DoS-Light")
        cm[a] += cm[b]
        cm[:, a] += cm[:, b]
        keep = [i for i in range(len(cl)) if i != b]
        cm = cm[np.ix_(keep, keep)]
    tp, p, r = np.diag(cm), cm.sum(0), cm.sum(1)
    f = np.where((p + r) > 0, 2 * tp / np.maximum(p + r, 1), 0.0)
    return float(f[r > 0].mean())


def per_class_f1(cm: np.ndarray) -> np.ndarray:
    tp, p, r = np.diag(cm).astype(float), cm.sum(0), cm.sum(1)
    return np.where((p + r) > 0, 2 * tp / np.maximum(p + r, 1), 0.0)


def padded_dirs(ref: pd.DataFrame) -> dict:
    """Fração de fluxos da referência com mínimo < 60 B em cada direção -> quais direções tratar."""
    out = {}
    for d in DIRS:
        has = ref[f"{d}_packets"].to_numpy() > 0
        frac = float((ref.loc[has, f"{d}_min_ps"].to_numpy() < MIN_FRAME).mean()) if has.any() else float("nan")
        out[d] = dict(frac_lt60=frac, tratar=bool(frac < 0.01))
    return out


def apply_padding(df: pd.DataFrame, dirs: list) -> tuple:
    df = df.copy()
    stats = {}
    for d in dirs:
        pk = df[f"{d}_packets"].to_numpy()
        mn, mx = df[f"{d}_min_ps"].to_numpy(), df[f"{d}_max_ps"].to_numpy()
        full = (pk > 0) & (mx < MIN_FRAME)
        mixed = (pk > 0) & (mn < MIN_FRAME) & ~full
        for c, v in ((f"{d}_min_ps", MIN_FRAME), (f"{d}_mean_ps", MIN_FRAME), (f"{d}_max_ps", MIN_FRAME), (f"{d}_stddev_ps", 0.0)):
            if c in df:
                df.loc[full, c] = v
        df.loc[full, f"{d}_bytes"] = MIN_FRAME * pk[full]
        df.loc[mixed, f"{d}_min_ps"] = MIN_FRAME
        stats[d] = dict(exato=float(full.mean()), aproximado=float(mixed.mean()))
    s_pk, d_pk = df["src2dst_packets"].to_numpy(), df["dst2src_packets"].to_numpy()
    big = np.float32(1e9)
    s_mn = np.where(s_pk > 0, df["src2dst_min_ps"].to_numpy(), big)
    d_mn = np.where(d_pk > 0, df["dst2src_min_ps"].to_numpy(), big)
    df["bidirectional_bytes"] = df["src2dst_bytes"] + df["dst2src_bytes"]
    df["bidirectional_min_ps"] = np.minimum(s_mn, d_mn)
    df["bidirectional_max_ps"] = np.maximum(df["src2dst_max_ps"].to_numpy(), df["dst2src_max_ps"].to_numpy())
    df["bidirectional_mean_ps"] = df["bidirectional_bytes"] / np.maximum(df["bidirectional_packets"], 1)
    flat = df["bidirectional_min_ps"].to_numpy() == df["bidirectional_max_ps"].to_numpy()
    df.loc[flat, "bidirectional_stddev_ps"] = 0.0
    return df, stats


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--ref", default="D1")
    ap.add_argument("--new", default="D2-wifi")
    ap.add_argument("--floor", default="")
    ap.add_argument("--out", required=True)
    ap.add_argument("--protos", nargs="+", default=["xrce", "zenoh"])
    a = ap.parse_args()
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    rows, notes = [], []
    for proto in a.protos:
        cols = T.feature_sets(proto)["A"]
        ref = pd.read_parquet(T.PREP / f"{a.ref}_{proto}.parquet")
        new = pd.read_parquet(T.PREP / f"{a.new}_{proto}.parquet")
        classes = sorted(ref.Attack_Type.unique().tolist())
        idx = {c: i for i, c in enumerate(classes)}
        pd_ref, pd_new = padded_dirs(ref), padded_dirs(new)
        dirs = [d for d in DIRS if pd_ref[d]["tratar"]]
        new_pad, st = apply_padding(new, dirs)
        notes.append(dict(protocolo=proto, direcoes_tratadas=dirs,
                          frac_lt60_ref={d: pd_ref[d]["frac_lt60"] for d in DIRS},
                          frac_lt60_new={d: pd_new[d]["frac_lt60"] for d in DIRS}, fluxos_alterados=st))
        print(f"[{proto}] mínimo < 60 B: {a.ref} {pd_ref} | {a.new} {pd_new} | tratadas {dirs} | alterados {st}", flush=True)

        def split(df):
            tr = df.split.to_numpy() == "train"
            y = df.Attack_Type.map(idx).to_numpy(dtype=np.int32)
            X = df[cols].to_numpy(dtype=np.float32)
            return X[tr], y[tr], X[~tr], y[~tr]

        Xr_tr, yr_tr, Xr_te, yr_te = split(ref)
        _, _, Xn_te, yn_te = split(new)
        Xp_tr, yp_tr, Xp_te, yp_te = split(new_pad)
        del ref, new, new_pad

        def ev(model, X, y, treino, teste):
            cm = confusion_matrix(y, model.predict(X), labels=range(len(classes)))
            f = per_class_f1(cm)
            rows.append(dict(protocolo=proto, treino=treino, teste=teste, macro_f1=macro_f1(cm, classes, False),
                             macro_f1_dos_unido=macro_f1(cm, classes, True), **{f"f1_{c}": float(f[i]) for i, c in enumerate(classes)}))
            print(f"[{proto}] {treino} -> {teste}: {rows[-1]['macro_f1']:.4f} (DoS unido {rows[-1]['macro_f1_dos_unido']:.4f})", flush=True)

        def saved(sc):
            m = XGBClassifier()
            m.load_model(T.MODELS / f"xgb_{proto}_{sc}_A.json")
            return m

        m_ref = saved(a.ref)
        ev(m_ref, Xr_te, yr_te, a.ref, a.ref)
        ev(m_ref, Xn_te, yn_te, a.ref, a.new)
        ev(m_ref, Xp_te, yp_te, a.ref, a.new + "+pad")
        ev(saved(a.new), Xr_te, yr_te, a.new, a.ref)
        if a.floor:
            fl = pd.read_parquet(T.PREP / f"{a.floor}_{proto}.parquet")
            _, _, Xf_te, yf_te = split(fl)
            del fl
            ev(m_ref, Xf_te, yf_te, a.ref, a.floor)
            ev(saved(a.floor), Xr_te, yr_te, a.floor, a.ref)
        m = XGBClassifier(num_class=len(classes), **T.XGB_PARAMS)
        m.fit(Xp_tr, yp_tr, sample_weight=compute_sample_weight("balanced", yp_tr).astype(np.float32))
        ev(m, Xr_te, yr_te, a.new + "+pad", a.ref)
        ev(m, Xp_te, yp_te, a.new + "+pad", a.new + "+pad")
        pd.DataFrame(rows).to_csv(out / "padding-contrafactual.csv", index=False)

    r = pd.DataFrame(rows)
    n = lambda v: f"{v:.2f}".replace(".", ",")
    L = ["# Contrafactual do padding Ethernet", "",
         f"Gerado por `processing/padding_counterfactual.py`. O quadro mínimo de 60 B é aplicado às features do {a.new} "
         "(sem recapturar): exato nos fluxos em que todos os pacotes de uma direção têm menos de 60 B; nos fluxos "
         "com tamanhos mistos só o mínimo é corrigido. XGBoost, conjunto A, mesmo split e mesmos parâmetros da rodada.", ""]
    for nt in notes:
        L.append(f"- **{nt['protocolo']}**: direções tratadas {nt['direcoes_tratadas'] or 'nenhuma'}; fração de fluxos com mínimo "
                 f"< 60 B por direção: {a.ref} " + ", ".join(f"{d} {v:.1%}" for d, v in nt['frac_lt60_ref'].items())
                 + f"; {a.new} " + ", ".join(f"{d} {v:.1%}" for d, v in nt['frac_lt60_new'].items())
                 + "; fluxos alterados: " + ", ".join(f"{d} {v['exato']:.1%} exato + {v['aproximado']:.1%} aproximado"
                                                     for d, v in nt['fluxos_alterados'].items()))
    L += ["", "| Protocolo | Treino → teste | macro-F1 (8 classes) | macro-F1 (DoS unido) |", "|---|---|---|---|"]
    for _, x in r.iterrows():
        L.append(f"| {x.protocolo} | {x.treino} → {x.teste} | {n(x.macro_f1)} | {n(x.macro_f1_dos_unido)} |")
    (out / "padding-contrafactual.md").write_text("\n".join(L) + "\n")
    (out / "padding-contrafactual.json").write_text(json.dumps(notes, indent=1))
    print("PAD_FIM", flush=True)


if __name__ == "__main__":
    main()
