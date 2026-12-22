# Trilha zenoh (ScientistTwo, 14/12/2026, posterior à abertura): funções comuns. Só lê o transfer_xai congelado.
import os, sys, json, time
import numpy as np, pandas as pd
sys.path.insert(0, "/root/testbed-d2wifi/processing")
import transfer_xai as T

OUT = "/root/analise/v6-abertura/pos/st2/zenoh"
CACHE = f"{OUT}/cache"
SCEN = ["D1-v6", "D1-r2", "D2-wifi-v6f", "D3-wifi-v6f"]
SEEDS = [20261123, 1, 2, 3, 4]
COLS = T.feature_sets("zenoh")["A"]
assert T.MERGE_DOS, "rode com XAI_MERGE_DOS=1"


def log(*a):
    print(f"[{time.strftime('%H:%M:%S')}]", *a, flush=True)


def load(sc):
    df = T.load_prep(sc, "zenoh")
    meta = pd.read_parquet(f"{CACHE}/{sc}_meta.parquet")
    assert len(meta) == len(df)
    assert (meta.Attack_Type.astype(str).replace({"DoS-Heavy": "DoS", "DoS-Light": "DoS"}).to_numpy() == df.Attack_Type.to_numpy()).all()
    assert (meta.src_port.to_numpy() == df.src_port.to_numpy()).all()
    df["t"] = meta.bidirectional_first_seen_ms.to_numpy()
    return df, meta


def split_by_class(df, split_seed):
    """O split do transfer_xai (70/30 por janela, classe a classe), com outra semente. Classe = prefixo da janela (DoS-Heavy/Light separados)."""
    from sklearn.model_selection import GroupShuffleSplit
    jan = df.janela.to_numpy().astype(str)
    cls = np.array([j.rsplit("_", 1)[0] for j in jan])
    split = np.empty(len(df), dtype=object)
    for c in sorted(set(cls)):
        idx = np.flatnonzero(cls == c)
        grp = jan[idx]
        if len(np.unique(grp)) >= 2:
            tr, te = next(GroupShuffleSplit(n_splits=1, test_size=0.30, random_state=split_seed).split(idx, groups=grp))
            split[idx[tr]], split[idx[te]] = "train", "test"
        else:
            split[idx] = "train"
    return split, jan


def split_by_time(df, split_seed):
    """Blocos contíguos de relógio: corte no ponto médio entre janelas de ataque consecutivas; bloco = 1 janela de ataque
    + todo o Benign do intervalo. 70/30 por classe do ataque do bloco; o Benign vai junto. Devolve split e 'janela' do bootstrap."""
    from sklearn.model_selection import GroupShuffleSplit
    jan = df.janela.to_numpy().astype(str)
    t = df.t.to_numpy()
    att = ~pd.Series(jan).str.startswith("Benign_").to_numpy()
    w = pd.DataFrame({"j": jan[att], "t": t[att]}).groupby("j").t.agg(["min", "max"]).sort_values("min")
    assert (w["min"].to_numpy()[1:] > w["max"].to_numpy()[:-1]).all(), "janelas de ataque sobrepostas"
    cuts = (w["max"].to_numpy()[:-1] + w["min"].to_numpy()[1:]) / 2.0
    blk = np.searchsorted(cuts, t, side="right")           # bloco de cada fluxo
    wcls = np.array([j.rsplit("_", 1)[0] for j in w.index])  # classe do ataque de cada bloco
    # cada fluxo de ataque tem de cair no bloco da própria janela
    pos = {j: i for i, j in enumerate(w.index)}
    assert (blk[att] == np.array([pos[j] for j in jan[att]])).all()
    side = np.empty(len(w), dtype=object)
    for c in sorted(set(wcls)):
        b = np.flatnonzero(wcls == c)
        tr, te = next(GroupShuffleSplit(n_splits=1, test_size=0.30, random_state=split_seed).split(b, groups=b))
        side[b[tr]], side[b[te]] = "train", "test"
    split = side[blk]
    jan2 = jan.copy()
    jan2[~att] = np.array([f"Benign_blk{k}" for k in blk[~att]])
    return split, jan2


def fit(model, X, y, n_cls):
    from sklearn.utils.class_weight import compute_sample_weight
    if model == "XGBoost":
        from xgboost import XGBClassifier
        m = XGBClassifier(num_class=n_cls, **T.XGB_PARAMS)
        m.fit(X, y, sample_weight=compute_sample_weight("balanced", y).astype(np.float32))
    else:
        from sklearn.ensemble import RandomForestClassifier
        m = RandomForestClassifier(**T.RF_PARAMS)
        m.fit(X, y)
    return m


def predict(m, X):
    return np.argmax(m.predict_proba(X), axis=1).astype(np.int8)


def window_cms(y, p, jan, n):
    uj, inv = np.unique(jan, return_inverse=True)
    wc = np.empty(len(uj), dtype=np.int32); wc[inv] = y
    M = np.bincount(inv * n * n + y.astype(np.int64) * n + p, minlength=len(uj) * n * n).reshape(len(uj), n, n)
    return M, wc


def f1_from_cm(cm, keep=None):
    tp = np.diag(cm).astype(float)
    den = 2 * tp + (cm.sum(0) - tp) + (cm.sum(1) - tp)
    f = np.divide(2 * tp, den, out=np.zeros_like(tp), where=den > 0)
    return f if keep is None else f[keep]


def paired_boot(y, preds, jan, n, n_boot, seed=T.SEED, keep=None):
    """preds: dict nome -> previsões; MESMAS janelas reamostradas (por classe, como window_bootstrap_f1) para todos.
    Devolve dict nome -> array (n_boot,) de macro-F1 (média das classes em keep)."""
    Ms = {}; wc = None
    for k, p in preds.items():
        Ms[k], wc = window_cms(y, p, jan, n)
    wbc = [np.where(wc == c)[0] for c in range(n)]
    rng = np.random.default_rng(seed)
    out = {k: np.zeros(n_boot) for k in preds}
    for b in range(n_boot):
        ch = np.concatenate([rng.choice(w, size=len(w), replace=True) for w in wbc if len(w)])
        for k, M in Ms.items():
            out[k][b] = f1_from_cm(M[ch].sum(0), keep).mean()
    return out


def avail(key="pred|RandomForest|D3-wifi-v6f->D1-r2"):
    """Sementes cujas previsões orig já têm a célula `key` (para rodar as análises com o que existe)."""
    out = []
    for s in SEEDS:
        p = f"{OUT}/preds/orig-seed-{s}.npz"
        if os.path.exists(p) and key in np.load(p).files:
            out.append(s)
    return out
