# Pergunta 2 (parte pesada): SHAP com a definição do transfer_xai.py (cmd_shap) para 5 sementes.
#   amostra "tx": teste do cenário de referência, até 400 por classe, default_rng(20261123), como no cmd_shap;
#   amostra "r2": D1-r2 inteiro, até 400 por classe, como pos/shap_ctx.py e pos/shap5.py (só para comparar definições).
# Grava, por (semente, cenário do modelo, amostra): média de |SHAP da classe| sobre TODOS os fluxos da amostra (ma_all,
# a do artigo) e só sobre os fluxos da própria classe (ma_own, a do shap_ctx.py/shap5.py).
# Modos: zenoh (XAI_MERGE_DOS=1), xrce (fluxo), ctx (XRCE fluxo + 19 do ds_taxa_so_origem.py), netsecbed (só semente 1ª).
# Nada é gravado fora de OUT; modelos treinados aqui não são salvos.
import sys, os, time, json
from pathlib import Path
import numpy as np, pandas as pd, shap
from xgboost import XGBClassifier
from sklearn.utils.class_weight import compute_sample_weight
sys.path.insert(0, "/root/testbed-d2wifi/processing"); import transfer_xai as T
OUT = Path("/root/analise/v6-abertura/pos/st2/similaridade-explicacoes/shap"); OUT.mkdir(parents=True, exist_ok=True)
SEEDS = [20261123, 1, 2, 3, 4]
SC = ["D1-v6", "D1-r2", "D2-wifi-v6f", "D3-wifi-v6f"]
mode = sys.argv[1]
t0 = time.time()
def log(*a): print(f"[{time.strftime('%H:%M:%S')} {(time.time()-t0)/60:5.1f} min]", *a, flush=True)

def amostra_tx(split, label, classes):
    """Índices (no cenário) da amostra do cmd_shap: teste, até 400 por classe, rng SEED, ordem das classes."""
    te = np.flatnonzero(split == "test"); lt = label[te]; rng = np.random.default_rng(T.SEED); parts = []
    for c in classes:
        i = np.flatnonzero(lt == c)
        parts.append(np.sort(rng.choice(i, size=400, replace=False)) if len(i) > 400 else i)
    return te[np.concatenate(parts)]

def amostra_r2(label, classes):
    rng = np.random.default_rng(20261123)
    return np.sort(np.concatenate([rng.choice(np.flatnonzero(label == c), min(400, int((label == c).sum())), replace=False) for c in classes]))

def explica(m, X, y, classes_modelo, classes):
    sv = shap.TreeExplainer(m).shap_values(X)
    if isinstance(sv, list):
        sv = np.stack(sv, axis=-1)
    assert sv.shape == (len(X), X.shape[1], len(classes_modelo)), sv.shape
    ma_all = np.full((X.shape[1], len(classes)), np.nan, np.float64); ma_own = ma_all.copy()
    for k, c in enumerate(classes_modelo):
        j = classes.index(c)
        ma_all[:, j] = np.abs(sv[:, :, k]).mean(0)
        if (y == c).any():
            ma_own[:, j] = np.abs(sv[y == c, :, k]).mean(0)
    return ma_all, ma_own

def salva(nome, R, extra):
    np.savez_compressed(OUT / f"{nome}.npz", **extra, **{k: v for k, v in R.items()})

if mode in ("zenoh", "xrce"):
    proto = mode
    feats = T.feature_sets(proto)["A"]
    ref = T.load_prep("D1-v6", proto); classes = sorted(ref.Attack_Type.astype(str).unique())
    lab = ref.Attack_Type.astype(str).to_numpy()
    itx = amostra_tx(ref.split.to_numpy(), lab, classes)
    Xtx, ytx = ref.iloc[itx][feats].to_numpy(np.float32), lab[itx]
    # conferência com a amostra gravada pela abertura
    z = np.load(f"/root/analise/v6-abertura/{'zenoh-dos1' if proto == 'zenoh' else 'xrce-fluxo'}/seed-20261123/shap_{proto}.npz", allow_pickle=True)
    assert np.array_equal(z["X"], Xtx) and list(z["y"]) == list(ytx), "amostra tx difere da abertura"
    del ref
    r2 = T.load_prep("D1-r2", proto); l2 = r2.Attack_Type.astype(str).to_numpy(); ir2 = amostra_r2(l2, classes)
    Xr2, yr2 = r2.iloc[ir2][feats].to_numpy(np.float32), l2[ir2]; del r2
    log(proto, "amostras", len(Xtx), len(Xr2), "classes", classes)
    R = {}
    for sc in SC:
        d = T.load_prep(sc, proto); assert sorted(d.Attack_Type.astype(str).unique()) == classes
        tr = d.split.to_numpy() == "train"
        Xt = d.loc[tr, feats].to_numpy(np.float32); yt = d.loc[tr, "Attack_Type"].astype(str).map({c: i for i, c in enumerate(classes)}).to_numpy(np.int32)
        del d
        for seed in SEEDS + (["chk"] if sc == "D1-v6" else []):
            if seed == 20261123:
                m = XGBClassifier(); m.load_model(T.MODELS / f"xgb_{proto}_{sc}_A.json")
            else:
                s = 20261123 if seed == "chk" else seed
                m = XGBClassifier(num_class=len(classes), **{**T.XGB_PARAMS, "random_state": s})
                m.fit(Xt, yt, sample_weight=compute_sample_weight("balanced", yt).astype(np.float32))
            for nm, X, y in (("tx", Xtx, ytx), ("r2", Xr2, yr2)):
                a, o = explica(m, X, y, classes, classes)
                R[f"all|{nm}|{seed}|{sc}"] = a; R[f"own|{nm}|{seed}|{sc}"] = o
            log(proto, sc, "semente", seed, "ok")
            salva(f"shap_{proto}", R, dict(Xtx=Xtx, ytx=ytx, Xr2=Xr2, yr2=yr2, feats=np.array(feats), classes=np.array(classes)))
            del m
        del Xt, yt
    log("FIM", proto)

elif mode == "ctx":
    sys.path.insert(0, "/root/ctx/research/contexto-temporal"); import harness as H
    H.PREP = T.ROOT / "xai" / "prep-ctx-v6"
    mod = H.load_idea(Path("/root/ctx/research/contexto-temporal/dos-scan-diag/mods/ds_taxa_so_origem.py"))
    flow = T.load_prep("D1-v6", "xrce")                            # para conferir que as linhas são as mesmas
    S = H.Scen(mod, "D1-v6", "xrce", rules=False)
    assert np.array_equal(S.base, flow[T.base_features("xrce")].to_numpy(np.float32)) and (S.split == flow.split.to_numpy()).all()
    del flow
    feats = T.base_features("xrce") + S.cols
    classes = sorted(np.unique(S.label).tolist())
    itx = amostra_tx(S.split, S.label, classes); Xtx, ytx = S.X(itx), S.label[itx]
    z = np.load("/root/analise/v6-abertura/xrce-fluxo/seed-20261123/shap_xrce.npz", allow_pickle=True)
    assert np.array_equal(z["X"], Xtx[:, :33]) and list(z["y"]) == list(ytx), "amostra ctx difere da do XRCE por fluxo"
    del S
    S2 = H.Scen(mod, "D1-r2", "xrce", rules=False); ir2 = amostra_r2(S2.label, classes); Xr2, yr2 = S2.X(ir2), S2.label[ir2]; del S2
    log("ctx amostras", len(Xtx), len(Xr2), "features", len(feats))
    R = {}
    for sc in SC:
        S = H.Scen(mod, sc, "xrce", rules=False); assert S.cols == feats[33:]
        for seed in SEEDS:
            itr = S.rows("", "train", 20000, seed)
            m, present = H.fit("xgb", seed, S.X(itr), np.array([classes.index(c) for c in S.label[itr]]))
            assert len(present) == len(classes)
            for nm, X, y in (("tx", Xtx, ytx), ("r2", Xr2, yr2)):
                a, o = explica(m, X, y, classes, classes)
                R[f"all|{nm}|{seed}|{sc}"] = a; R[f"own|{nm}|{seed}|{sc}"] = o
            log("ctx", sc, "semente", seed, "ok", len(itr), "fluxos de treino")
            salva("shap_ctx", R, dict(Xtx=Xtx, ytx=ytx, Xr2=Xr2, yr2=yr2, feats=np.array(feats), classes=np.array(classes)))
        del S
    log("FIM ctx")

elif mode == "netsecbed":
    NS = ["D1-proto", "NetSecBed-wifi-v6f", "D1-proto-par", "D1-proto-impar"]
    for proto in ["xrce", "zenoh"]:
        feats = T.feature_sets(proto)["A"]
        ref = T.load_prep("D1-proto", proto); classes = sorted(ref.Attack_Type.astype(str).unique()); lab = ref.Attack_Type.astype(str).to_numpy()
        itx = amostra_tx(ref.split.to_numpy(), lab, classes); Xtx, ytx = ref.iloc[itx][feats].to_numpy(np.float32), lab[itx]
        R = {}
        for sc in NS:
            cl_m = sorted(T.load_prep(sc, proto).Attack_Type.astype(str).unique())
            m = XGBClassifier(); m.load_model(T.MODELS / f"xgb_{proto}_{sc}_A.json")
            a, o = explica(m, Xtx, ytx, cl_m, classes)
            R[f"all|tx|20261123|{sc}"] = a; R[f"own|tx|20261123|{sc}"] = o
            log("netsecbed", proto, sc, "classes do modelo", len(cl_m))
        salva(f"shap_ns_{proto}", R, dict(Xtx=Xtx, ytx=ytx, feats=np.array(feats), classes=np.array(classes)))
    log("FIM netsecbed")
print("SHAPTX5_FIM", mode)
