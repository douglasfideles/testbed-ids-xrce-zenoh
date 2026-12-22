# Pergunta 2 (parte leve): Jaccard do top-10 SHAP em variantes, a partir dos npz de shap_tx5.py.
# Uso: python3 shap_jaccard_variantes.py <pasta shap> <saida>
import sys, itertools
from pathlib import Path
import numpy as np, pandas as pd
from scipy.stats import spearmanr
D, OUT = Path(sys.argv[1]), Path(sys.argv[2])
K, EQ, RHO = 10, 0.99, 0.99
rng = np.random.default_rng(7)

def grupos(X):
    """Componentes conexas de 'igual em >= 99 % das linhas' ou '|rho de Spearman| >= 0,99'."""
    n = X.shape[1]; pai = list(range(n))
    def acha(i):
        while pai[i] != i:
            pai[i] = pai[pai[i]]; i = pai[i]
        return i
    var = np.array([np.unique(X[:, j]).size > 1 for j in range(n)])
    R = None
    if var.sum() > 1:
        R = np.abs(pd.DataFrame(X[:, var].astype(np.float64)).rank().corr().to_numpy())
    idx = np.flatnonzero(var); pos = {j: k for k, j in enumerate(idx)}
    for a, b in itertools.combinations(range(n), 2):
        eq = np.mean(X[:, a] == X[:, b]) >= EQ
        rh = var[a] and var[b] and R is not None and R[pos[a], pos[b]] >= RHO
        if eq or rh:
            pai[acha(a)] = acha(b)
    return np.array([acha(i) for i in range(n)])

def top(ma, g=None):
    if g is None:
        return set(np.argsort(-ma)[:K].tolist())
    s = pd.Series(ma).groupby(g).sum()
    return set(s.sort_values(ascending=False, kind="stable").index[:K].tolist())

def top_pos(ma):
    """top-10 só entre as features com |SHAP| médio > 0 (o cmd_shap completa com features de SHAP 0 na ordem do argsort)."""
    return {int(j) for j in np.argsort(-ma)[:K] if ma[j] > 0}

def top_mapeado(ma, g):
    return {int(g[j]) for j in np.argsort(-ma)[:K]}

def jac(a, b):
    return len(a & b) / len(a | b) if (a | b) else np.nan

def base_aleatoria(ma, mb, g=None, n=20000):
    if g is None:
        ua, ub = np.flatnonzero(ma > 0), np.flatnonzero(mb > 0)
    else:
        sa, sb = pd.Series(ma).groupby(g).sum(), pd.Series(mb).groupby(g).sum()
        ua, ub = sa.index[sa > 0].to_numpy(), sb.index[sb > 0].to_numpy()
    ka, kb = min(K, len(ua)), min(K, len(ub))
    v = [jac(set(rng.choice(ua, ka, replace=False).tolist()), set(rng.choice(ub, kb, replace=False).tolist())) for _ in range(n)]
    return float(np.mean(v)), int(len(ua)), int(len(ub))

def vetor_unico(Xflow, y, c):
    r = Xflow[y == c]
    if len(r) == 0:
        return False
    _, cnt = np.unique(r, axis=0, return_counts=True)
    return cnt.max() / len(r) >= 0.99

rows = []
for f, pares in [("shap_zenoh", None), ("shap_xrce", None), ("shap_ctx", None), ("shap_ns_xrce", "ns"), ("shap_ns_zenoh", "ns")]:
    p = D / f"{f}.npz"
    if not p.exists():
        print("falta", p); continue
    z = np.load(p, allow_pickle=True)
    feats, classes = [str(x) for x in z["feats"]], [str(x) for x in z["classes"]]
    keys = [k for k in z.files if k.startswith(("all|", "own|"))]
    amostras = sorted({k.split("|")[1] for k in keys})
    seeds = sorted({k.split("|")[2] for k in keys}, key=lambda s: (s == "chk", s))
    scs = sorted({k.split("|")[3] for k in keys})
    if pares is None:
        pp = [("D1-v6", "D1-r2", "piso"), ("D1-v6", "D2-wifi-v6f", "D2"), ("D1-v6", "D3-wifi-v6f", "D3")]
    else:
        pp = [("D1-proto", "NetSecBed-wifi-v6f", "emulado"), ("D1-proto-par", "D1-proto-impar", "piso_par_impar"),
              ("D1-proto", "D1-proto-par", "D1xpar"), ("D1-proto", "D1-proto-impar", "D1ximpar")]
    for am in amostras:
        X, y = z[f"X{am}"], np.array([str(v) for v in z[f"y{am}"]])
        nflow = 33 if "xrce" in f or f == "shap_ctx" else X.shape[1]
        g_all = grupos(X)
        g_cls = {c: grupos(X[y == c]) if (y == c).sum() >= 5 else g_all for c in classes}
        vu = {c: vetor_unico(X[:, :nflow], y, c) for c in classes}
        n_am = {c: int((y == c).sum()) for c in classes}
        if am == amostras[0]:
            print(f, am, "n por classe", n_am, "vetor único:", [c for c in classes if vu[c]],
                  "grupos (amostra toda):", {feats[i]: [feats[j] for j in range(len(feats)) if g_all[j] == g_all[i]] for i in sorted(set(g_all)) if (g_all == g_all[i]).sum() > 1})
        for ag in ["all", "own"]:
            for s in seeds:
                cand = list(pp)
                if pares is None and s not in ("chk",):     # ruído de semente: D1-v6 desta semente x D1-v6 da 1ª
                    if s != "20261123":
                        cand.append(("D1-v6", "D1-v6", "D1v6_sem_x_1a"))
                for a, b, nome in cand:
                    ka, kb = f"{ag}|{am}|{s if a != b else '20261123'}|{a}", f"{ag}|{am}|{s}|{b}"
                    if s == "chk":
                        if not (a == "D1-v6" and b == "D1-r2"):
                            continue
                        ka, kb = f"{ag}|{am}|20261123|D1-v6", f"{ag}|{am}|chk|D1-v6"; nome = "chk_retreino_1a_semente"
                    if ka not in z.files or kb not in z.files:
                        continue
                    A, B = z[ka], z[kb]
                    for j, c in enumerate(classes):
                        ma, mb = A[:, j], B[:, j]
                        if np.isnan(ma).any() or np.isnan(mb).any():
                            continue
                        b0, na, nb = base_aleatoria(ma, mb, n=2000)
                        bg, _, _ = base_aleatoria(ma, mb, g_all, n=2000)
                        rows.append(dict(arquivo=f, amostra=am, agregacao=ag, semente=s, par=nome, classe=c, n_amostra=n_am[c],
                                         vetor_unico=vu[c], jaccard=jac(top(ma), top(mb)), jaccard_pos=jac(top_pos(ma), top_pos(mb)),
                                         jaccard_grupo_amostra=jac(top(ma, g_all), top(mb, g_all)),
                                         jaccard_grupo_classe=jac(top(ma, g_cls[c]), top(mb, g_cls[c])),
                                         jaccard_mapeado=jac(top_mapeado(ma, g_all), top_mapeado(mb, g_all)),
                                         base=b0, base_grupo=bg, n_pos_a=na, n_pos_b=nb))
o = pd.DataFrame(rows); o.to_csv(OUT / "shap_variantes.csv", index=False)
pd.set_option("display.width", 250); pd.set_option("display.max_columns", 30); pd.set_option("display.max_rows", 500)
M = ["jaccard", "jaccard_pos", "jaccard_grupo_amostra", "jaccard_grupo_classe", "jaccard_mapeado", "base", "base_grupo"]
def resumo(df0, filtro):
    df = df0[(df0.amostra == "tx") & (df0.agregacao == "all")]
    g = df.groupby(["arquivo", "amostra", "agregacao", "par", "semente"])[M].mean()      # média das classes, por semente
    s = g.groupby(level=[0, 1, 2, 3]).agg(["mean", "std", "min", "max"]) if len(g) else g
    print(f"\n==== {filtro} (média das classes; depois média/dp/min/máx entre sementes)")
    print(s.round(3).to_string())
    x = df0[(df0.amostra != "tx") | (df0.agregacao != "all")]
    if len(x):
        print("-- outras definições (amostra x agregação; média das classes, depois média e dp entre sementes):")
        print(x.groupby(["arquivo", "amostra", "agregacao", "par", "semente"])[["jaccard", "jaccard_pos"]].mean().groupby(level=[0, 1, 2, 3]).agg(["mean", "std"]).round(3).to_string())
r = o[o.semente != "chk"]
resumo(r, "V0 todas as classes")
resumo(r[~r.vetor_unico], "Va sem classes de vetor único (no ctx e no fluxo: as mesmas classes, detectadas pelas 33 features de fluxo)")
resumo(r[r.n_amostra > 0], "Vb sem classes sem fluxo na amostra (DiscoveryPoison do NetSecBed XRCE)")
resumo(r[(r.n_amostra > 0) & ~r.vetor_unico], "Va+Vb")
print("\n==== conferência de determinismo (retreino da 1ª semente no D1-v6 contra o modelo salvo; jaccard 1 = igual)")
print(o[o.semente == "chk"].groupby(["arquivo", "amostra", "agregacao"])[["jaccard"]].agg(["mean", "min"]).to_string())
print("\n==== por classe, amostra tx, agregação all (média e dp entre sementes)")
print(r[(r.amostra == "tx") & (r.agregacao == "all")].groupby(["arquivo", "par", "classe"])[["jaccard", "jaccard_pos", "jaccard_grupo_amostra", "base", "n_pos_a", "n_pos_b"]].agg(["mean", "std"]).round(3).to_string())
print("VARIANTES_FIM")
