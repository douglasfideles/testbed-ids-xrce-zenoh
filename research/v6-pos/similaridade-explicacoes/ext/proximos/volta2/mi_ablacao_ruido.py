# Volta 2 — Pergunta 3: ablação fatorial da correção de cabeçalho do MI (Zenoh) + controle de ruído
# semente x semente dentro do mesmo cenário (XRCE e Zenoh, clássico).
# Fecha as duas hipóteses restantes da P3: (1) qual componente da correção (42/54 B, timestamp 66 B ou piso 6/18 B)
# gera a subida de +0,116 no piso do Zenoh; (2) qual o Jaccard puro entre sementes do mesmo cenário no MI.
# Somente leitura em /root/analise e /root/testbed-d2wifi; grava só em os.environ["OUT"].
import itertools
import os
import sys
import time
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.feature_selection import mutual_info_classif

sys.path.insert(0, "/root/testbed-d2wifi/processing")
import transfer_xai as T  # noqa: E402

OUT = Path(os.environ["OUT"])
OUT.mkdir(parents=True, exist_ok=True)
SE = [20261123, 1, 2, 3, 4]
K = 10
PS = ["min", "mean", "max"]
DIRS = ["src2dst", "dst2src"]
SC = ["D1-v6", "D1-r2", "D2-wifi-v6f", "D3-wifi-v6f"]
PARES = [("D1-v6", "D1-r2", "piso"), ("D1-v6", "D2-wifi-v6f", "D2"), ("D1-v6", "D3-wifi-v6f", "D3")]
t0 = time.time()


def log(*a):
    print(f"[{time.strftime('%H:%M:%S')} {(time.time() - t0)/60:5.1f} min]", *a, flush=True)


def transforma(df, raw, use_hdr, use_ts, use_floor):
    if not use_hdr and not use_ts and not use_floor:
        return df
    out = df.copy()
    l4 = raw.protocol.to_numpy()
    tcp = l4 == 6
    n = {}
    for d in DIRS:
        npk = raw[f"{d}_packets"].to_numpy()
        mn = raw[f"{d}_min_ps"].to_numpy(float)
        if use_hdr:
            if use_ts:
                H = np.where(tcp, np.where(mn >= 66, 66, 54), 42).astype(float)
            else:
                H = np.where(tcp, 54, 42).astype(float)
        else:
            H = np.zeros(len(df), dtype=float)
        F = np.where(tcp, 6, 18).astype(float) if use_floor else np.zeros(len(df), dtype=float)
        for s in PS:
            v = raw[f"{d}_{s}_ps"].to_numpy(float)
            out[f"{d}_{s}_ps"] = np.where(npk > 0, np.maximum(v - H, F), 0.0)
        n[d] = npk
    tot = n["src2dst"] + n["dst2src"]
    a = out["src2dst_min_ps"].where(n["src2dst"] > 0, np.inf)
    b = out["dst2src_min_ps"].where(n["dst2src"] > 0, np.inf)
    out["bidirectional_min_ps"] = np.minimum(a, b).where(tot > 0, 0.0)
    out["bidirectional_max_ps"] = np.maximum(out["src2dst_max_ps"], out["dst2src_max_ps"])
    out["bidirectional_mean_ps"] = (
        (n["src2dst"] * out["src2dst_mean_ps"] + n["dst2src"] * out["dst2src_mean_ps"]) / np.maximum(tot, 1)
    ).where(tot > 0, 0.0)
    return out


def carrega(sc, proto):
    raw = pd.read_csv(
        T.ROOT / "datasets-limpos" / sc / f"dataset-{proto}.csv",
        usecols=["bidirectional_first_seen_ms", "protocol", "bidirectional_packets"]
        + [f"{d}_{s}_ps" for d in DIRS for s in PS]
        + [f"{d}_packets" for d in DIRS],
    )
    df = T.load_prep(sc, proto)
    assert len(df) == len(raw)
    assert np.array_equal(df.bidirectional_packets.to_numpy(), raw.bidirectional_packets.to_numpy()), sc
    bl = ((raw.bidirectional_first_seen_ms - raw.bidirectional_first_seen_ms.min()) // 10_800_000).to_numpy()
    return df.assign(bl=bl), raw


def mi_de(df, cols, classes):
    tr = df[df.split == "train"]
    out = {c: [] for c in classes}
    for s in SE:
        sm = tr.sample(frac=1, random_state=s).groupby(["bl", "Attack_Type"]).head(150)
        X = sm[cols].to_numpy(np.float32)
        for c in classes:
            out[c].append(mutual_info_classif(X, (sm.Attack_Type == c).to_numpy(), random_state=s))
    return {c: np.array(v) for c, v in out.items()}


def topk(v, cols):
    return [cols[i] for i in np.argsort(-v)[:K] if v[i] > 0]


def jac(a, b):
    a, b = set(a), set(b)
    return len(a & b) / max(1, len(a | b))


rows_par = []
rows_ruido = []

# 1. XRCE clássico: apenas V0 (=V1) para controle semente x semente (e conferência do piso/D2/D3)
# 2. Zenoh clássico: ablação fatorial (5 variantes x 8c e 7c DoS unido) + controle semente x semente
PLANOS = [
    ("xrce", [("V0", False, False, False, False)]),
    ("zenoh", [
        ("V0_raw", False, False, False, False),
        ("V1a_hdr", True, False, False, False),
        ("V1b_hdr_ts", True, True, False, False),
        ("V1c_hdr_floor", True, False, True, False),
        ("V1_full", True, True, True, False),
        ("V0u_raw", False, False, False, True),
        ("V1au_hdr", True, False, False, True),
        ("V1bu_hdr_ts", True, True, False, True),
        ("V1cu_hdr_floor", True, False, True, True),
        ("V1u_full", True, True, True, True),
    ]),
]

for proto, vars_cfg in PLANOS:
    cols = T.feature_sets(proto)["A"]
    MI = {}
    for sc in SC:
        df, raw = carrega(sc, proto)
        df["Attack_Type"] = df["Attack_Type"].astype(str)
        # Cache por transformação de features antes de unir DoS
        tcache = {}
        for vnome, uh, uts, ufl, merge_dos in vars_cfg:
            tk = (uh, uts, ufl)
            if tk not in tcache:
                tcache[tk] = transforma(df, raw, uh, uts, ufl)
            d = tcache[tk]
            if merge_dos:
                d = d.assign(Attack_Type=d.Attack_Type.replace({"DoS-Heavy": "DoS", "DoS-Light": "DoS"}))
            MI[(vnome, sc)] = mi_de(d, cols, sorted(d.Attack_Type.unique()))
        log(f"{proto} {sc} concluído ({len(vars_cfg)} variantes)")
        del df, raw, tcache

    for vnome, *_ in vars_cfg:
        # Pares entre cenários
        for a, b, pnome in PARES:
            A, B = MI[(vnome, a)], MI[(vnome, b)]
            for c in sorted(set(A) & set(B)):
                ta, tb = topk(A[c].mean(0), cols), topk(B[c].mean(0), cols)
                js = [jac(topk(A[c][i], cols), topk(B[c][i], cols)) for i in range(len(SE))]
                rows_par.append(dict(
                    protocolo=proto, variante=vnome, par=pnome, classe=c,
                    jaccard=jac(ta, tb),
                    jaccard_semente_media=float(np.mean(js)),
                    jaccard_semente_dp=float(np.std(js, ddof=1)),
                ))
        # Ruído puro semente x semente dentro do mesmo cenário
        for sc in SC:
            A = MI[(vnome, sc)]
            for c in sorted(A):
                tops_s = [topk(A[c][i], cols) for i in range(len(SE))]
                j_vs1 = [jac(tops_s[0], tops_s[i]) for i in range(1, len(SE))]
                j_all = [jac(tops_s[i], tops_s[j]) for i, j in itertools.combinations(range(len(SE)), 2)]
                rows_ruido.append(dict(
                    protocolo=proto, variante=vnome, cenario=sc, classe=c,
                    ruido_vs_1a_media=float(np.mean(j_vs1)),
                    ruido_vs_1a_dp=float(np.std(j_vs1, ddof=1)),
                    ruido_todos_pares_media=float(np.mean(j_all)),
                    ruido_todos_pares_dp=float(np.std(j_all, ddof=1)),
                ))

dp = pd.DataFrame(rows_par)
dr = pd.DataFrame(rows_ruido)
dp.to_csv(OUT / "mi_ablacao_jaccard.csv", index=False)
dr.to_csv(OUT / "mi_ruido_semente.csv", index=False)

res_p = dp.groupby(["protocolo", "variante", "par"])[["jaccard", "jaccard_semente_media", "jaccard_semente_dp"]].mean().round(3)
res_r = dr[dr.cenario == "D1-v6"].groupby(["protocolo", "variante"])[["ruido_vs_1a_media", "ruido_todos_pares_media"]].mean().round(3)
res_p.to_csv(OUT / "mi_ablacao_resumo.csv")
pd.set_option("display.width", 250)
pd.set_option("display.max_rows", 200)
print("=== ABLAÇÃO MI (média das classes) ===")
print(res_p.to_string())
print("\n=== RUÍDO SEMENTE x SEMENTE EM D1-v6 (média das classes) ===")
print(res_r.to_string())
print("\n=== ZENOH 8c POR CLASSE (piso) NAS 5 VARIANTES ===")
z8 = dp[(dp.protocolo == "zenoh") & (~dp.variante.str.contains("u_")) & (dp.par == "piso")]
print(z8.pivot_table(index="classe", columns="variante", values="jaccard").round(3).to_string())
log("MI_ABLACAO_FIM")
