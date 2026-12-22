# Volta 2 — Pergunta 1: nulo amostral do KS dentro do mesmo cenário físico (D1-v6 e D1-proto).
# Fecha a hipótese restante da P1 (e item 8 da revisão 2 do Opus): quanto da diferença ks_emulado - ks_piso
# nos pares não constantes excede o ruído puro de amostragem do próprio físico.
# Somente leitura em /root/analise e /root/testbed-d2wifi; grava só em os.environ["OUT"].
import os
import sys
import time
from pathlib import Path

import numpy as np
import pandas as pd
from scipy.stats import ks_2samp

sys.path.insert(0, "/root/testbed-d2wifi/processing")
import transfer_xai as T  # noqa: E402

OUT = Path(os.environ["OUT"])
OUT.mkdir(parents=True, exist_ok=True)
CAP = 6000
B = 50
SEED = 20261214
t0 = time.time()


def log(*a):
    print(f"[{time.strftime('%H:%M:%S')} {(time.time() - t0)/60:5.1f} min]", *a, flush=True)


def ks_null_pair(vals, n_a, n_b, rng, n_rep=B):
    """Retorna (disj_med, disj_p95, m_disj, boot_med, boot_p95) do KS dentro do mesmo cenário."""
    v = vals[np.isfinite(vals)]
    n = len(v)
    if n < 20 or np.unique(v).size <= 1:
        return 0.0, 0.0, min(CAP, n // 2), 0.0, 0.0
    m = min(CAP, n // 2)
    disj = np.empty(n_rep, dtype=np.float64)
    boot = np.empty(n_rep, dtype=np.float64)
    na_b, nb_b = int(min(CAP, n_a)), int(min(CAP, n_b))
    for i in range(n_rep):
        if m >= 10:
            idx = rng.choice(n, size=2 * m, replace=False)
            disj[i] = ks_2samp(v[idx[:m]], v[idx[m:]], method="asymp").statistic
        else:
            disj[i] = np.nan
        ia = rng.integers(0, n, size=na_b)
        ib = rng.integers(0, n, size=nb_b)
        boot[i] = ks_2samp(v[ia], v[ib], method="asymp").statistic
    d_med = float(np.nanmedian(disj)) if np.isfinite(disj).any() else np.nan
    d_p95 = float(np.nanpercentile(disj, 95)) if np.isfinite(disj).any() else np.nan
    return d_med, d_p95, int(m), float(np.median(boot)), float(np.percentile(boot, 95))


CASOS = [
    ("sim-d2", "D1-v6", "D2-wifi-v6f", "D1-r2"),
    ("sim-d3", "D1-v6", "D3-wifi-v6f", "D1-r2"),
    ("sim-netsecbed", "D1-proto", "NetSecBed-wifi-v6f", None),
]

# Cache dos datasets físicos de referência (D1-v6 e D1-proto)
cache_ref = {}
all_rows = []
rng = np.random.default_rng(SEED)

for cen, ref_sc, new_sc, floor_sc in CASOS:
    dist_path = T.ROOT / "v6-abertura" / "pos" / cen / "distribuicoes.csv"
    assert dist_path.exists(), f"Não encontrado: {dist_path}"
    d = pd.read_csv(dist_path)
    log(f"Lido {dist_path} ({len(d)} pares)")

    for proto in sorted(d.protocolo.unique()):
        key = (ref_sc, proto)
        if key not in cache_ref:
            df_ref = T.load_prep(ref_sc, proto)
            feats = T.feature_sets(proto)["A"]
            by_cls = {}
            for c, g in df_ref.groupby("Attack_Type", sort=False):
                by_cls[str(c)] = {f: g[f].to_numpy(np.float64) for f in feats}
            cache_ref[key] = by_cls
            del df_ref
            log(f"Carregado {ref_sc} {proto}: {len(by_cls)} classes")

        by_cls = cache_ref[key]
        sub = d[d.protocolo == proto]
        for row in sub.itertuples(index=False):
            vals = by_cls[str(row.classe)][str(row.feature)]
            d_med, d_p95, m_disj, b_med, b_p95 = ks_null_pair(vals, row.n_a, row.n_b, rng)
            crit95 = float(1.36 * np.sqrt((row.n_a + row.n_b) / (row.n_a * row.n_b)))
            all_rows.append(dict(
                cenario=cen,
                protocolo=proto,
                classe=row.classe,
                feature=row.feature,
                n_a=int(row.n_a),
                n_b=int(row.n_b),
                ks=float(row.ks),
                ks_piso=float(row.ks_piso) if pd.notna(row.ks_piso) else np.nan,
                dentro_do_piso=bool(row.dentro_do_piso),
                m_disj=m_disj,
                ks_nulo_disj_med=d_med,
                ks_nulo_disj_p95=d_p95,
                ks_nulo_boot_med=b_med,
                ks_nulo_boot_p95=b_p95,
                crit95_teorico=crit95,
            ))
    log(f"Concluído {cen}")

res = pd.DataFrame(all_rows)
res["zero2"] = (res.ks == 0) & (res.ks_piso == 0)
res["piso_nan"] = res.ks_piso.isna()
res["r_escrita"] = res.ks <= res.ks_piso
res["emu_no_nulo_disj95"] = res.ks <= res.ks_nulo_disj_p95
res["piso_no_nulo_disj95"] = res.ks_piso <= res.ks_nulo_disj_p95
res["emu_no_nulo_boot95"] = res.ks <= res.ks_nulo_boot_p95
res["piso_no_nulo_boot95"] = res.ks_piso <= res.ks_nulo_boot_p95
res["r_tol_disj95"] = res.ks <= res.ks_piso + res.ks_nulo_disj_p95
res["r_tol_boot95"] = res.ks <= res.ks_piso + res.ks_nulo_boot_p95
res["r_tol_crit95"] = res.ks <= res.ks_piso + res.crit95_teorico
res.to_csv(OUT / "ks_nulo_pares.csv", index=False)

sum_rows = []
for (cen, proto), g in res.groupby(["cenario", "protocolo"], sort=True):
    for filtro, mask in [
        ("todos", np.ones(len(g), dtype=bool)),
        ("sem_nan", ~g.piso_nan.to_numpy()),
        ("sem_ks0_sem_nan", ~(g.zero2 | g.piso_nan).to_numpy()),
    ]:
        h = g[mask]
        ex = h[h.dentro_do_piso & ~h.r_escrita & ~h.piso_nan]
        sum_rows.append(dict(
            cenario=cen,
            protocolo=proto,
            filtro=filtro,
            pares=len(h),
            nulo_disj_p95_med=round(float(h.ks_nulo_disj_p95.median()), 4),
            nulo_boot_p95_med=round(float(h.ks_nulo_boot_p95.median()), 4),
            crit95_med=round(float(h.crit95_teorico.median()), 4),
            pct_r_codigo=round(100 * h.dentro_do_piso.mean(), 1),
            pct_r_escrita=round(100 * h.r_escrita.mean(), 1),
            pct_emu_no_nulo_disj95=round(100 * h.emu_no_nulo_disj95.mean(), 1),
            pct_piso_no_nulo_disj95=round(100 * h.piso_no_nulo_disj95.mean(), 1),
            pct_emu_no_nulo_boot95=round(100 * h.emu_no_nulo_boot95.mean(), 1),
            pct_piso_no_nulo_boot95=round(100 * h.piso_no_nulo_boot95.mean(), 1),
            pct_r_tol_disj95=round(100 * h.r_tol_disj95.mean(), 1),
            pct_r_tol_boot95=round(100 * h.r_tol_boot95.mean(), 1),
            pct_r_tol_crit95=round(100 * h.r_tol_crit95.mean(), 1),
            n_cod_fora_esc=len(ex),
            excesso_med=round(float((ex.ks - ex.ks_piso).median()), 4) if len(ex) else np.nan,
            excesso_gt_boot95=int(((ex.ks - ex.ks_piso) > ex.ks_nulo_boot_p95).sum()) if len(ex) else 0,
        ))

sr = pd.DataFrame(sum_rows)
sr.to_csv(OUT / "ks_nulo_resumo.csv", index=False)
pd.set_option("display.width", 300)
pd.set_option("display.max_columns", 30)
print(sr.to_string(index=False))
log("KS_NULO_FIM")
