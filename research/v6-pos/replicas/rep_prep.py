#!/usr/bin/env python3
"""Réplicas do D2 (adendo §21): preparo dos cenários D2-wifi-v6f-r2/-r3 na raiz do poder-do-teste.
Mesmo procedimento do `poder.py prep` (split 20261210, gap 150000; contexto do XRCE em prep-ctx-v6), só que para as réplicas.
Roda no docker d2/xai com ANALYSIS_ROOT=<poder-do-teste>/root.  Uso: rep_prep.py D2-wifi-v6f-r2 D2-wifi-v6f-r3
"""
import sys
import time
from pathlib import Path

REPO = Path("/root/testbed-d2wifi")
CT = Path("/root/ctx/research/contexto-temporal")
P = Path("/root/analise/v6-abertura/pos/st2/poder-do-teste")
sys.path.insert(0, str(REPO / "processing"))
import transfer_xai as T  # noqa: E402  congelado, só importado

assert T.ROOT == P / "root", f"ANALYSIS_ROOT errado: {T.ROOT}"
assert T.SPLIT_SEED == 20261210 and T.WIN_GAP_MS == 150000, "defina XAI_SPLIT_SEED e XAI_WIN_GAP_MS"
REPS = sys.argv[1:]
assert REPS and all(r.startswith("D2-wifi-v6f-r") for r in REPS), REPS
for proto in ("zenoh", "xrce"):
    for scen in REPS:
        out = T.PREP / f"{scen}_{proto}.parquet"
        assert not out.is_symlink(), f"{out} é link: não gravo por cima"
        t = time.time()
        i = T.prep_one(scen, proto, force=False)
        print(f"prep {scen}_{proto}: linhas={i['linhas']} treino={i['treino']} teste={i['teste']} "
              f"janelas={i['janelas_treino']}+{i['janelas_teste']} por classe={i['janelas_por_classe']} "
              f"({time.time() - t:.0f}s)", flush=True)
keep = T.PREP
sys.path.insert(0, str(CT))
import abertura_v6 as AV  # noqa: E402
assert AV.tx is T
ctxdir = T.ROOT / "xai" / "prep-ctx-v6"
for scen in REPS:
    assert not (ctxdir / f"{scen}_xrce.parquet").is_symlink()
    AV.prep_v6(scen, "xrce", ctxdir, T.WIN_GAP_MS)
T.PREP = keep
print("REP_PREP_FIM", flush=True)
