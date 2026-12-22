#!/usr/bin/env python3
"""v62a: preparo do Zenoh de um treino da v6.2 (D2-wifi-v62f[-rN]) na raiz do poder-do-teste.
Mesmo procedimento do rep_prep.py (split 20261210, gap 150000), só Zenoh (a v6.2 só recaptura o Zenoh)."""
import sys, time
from pathlib import Path
sys.path.insert(0, "/root/testbed-d2wifi/processing")
import transfer_xai as T  # noqa: E402  congelado, só importado
P = Path("/root/analise/v6-abertura/pos/st2/poder-do-teste")
assert T.ROOT == P / "root", f"ANALYSIS_ROOT errado: {T.ROOT}"
assert T.SPLIT_SEED == 20261210 and T.WIN_GAP_MS == 150000
for scen in sys.argv[1:]:
    assert scen.startswith("D2-wifi-v62f"), scen
    out = T.PREP / f"{scen}_zenoh.parquet"
    assert not out.is_symlink()
    t = time.time()
    i = T.prep_one(scen, "zenoh", force=False)
    print(f"prep {scen}_zenoh: linhas={i['linhas']} treino={i['treino']} teste={i['teste']} "
          f"janelas={i['janelas_treino']}+{i['janelas_teste']} por classe={i['janelas_por_classe']} ({time.time()-t:.0f}s)", flush=True)
print("V62_PREP_FIM", flush=True)
