"""Análise posterior (adendo §20): as 13 features de taxa do ds_taxa_so_origem.py, sem as 6 de vínculo IP-MAC."""
import importlib.util
_s = importlib.util.spec_from_file_location("orig", "/root/ctx/research/contexto-temporal/dos-scan-diag/mods/ds_taxa_so_origem.py")
_m = importlib.util.module_from_spec(_s); _s.loader.exec_module(_m)
USE_BASE = getattr(_m, "USE_BASE", True)
def features(ctx):
    f = _m.features(ctx)
    return f[[c for c in f.columns if not c.startswith("vinc_")]]
