#!/usr/bin/env python3
"""Empacota uma release dos datasets limpos em zips + SHA256SUMS.

Uso: make_release_zips.py [sufixo]
  _v2 (padrão)  -> datasets-upload/<variante>_<D>_v2.zip + SHA256SUMS_v2.txt  (D1, D2, D3=D3-36h)
  _netsecbed    -> datasets-upload/netsecbed/<variante>_<D>-proto.zip + SHA256SUMS_netsecbed.txt
                   (ataques de protocolo do NetSecBed: D1-proto, D2-proto)
Layout interno igual ao dos zips v1: <variante>/<cenário>/dataset-<proto>.{csv,report.json}.
Zip já existente não é refeito; o SHA256SUMS é sempre recalculado."""
import hashlib, os, sys, zipfile
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
suf = sys.argv[1] if len(sys.argv) > 1 else "_v2"
# sufixo -> (subpasta de saída, sufixo do nome do zip, cenários (nome no zip, pasta de origem))
SETS = {
    "_netsecbed": ("datasets-upload/netsecbed", "",
                   (("D1-proto", "D1-proto"), ("D2-proto", "D2-proto"))),
}
outdir, zsuf, cenarios = SETS.get(
    suf, ("datasets-upload", suf, (("D1", "D1"), ("D2", "D2"), ("D3", "D3-36h"))))
out = os.path.join(ROOT, outdir); os.makedirs(out, exist_ok=True); sums = []
for var, d in (("limpo", "datasets-limpos"), ("sem-ruido", "datasets-sem-ruido")):
    for sc, sub in cenarios:
        zp = os.path.join(out, "%s_%s%s.zip" % (var, sc, zsuf))
        if not os.path.exists(zp):
            tmp = zp + ".part"
            with zipfile.ZipFile(tmp, "w", zipfile.ZIP_DEFLATED, compresslevel=6) as z:
                for pr in ("xrce", "zenoh"):
                    for ext in (".csv", ".report.json"):
                        z.write(os.path.join(ROOT, d, sub, "dataset-%s%s" % (pr, ext)),
                                "%s/%s/dataset-%s%s" % (var, sc, pr, ext))
            os.replace(tmp, zp)
        h = hashlib.sha256()
        with open(zp, "rb") as f:
            for b in iter(lambda: f.read(1 << 20), b""):
                h.update(b)
        sums.append("%s  %s" % (h.hexdigest(), os.path.basename(zp)))
        print("ok", os.path.basename(zp), "%.0f MB" % (os.path.getsize(zp) / 1e6), flush=True)
open(os.path.join(out, "SHA256SUMS%s.txt" % suf), "w").write("\n".join(sums) + "\n")
print("FIM")
